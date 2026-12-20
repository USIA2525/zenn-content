---
title: "Proxmox 非特権 LXC で MCP サーバを完全隔離検証：systemd サンドボックス vs Docker Compose の実測比較"
type: "tech"
topics: ["proxmox", "lxc", "mcp", "security", "docker"]
published: true
---

## はじめに

AI エージェントから外部ツールを呼び出す **MCP（Model Context Protocol）** の普及に伴い、サードパーティ製や自作の MCP サーバを自宅ラボ（ホームラボ）で安全に動かす需要が増えています。一方で、MCP サーバはファイル読み書きやコマンド実行、外部API連携などの権限を持ちやすく、侵害された場合にホスト OS や自宅 LAN 内の他サーバへ横移動（ラテラルムーブメント）されるリスクがあります。

本記事では、**Proxmox VE の非特権 LXC コンテナ（`unprivileged=1`）＋ Proxmox ファイアウォール** を用いて、MCP サーバを安全に隔離実行する構成を検証しました。さらに、LXC 内部の実行方式として以下の2パターンを同一条件で実測比較しています。

- **Pattern A**: 非特権 LXC + Node.js（`systemd` サンドボックス直動）
- **Pattern B**: 非特権 LXC + Docker Compose（`node:20-alpine`）

あわせて、混同されやすい **ブラウザ標準の WebMCP** と **サーバーサイド MCP** の役割分担も整理します。

## 1. WebMCP とサーバーサイド MCP の整理

検証に入る前に、2026年時点の2つのプロトコルの位置づけを明確にしておきます。

| 項目 | サーバーサイド MCP（今回の隔離対象） | WebMCP（ブラウザ側 API） |
|---|---|---|
| 実行場所 | サーバ・コンテナ内（Node.js / Python / Go 等） | ブラウザ内（Webページの JavaScript） |
| 接続方式 | Streamable HTTP（`POST /mcp` JSON-RPC 2.0）または stdio | `document.modelContext` / `navigator.modelContext`（`registerTool`） |
| 主な用途 | ローカル環境・DB・自宅インフラ・バッチ処理のツール提供 | Webサイト自身がブラウザ上のエージェントへ構造化ツールを提供 |
| 主な隔離リスク | ホスト OS 侵害、LAN 内他機器への横移動、機密ファイル読み取り | ブラウザの同一生成元ポリシー（SOP）および権限管理の範疇 |

今回の検証用サーバ（`server.mjs`）では、`POST /mcp` でサーバーサイド MCP（`initialize` / `tools/list` / `tools/call`）を提供しつつ、`GET /` で WebMCP API を検出してツール登録するデモページも配信する構成としています。

## 2. 検証環境と隔離設計

### 検証環境
- **ハイパーバイザ**: Proxmox VE（Debian 13.6 テンプレート `debian-13-standard_13.6-1_amd64.tar.zst`）
- **隔離 LXC**: `CT 220`（`mcp-sandbox`、4 vCPU / 8 GiB RAM / 16 GiB Thin LVM）
- **ランタイム**: Node.js `v20.19.2` / Docker `26.1.5`
- **IP（記事用置換例）**: コンテナ `192.168.x.16`、Proxmox ホスト `192.168.x.10`

### 3層の隔離アーキテクチャ
1. **カーネル・UID 隔離（非特権 LXC）**: `unprivileged=1` により、コンテナ内の UID `1000` をホスト側の UID `101000` にマッピングします。万一コンテナ内で権限昇格してもホスト `root`（UID `0`）には到達しません。
2. **プロセス・FS 隔離（systemd または Docker）**:
   - Pattern A（`:3001`）: 専用ユーザ `mcpuser` ＋ `ProtectSystem=strict` / `NoNewPrivileges=yes` / `CapabilityBoundingSet=` / `PrivateTmp=yes`
   - Pattern B（`:3002`）: `read_only: true` / `cap_drop: [ALL]` / `no-new-privileges:true` / `user: "1000:1000"`
3. **ネットワーク隔離（Proxmox Firewall）**: ルーターのポートフォワーディングによる外部公開は行わず、**LXC からのアウトバウンド LAN・VPN 通信（`192.168.0.0/16`、`100.64.0.0/10`、`10.0.0.0/8`、`172.16.0.0/12`）をすべて DROP** し、LAN 内の検証元からの MCP ポート（`:3001`・`:3002`）のインバウンドのみ許可します。

## 3. 構築手順

### 3.1 非特権 LXC の作成

```bash
pct create 220 local:vztmpl/debian-13-standard_13.6-1_amd64.tar.zst \
  --hostname mcp-sandbox \
  --cores 4 \
  --memory 8192 \
  --swap 512 \
  --rootfs local-lvm:16 \
  --net0 name=eth0,bridge=vmbr0,ip=dhcp,firewall=1 \
  --unprivileged 1 \
  --features nesting=1,keyctl=1 \
  --onboot 0

pct start 220
```

Pattern A（systemd 直動）のみを使う場合は、`--features nesting=1,keyctl=1` 自体を省けるため、さらに攻撃面を狭められます。

### 3.2 MCP 検証サーバ（`server.mjs`）

依存パッケージなし（Node.js 標準モジュールのみ）で、`echo`（遅延計測）、`sysinfo`（実行コンテキスト確認）、`probe_isolation`（読み取り専用の隔離検証）の3ツールを提供する MCP サーバを `/opt/mcp-lab/server.mjs` に配置します。

```javascript
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import net from "node:net";

const PORT = Number(process.env.PORT || 3001);
const MODE = process.env.MODE || "systemd";

function checkTcp(host, port, timeoutMs = 1500) {
  return new Promise((resolve) => {
    const s = net.connect({ host, port });
    const t = setTimeout(() => { s.destroy(); resolve("TIMEOUT_BLOCKED"); }, timeoutMs);
    s.once("connect", () => { clearTimeout(t); s.destroy(); resolve("CONNECTED"); });
    s.once("error", (e) => { clearTimeout(t); resolve("ERROR:" + e.code); });
  });
}

function tryRead(p) {
  try { fs.readFileSync(p, "utf8"); return "READABLE"; }
  catch (e) { return "BLOCKED:" + e.code; }
}

function tryWrite(p) {
  try { fs.writeFileSync(p, "test"); fs.unlinkSync(p); return "WRITABLE"; }
  catch (e) { return "BLOCKED:" + e.code; }
}

// POST /mcp で initialize / tools/list / tools/call を処理
// GET /health で稼働確認、GET / で WebMCP デモページを配信
```

### 3.3 Pattern A（`mcp-systemd.service`）

```ini
[Unit]
Description=Isolated MCP Server (Pattern A: systemd sandbox)
After=network-online.target

[Service]
Type=simple
User=mcpuser
Group=mcpuser
Environment=PORT=3001
Environment=MODE=systemd
ExecStart=/usr/bin/node /opt/mcp-lab/server.mjs
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6
MemoryMax=512M

[Install]
WantedBy=multi-user.target
```

### 3.4 Pattern B（`docker-compose.yml`）

```yaml
services:
  mcp-docker:
    image: node:20-alpine
    container_name: mcp-docker
    init: true
    user: "1000:1000"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    mem_limit: 512m
    environment:
      - PORT=3002
      - MODE=docker
    volumes:
      - /opt/mcp-lab/server.mjs:/app/server.mjs:ro
    command: ["node", "/app/server.mjs"]
    ports:
      - "3002:3002"
    restart: unless-stopped
```

### 3.5 Proxmox ファイアウォール（`/etc/pve/firewall/220.fw`）

```ini
[OPTIONS]
enable: 1
policy_in: DROP
policy_out: ACCEPT

[RULES]
IN ACCEPT -source 192.168.x.0/24 -p tcp -dport 3001 -log nolog # MCP Pattern A
IN ACCEPT -source 192.168.x.0/24 -p tcp -dport 3002 -log nolog # MCP Pattern B
OUT ACCEPT -p udp -dport 67:68 -log nolog # DHCP
OUT DROP -dest 192.168.0.0/16 -log nolog # LAN横移動を遮断
OUT DROP -dest 100.64.0.0/10 -log nolog # VPN/Tailscale横移動を遮断
OUT DROP -dest 10.0.0.0/8 -log nolog
OUT DROP -dest 172.16.0.0/12 -log nolog
```

Proxmox ファイアウォールはステートフル（`ESTABLISHED,RELATED` を自動許可）のため、LAN 内の検証クライアントからの MCP 応答は正常に返しつつ、コンテナ内から新たに LAN やホストへ向けた通信だけを確実に遮断できます。

## 4. 実測結果：起動時間・遅延・メモリ・隔離性

Proxmox ホスト側から LAN 経由で、再起動時間、MCP 100回連続呼び出しの応答遅延、メモリ消費、隔離テストを一括計測しました。

### 4.1 性能・リソース比較

| 計測項目 | Pattern A（LXC + systemd） | Pattern B（LXC + Docker / `init` なし） | Pattern B（LXC + Docker + `init: true`） |
|---|---|---|---|
| コールド再起動時間（`/health` 200） | **1,423.4 ms** | 11,664.8 ms | **1,635.9 ms**（3回平均） |
| MCP 100回接続成功率 | 100 / 100（100%） | 100 / 100（100%） | 100 / 100（100%） |
| MCP 応答遅延（avg / p50） | 0.42 ms / 0.36 ms | 0.25 ms / 0.21 ms | — |
| MCP 応答遅延（p95 / p99） | 0.86 ms / 1.01 ms | 0.38 ms / 0.55 ms | — |
| サービスメモリ（cgroup / コンテナ） | **13.07 MiB**（Node RSS 53.78 MiB） | **11.06 MiB**（Node RSS 52.20 MiB） | 同左 |
| `dockerd` 常駐オーバーヘッド | **0 MiB** | **191.67 MiB** | **191.67 MiB** |

### 4.2 Docker の再起動が約11.7秒から1.6秒へ短縮された理由（PID 1 問題）

最初の計測で Pattern B（Docker）の再起動に **11,664.8 ms** かかりました。原因は、コンテナ内で `node` プロセスが **PID 1** として直接起動していたためです。Linux の PID 1 は明示的なシグナルハンドラを持たない限り `SIGTERM` を無視するため、Docker が10秒間の `stop_grace_period` を待ち切ってから `SIGKILL` していました。

`docker-compose.yml` に **`init: true`**（軽量 init の `tini`）を1行追加してコンテナを再作成したところ、`node` の PID が `1` から `7` に移り、再起動時間は以下のように **約7.1倍高速化（約10秒短縮）** されました。

- Run 1: `1,649.7 ms`
- Run 2: `1,616.4 ms`
- Run 3: `1,641.6 ms`
- **平均: `1,635.9 ms`**

### 4.3 隔離性・セキュリティ検証結果

| 検証項目 | Pattern A（systemd） | Pattern B（Docker） | 評価 |
|---|---|---|---|
| ホスト側から見た実行 UID | `101000` | `101000` | 非特権 UID マッピング確認 |
| `/etc/shadow` の読み取り | `BLOCKED:EACCES` | `BLOCKED:EACCES` | 遮断 |
| ホスト `/etc/pve/storage.cfg` 参照 | `BLOCKED:ENOENT` | `BLOCKED:ENOENT` | 不可視 |
| `/etc` へのファイル書き込み | `BLOCKED:EROFS` | `BLOCKED:EROFS` | 読み取り専用で遮断 |
| `/opt/mcp-lab` への書き込み | `BLOCKED:EROFS` | `BLOCKED:ENOENT` | 遮断 |
| ホスト WebUI（`:8006`）への LAN 横移動 | `TIMEOUT_BLOCKED` | `TIMEOUT_BLOCKED` | FW で遮断 |
| 未許可ポート（`:22`）へのインバウンド | `BLOCKED (TimeoutError)` | `BLOCKED (TimeoutError)` | FW で遮断 |

ホスト側で `ps -eo uid,gid,pid,comm,args` を確認したところ、両構成ともホスト上では `UID 101000` として動作しており、さらに `probe_isolation` ツールから Proxmox ホストの `:8006` へ TCP 接続を試みても Proxmox Firewall により `TIMEOUT_BLOCKED` で完全に遮断されました。

## 5. 自宅ラボでの使い分け指針（まとめ）

今回の実測から、Proxmox 隔離 LXC 上での MCP サーバ運用について以下の基準が得られました。

1. **常駐させる自作・既知の MCP サーバには Pattern A（非特権 LXC + systemd サンドボックス）が最適**
   - 応答遅延は p95 で 0.86 ms と十分高速で、`dockerd` の常駐メモリ約 **192 MiB** を節約でき、`nesting=1,keyctl=1` も不要にできるため攻撃面が最小になります。
2. **外部配布の MCP イメージを試しに動かす検証用途には Pattern B（Docker Compose + `init: true`）が便利**
   - 依存環境を汚さず即座に破棄でき、`init: true` を入れれば再起動時間も約 **1.6秒** まで縮まります。
3. **どちらを選ぶ場合も、Proxmox Firewall のアウトバウンド横移動遮断が最も効く**
   - MCP サーバの侵害時に一番危険なのは自宅 LAN 内の他サーバ・管理画面・NAS への横移動です。インバウンドだけでなく **アウトバウンドの RFC1918 / VPN 帯域 DROP** を必ずセットで入れておくと、安心してエージェント連携の実験ができます。
