# CuaLink v0.2.0 — `cua-driver` リモート操作アプリケーション

## 1. 概要・目的

**CuaLink** は、操作元PCとリモート操作対象のWindows PCをネットワーク経由（LAN / DHCPスイッチ / LANケーブル直結など）で接続し、**対象PCのOS設定（IPアドレス・レジストリ・ファイアウォール・`portproxy`・Windowsサービス）を一切変更せずに**、操作元PCから `cua-driver`（MCP over HTTP）経由で対象PCのGUI操作を自動化するためのペア構成 Windows CLI アプリケーション（.NET Framework 4.8）です。

リモートGUI自動化・検証端末操作・一時的なサポート作業・PCキッティングなど、対象PCの環境を汚さずにリモート操作したい幅広い用途に利用できます。

- **`CuaLinkHost.exe`**（操作元PC・待受サーバ CLI）
- **`CuaLinkClient.exe`**（対象PC・ポータブルクライアント CLI）

### 設計方針

- **ゼロインストール / 環境非汚染**: 対象PCへソフトウェアをインストールせず、任意のフォルダやUSBメモリ上に配置した実行ファイル（`CuaLinkClient.exe`, `cua-driver.exe`, `cualink.ini`）から直接起動します。`cua-driver` の設定・キャッシュ・ブラウザプロファイルは一時フォルダ `.cualink-runtime-<id>` に完全隔離され（テレメトリ・自動更新も無効化）、終了時に Windows Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`）とコンソール終了フックにより自動クリーンアップされます。削除失敗時は残存パスを警告出力し、強制終了・電源断で残ったフォルダは次回起動時にロックファイル判定で自動削除します（対象PCで二度と起動しない場合は手動削除が必要）。
- **内蔵逆接続トンネル（TLS 1.2 + 証明書ピン留め / 外部 `chisel.exe` 不要）**: 独自実装のTCP多重化逆接続トンネル（TLS 1.2 暗号化・Host 証明書 SHA-256 ピン留め・トンネル専用トークン認証・TCP ハーフクローズ対応・20秒 Keepalive・自動再接続）を内蔵しています。対象PCから操作元PCへの外向き通信（Outbound）のみで確立するため、対象PC側のWindowsファイアウォールに受信ルールを追加する必要がありません。
- **High-IL 対話実行**: `CuaLinkClient.exe` は `requireAdministrator` マニフェストにより自動でUAC昇格し、`cua-driver.exe` を管理者権限（High-IL）で起動します。UAC昇格済みのアプリやインストーラ画面もUIPIに阻まれず操作できます（互換性設定等で昇格を回避して一般権限実行された場合のみ、起動ログに警告を出力します）。

---

## 2. システム構成

```mermaid
flowchart TB
  subgraph HOST["操作元PC — CuaLink Host"]
    direction LR
    MCP["MCPクライアント\n/ Agent"]
    HAPP["CuaLinkHost.exe\n待受 :9000 / 転送 :18080"]
    MCP -->|"1. POST /mcp\n(Bearer認証)"| HAPP
  end

  subgraph CLIENT["対象PC — CuaLink Client"]
    direction LR
    CAPP["CuaLinkClient.exe\nPortable / High-IL"]
    DRV["cua-driver.exe\n127.0.0.1:8080"]
    GUI["対象PC GUI"]
    CAPP -->|"3. ローカル転送"| DRV
    DRV -->|"4. UIA / SendInput"| GUI
  end

  CAPP ==>|"0. TLS 1.2 逆接続 (:9000)\n証明書ピン留め + TunnelToken"| HAPP
  HAPP -.->|"2. 多重化トンネル転送"| CAPP
```

| ステップ | 経路 | 通信内容・セキュリティ |
|---|---|---|
| **0. トンネル確立** | `CuaLinkClient` → `CuaLinkHost` (`:9000`) | 対象PCからの外向き TLS 1.2 接続、Host 証明書 SHA-256 ピン留め、`TunnelToken` 認証 |
| **1. MCP 要求** | MCPクライアント → `CuaLinkHost` (`127.0.0.1:18080`) | `HTTP POST /mcp`（Bearer `Token` 認証） |
| **2. トンネル転送** | `CuaLinkHost` → `CuaLinkClient` | 確立済み TLS トンネル経由で TCP ストリームを多重化転送 |
| **3. ドライバ転送** | `CuaLinkClient` → `cua-driver.exe` (`127.0.0.1:8080`) | 隔離フォルダ（`.cualink-runtime-*`）で起動したローカルドライバへ転送 |
| **4. GUI 操作** | `cua-driver.exe` → 対象PC デスクトップ | UIA 要素取得・`SendInput` 入力（High-IL 権限） |

---

## 3. ディレクトリ構成

### リポジトリ構成（`cualink/`）

```text
cualink/
├── CuaLinkHost.exe           # 操作元PC用 CLI（Releaseビルド自動出力・Git除外）
├── CuaLinkClient.exe         # 対象PC用 CLI（Releaseビルド自動出力・Git除外）
├── cua-driver.exe            # Cua Driver 本体（別途取得して配置・Git除外）
├── cualink.ini               # 共有設定ファイル（初回起動時自動生成・Git除外）
├── cualink-host.pfx          # Host 専用 TLS 自己署名証明書（操作元PCのみ・Git除外・対象PCへコピー不要）
├── AGENTS.md                 # エージェント向け運用ガードレール
├── .gitignore
├── .agents/
│   ├── mcp_config.json       # MCPクライアント設定（Host起動時マージ更新・Git除外）
│   └── skills/cualink/SKILL.md
├── README.md                 # 本ドキュメント
└── src/
    ├── Directory.Build.props # 共通バージョン定義（0.2.0）
    ├── CuaLink.sln
    ├── CuaLinkHost/          # 操作元PC CLI（待受・設定生成・FW登録）
    │   ├── CuaLinkHost.csproj
    │   ├── HostCliOptions.cs
    │   ├── HostService.cs
    │   └── Program.cs
    ├── CuaLinkClient/        # 対象PC CLI（Driver隔離起動・逆接続・自動クリーンアップ）
    │   ├── CuaLinkClient.csproj
    │   ├── ClientCliOptions.cs
    │   ├── Program.cs
    │   └── app.manifest
    ├── Shared/               # 共通設定(INI)・JSONマージ・TLS・逆接続トンネル・ランタイム掃除
    │   ├── BoundedStreamWriter.cs
    │   ├── CliHelpers.cs
    │   ├── CuaLinkCommon.cs
    │   ├── McpConfigJson.cs
    │   ├── McpStreamInspector.cs
    │   ├── ReverseTunnelClient.cs
    │   ├── ReverseTunnelServer.cs
    │   ├── RuntimeDirectoryManager.cs
    │   ├── TunnelProtocol.cs
    │   ├── TunnelSession.cs
    │   └── TunnelTls.cs
    └── CuaLink.Tests/        # 単体・CLI・逆接続トンネル結合テストスイート
        ├── ConfigAndUtilTests.cs
        ├── CuaLink.Tests.csproj
        ├── DebugModeTests.cs
        ├── HostAndCliTests.cs
        ├── Program.cs
        ├── TestHarness.cs
        └── TunnelTests.cs
```

### ポータブル配置構成（対象PC配布 / USBメモリ持込用）

```text
<任意フォルダ または USB>:\cualink\
├── CuaLinkClient.exe         # 管理者昇格マニフェスト付きクライアント CLI
├── cua-driver.exe            # Cua Driver 本体
└── cualink.ini               # 操作元PCで生成・保存した設定ファイル
```

---

## 4. ビルド方法

Windows 環境の .NET SDK（.NET Framework 4.8 参照アセンブリを自動復元）でビルドします。

```powershell
dotnet build src/CuaLink.sln -c Release
```

Release ビルド完了時、プロジェクトの MSBuild ターゲット（`DeployHostExe` / `DeployClientExe`）により `CuaLinkHost.exe` および `CuaLinkClient.exe` がリポジトリ直下へ自動配置されます。バージョン番号は `src/Directory.Build.props` で一元管理しています。

自動テストを実行する場合：

```powershell
.\src\CuaLink.Tests\bin\Release\net48\CuaLink.Tests.exe
```

---

## 5. 設定ファイル仕様（`cualink.ini`）

`CuaLinkHost.exe` の初回起動時（または `CuaLinkHost.exe init` 実行時）に MCP 用・トンネル用の個別トークン（`cualink-` + 64桁16進数）と Host 専用 TLS 自己署名証明書（`cualink-host.pfx`）が自動生成され、`cualink.ini` へ保存されるとともに `.agents/mcp_config.json` の `cualink-client` エントリのみがマージ更新されます（他の MCP サーバー定義は保持されます）。

```ini
[CuaLink]
HostAddress=MY-HOST.local
TunnelPort=9000
McpForwardPort=18080
LocalDriverPort=8080
Token=cualink-<64hex>
TunnelToken=cualink-<64hex>
HostCertSha256=<64hex>
```

| キー | 標準値 | 説明 |
| :--- | :--- | :--- |
| `HostAddress` | `"cualink-host.local"` | Client から接続する操作元PCの mDNS ホスト名（`<PC名>.local`）または IPv4 アドレス |
| `TunnelPort` | `9000` | 操作元PCの逆接続トンネル待受ポート（TCP） |
| `McpForwardPort` | `18080` | 操作元PCの MCP ローカル転送ポート（`127.0.0.1:18080`） |
| `LocalDriverPort` | `8080` | 対象PC側の `cua-driver.exe` ローカル待受ポート（`127.0.0.1:8080`） |
| `Token` | `cualink-<64hex>` | MCP Bearer 認証トークン（32文字以上必須・`cua-driver` と `.agents/mcp_config.json` で使用） |
| `TunnelToken` | `cualink-<64hex>` | 逆接続トンネル認証専用トークン（32文字以上必須・`Token` とは別値） |
| `HostCertSha256` | `<64hex>` | Host TLS 証明書（`cualink-host.pfx`）の SHA-256 フィンガープリント（Client がピン留め検証） |

> - 文字コードは UTF-8（BOMなし）で保存されます。読み込み時は `;` または `#` で始まるコメント行・空行を無視し、セクション名およびキー名の大文字・小文字を区別しません。
> - Windows 10/11 は標準で mDNS（`.local`）に対応しているため、`HostAddress` に `<操作元PC名>.local` を指定すれば、DHCP環境でも直結リンクローカル（`169.254.x.x`）環境でもIPアドレスを都度調べずに接続できます。

---

## 6. コマンドラインリファレンス

### `CuaLinkHost.exe`（操作元PC）

```powershell
.\CuaLinkHost.exe [run] [options]          # 逆接続トンネルサーバを起動（既定）
.\CuaLinkHost.exe init [--regen-token]     # cualink.ini / cualink-host.pfx / .agents/mcp_config.json を生成・更新
.\CuaLinkHost.exe fw add|remove|status     # Windows ファイアウォール受信ルール（cualink-host-<port>）を管理
```

主なオプション:
- `-c, --config <path>`: 設定ファイルパス（既定: 実行ファイル同フォルダの `cualink.ini`。`run` / `fw` で明示指定したファイルが存在しない場合はエラー終了）
- `--host <address>`: `HostAddress` を設定（`init` 時は保存、`run` 時は一時上書き）
- `--tunnel-port <port>`: `TunnelPort` を設定（`init` 時は保存、`run` 時は一時上書き）
- `--mcp-port <port>`: `McpForwardPort` を設定（`init` 時は保存、`run` 時は一時上書き）
- `--token <token>`: MCP 用 `Token` を設定（32文字以上、`init` 時は保存、`run` 時は一時上書き）
- `--tunnel-token <token>`: トンネル用 `TunnelToken` を設定（32文字以上、`init` 時は保存、`run` 時は一時上書き）
- `--port <port>`: `fw add` / `fw remove` / `fw status` の対象ポート指定
- `--regen-token`: `init` 時に `Token`・`TunnelToken` を再生成
- `--regen-cert`: `init` 時に Host TLS 証明書（`cualink-host.pfx`）と `HostCertSha256` を再生成
- `-d, --debug`: デバッグモードを有効化（ミリ秒時刻＋トンネル転送イベント・MCP通信サマリをコンソール出力）
- `-v, --version`: バージョン番号を表示（例: `CuaLink Host 0.2.0`）
- `-h, --help`: ヘルプを表示

> `fw status` は対象ポートの受信ルールが登録済みの場合に終了コード `0`、未登録の場合に `1` を返します。

### `CuaLinkClient.exe`（対象PC）

```powershell
.\CuaLinkClient.exe [options]              # cua-driver を隔離起動し操作元 Host へ逆接続
```

主なオプション:
- `-c, --config <path>`: 設定ファイルパス（既定: 実行ファイル同フォルダの `cualink.ini`）
- `--host <address>`: 接続先 `HostAddress` を一時上書き
- `--tunnel-port <port>`: 接続先 `TunnelPort` を一時上書き
- `--driver-port <port>`: ローカル `LocalDriverPort` を一時上書き
- `--token <token>`: MCP 用 `Token` を一時上書き
- `--tunnel-token <token>`: トンネル用 `TunnelToken` を一時上書き
- `--cert-sha256 <hex>`: ピン留めする `HostCertSha256` を一時上書き
- `-d, --debug`: デバッグモードを有効化（ミリ秒時刻＋トンネル転送イベント・MCP通信サマリ・Keepalive RTTをコンソール出力）
- `-v, --version`: バージョン番号を表示（例: `CuaLink Client 0.2.0`）
- `-h, --help`: ヘルプを表示

起動時のコンソールにはバージョン番号と読み込み設定が英語ログで表示されます（例: `[09:00:00] CuaLink Host v0.2.0 started (...)` / `[09:00:05] CuaLink Client v0.2.0 started (...)`）。

---

## 7. 初回セットアップ・標準運用フロー

### 初回セットアップ（操作元PC）

1. **設定生成**: `.\CuaLinkHost.exe init` を実行し、`cualink.ini`、`cualink-host.pfx`、`.agents/mcp_config.json` を自動生成します（IPv4 固定にしたい場合は `--host 192.168.x.x` を指定するか、`cualink.ini` を直接編集します）。
2. **FW 許可登録**: `.\CuaLinkHost.exe fw add` を実行し、Windows ファイアウォールへ受信許可ルール（ルール名: `cualink-host-<port>`、`Profile=Any`、`remoteip=localsubnet`、`program=<CuaLinkHost.exe>`）を追加します（UAC承認が1回発生します。削除は `.\CuaLinkHost.exe fw remove`、確認は `.\CuaLinkHost.exe fw status`）。
3. **対象PCへ配布**: **`CuaLinkClient.exe`、`cua-driver.exe`（[trycua/cua Releases](https://github.com/trycua/cua/releases) 等から取得）、`cualink.ini`** の3ファイルを対象PC（または持込用USBメモリ）へコピーします（`cualink-host.pfx` は操作元PC専用のためコピーしません）。

### 標準運用フロー

1. **Host 起動**: 操作元PCで `.\CuaLinkHost.exe` を起動します（`Listening :9000 -> 127.0.0.1:18080`）。
2. **ネットワーク接続**: 操作元PCと対象PCを同一LAN（またはDHCPスイッチ / LANケーブル直結）で接続します。
3. **Client 起動**: 対象PCで `CuaLinkClient.exe` を起動してUAC確認を承認します。
   - `cua-driver.exe` が隔離フォルダ `.cualink-runtime-*` で起動し、操作元PCへ自動で逆接続します。
   - 接続確立すると双方のコンソールに `Status: Connected` が表示されます（DHCPなしの直結時はリンクローカル割当のため10〜30秒待機後に自動接続します）。
4. **リモート操作実行**: 操作元PCのAIエージェント / MCPクライアントから `http://127.0.0.1:18080/mcp` 経由でGUI操作を実行します（必要に応じて第8節のコマンドで疎通確認できます）。
   - 基本操作ループ: `list_windows` / `launch_app` → `get_window_state` → `run_steps` → `verify_state`
   - 完了時は `end_session` を呼び出します。
5. **終了**: 対象PCの `CuaLinkClient` で `Ctrl+C`（またはコンソールウィンドウを閉じる）すると、`cua-driver.exe` と `.cualink-runtime-*` が自動終了・削除されます。

---

## 8. MCPクライアント設定・コマンド疎通確認

`CuaLinkHost` で自動生成される `.agents/mcp_config.json` をそのまま利用できます。

```json
{
  "mcpServers": {
    "cualink-client": {
      "url": "http://127.0.0.1:18080/mcp",
      "headers": {
        "Authorization": "Bearer <cualink.ini の Token>"
      }
    }
  }
}
```

PowerShell から手動で MCP `initialize` を確認する場合：

```powershell
$cfg = (Get-Content .\cualink.ini | Where-Object { $_ -match '=' -and $_ -notmatch '^\s*[#;]' }) -join "`n" | ConvertFrom-StringData
$headers = @{
  "Authorization" = "Bearer $($cfg.Token)"
  "Content-Type"  = "application/json"
  "Accept"        = "application/json, text/event-stream"
}
$body = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"cualink-check","version":"1.0"}}}'
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$($cfg.McpForwardPort)/mcp" -Headers $headers -Body $body
```

### デバッグモード（`-d` / `--debug`）

障害調査や遅延ボトルネック（AI 思考待ち vs トンネル転送 vs `cua-driver` 処理）の切り分け時は、Host / Client を `--debug` 付きで起動します（コンソール出力のみ・ログファイル非生成、`Authorization` ヘッダーと機密キーは伏せ字、GUI 入力文字列などの一般文字列引数は文字数 `<str:N>` のみ表示し本文は出力しません）。

```text
[12:05:01.120] [DEBUG] [stream#3] OPEN idle=4210ms
[12:05:01.122] [DEBUG] [stream#3] MCP -> POST /mcp id=12 method=tools/call tool=run_steps args={pid=13300,steps=[9]} idle=4212ms
[12:05:02.380] [DEBUG] [stream#3] MCP <- 200 id=12 ok duration=1258ms rx=1840B
[12:05:02.382] [DEBUG] [stream#3] CLOSE tx=642B rx=2105B duration=1262ms reason=local_eof
```

---

## 9. 制約・トラブルシューティング

| 事象 | 原因 / 制約 | 対策 |
| :--- | :--- | :--- |
| **直結直後にすぐ接続されない** | DHCPが存在しない場合、リンクローカル（`169.254.x.x`）割当に10〜30秒かかります | `CuaLinkClient` が2.5秒間隔で自動リトライするため、そのまま待機します |
| **`.local` で名前解決できない** | グループポリシー等でmDNSが無効化されている場合があります | `cualink.ini` の `HostAddress` に操作元PCの IPv4 アドレス（`ipconfig` で確認した DHCP IP または `169.254.x.x`）を設定するか、`--host <IP>` を指定して起動します |
| **`Authentication error` / `TLS verification error` で終了する** | `TunnelToken` または `HostCertSha256` が一致していません（または別IPのClientが既に接続中） | 操作元PCの `cualink.ini` を対象PCへ再コピーします（v0.1.0 からの移行時は Host で `init` を再実行し、Host / Client 双方を v0.2.0 へ更新してください） |
| **ポート変更・exe 移動後に接続できない** | 変更前のポートまたは旧 exe パスのみ FW 許可されている可能性があります | `.\CuaLinkHost.exe fw add` を再実行してルール（`cualink-host-<port>`）を更新します |
| **書き込み保護USB等で実行した場合** | `cualink.ini` があるフォルダに一時フォルダを作成できません | `CuaLinkClient` は自動的に `%TEMP%` へ `.cualink-runtime-*` をフォールバック作成します |
| **UAC暗転画面が操作できない** | Windowsのセキュアデスクトップ上の UAC 確認画面そのものは High-IL でも操作できません | 昇格済みアプリ・インストーラ画面は High-IL 起動で操作可能です。UAC 確認画面そのものは人が承認してください（やむを得ない場合のみ一時的にレジストリ `PromptOnSecureDesktop=0` を使用し作業後に `1` へ戻します。これはOS設定変更を伴います） |
| **OS再起動を挟む作業** | 再起動で対象PC上のプロセスが終了します | 再起動後に再度 `CuaLinkClient.exe` を起動します |
| **画面ロック / スリープで操作停止** | ロック状態ではUIA取得・入力が停止します | リモート操作中は画面ロックおよびスリープに移行しない電源設定にします |
| **複数台の同時並列操作** | 同一の `McpForwardPort`（`18080`）と `TunnelPort`（`9000`）は競合します | 対象PCごとにフォルダを分け、`TunnelPort` / `McpForwardPort` を変えて並列起動します（同一フォルダで `-c` のみ分けると `.agents/mcp_config.json` が上書きされます） |
