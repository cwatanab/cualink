# CuaLink ブートストラップ配信機能 仕様書

## 1. 目的・設計方針

LANケーブル直結または閉域スイッチ環境において、USBメモリ等の物理メディアや事前ファイル転送手段を用いず、LANケーブル1本のみで操作元PC（Host）から操作対象PC（Client）へ `CuaLinkClient.exe`・`cua-driver.exe`・`cua-driver-uia.exe` を配布・起動し、接続設定（トークン類）をメモリ上でのみ受け渡し、終了後に展開ファイルを消去する。

- **追加FW設定ゼロ**: 既存の逆接続トンネル待受ポート（既定 `TCP 9000`）に HTTP / HTTPS 配信を多重化し、既存のファイアウォール受信ルール（`cualink-host-<port>`）のまま動作させる。
- **トークンをディスクに書かない**: `Token` / `TunnelToken` を含む接続設定はバンドルに含めず、昇格起動後の `CuaLinkClient.exe` が `HostCertSha256` ピン留め済みの TLS 1.2 上で1回だけ取得し、メモリ上でのみ保持する。対象PCのディスクには `cualink.ini` を一切作成しない。`cualink-host.pfx` も一切配信しない。
- **配信は最初の接続まで**: 逆接続トンネルの認証が1回成功した時点で、当該 Host プロセスのブートストラップ配信を恒久的に停止する。
- **環境非汚染**: 対象PCの `%TEMP%` 配下に一時展開して起動し、終了時の自己削除により、作業完了後に対象PCへファイルを残さない。
- **外部依存ゼロ**: `.NET Framework 4.8` 標準BCLおよび対象PCの Windows 標準機能（Windows PowerShell 5.1 / 7）のみで完結させる。

### 1.1 前提条件（信頼できる通信経路）

本機能は **Host と Client の間の通信経路が物理的に信頼できること**（LANケーブル直結、または第三者が接続・盗聴できない閉域スイッチ）を前提とする。

最初のワンライナー（Stage 1）は平文 HTTP で取得したスクリプトをそのまま実行するため、経路上の攻撃者はスクリプトを差し替えて、対象PC上で UAC 昇格付きの任意コードを実行させることができる。また平文の URL に含まれる PIN を盗聴できる。Stage 2 以降の証明書ピン留めは、**Stage 1 が改ざんされていないことを前提とした** Stage 2 以降の保護であり、Stage 1 自体の改ざんは防げない。

第三者が接続し得るネットワーク（社内LAN、共用スイッチ、無線LAN等）では本機能を使用せず、従来どおり物理メディア等で4ファイルを配置する運用とする。README にもこの前提を明記する。

---

## 2. 全体シーケンス

```mermaid
sequenceDiagram
    autonumber
    participant H as 操作元PC (CuaLinkHost.exe)
    participant PS as 対象PC (PowerShell)
    participant C as 対象PC (CuaLinkClient.exe)

    Note over H: CuaLinkHost.exe --bootstrap 起動<br/>6桁PIN生成・インメモリZIP構築・ワンライナー表示
    PS->>H: [Stage 1] GET http://<host>:9000/<pin>
    Note right of H: PIN定数時間照合<br/>(トークンを含まないローダー生成)
    H-->>PS: 200 OK (text/plain: Stage 1 PowerShellスクリプト)

    Note over PS: TcpClient + SslStream で<br/>HostCertSha256 ピン留め TLS 1.2 接続
    PS->>H: [Stage 2] GET https://<host>:9000/<pin>/bundle.zip
    H-->>PS: 200 OK (application/zip: Client + Driver + UIA Worker のみ)

    Note over PS: BundleSha256検証 → %TEMP%\cualink-boot-<id> 展開<br/>.cualink-boot マーカー作成
    PS->>C: Start-Process -Verb RunAs CuaLinkClient.exe --ephemeral ...
    Note over PS: 起動成功でPowerShell終了<br/>(UAC拒否・エラー時はその場で一時フォルダ削除)

    Note over C: .bootlock 取得・古い cualink-boot-* 掃除
    C->>H: [Stage 3] GET https://<host>:9000/<pin>/config (ピン留め TLS 1.2)
    H-->>C: 200 OK (text/plain: 接続設定) ※1回限り
    Note over C: 設定をメモリ上でのみ保持<br/>cua-driver.exe 隔離起動 (cua-driver-uia.exe を UIAccess ワーカーとして利用)

    C->>H: [Tunnel] TLS 1.2 逆接続 (:9000) + TunnelToken 認証
    Note right of H: 認証成功 → ブートストラップ配信を恒久停止
    H-->>C: AuthOk (Status: Connected)

    Note over C: 終了操作 (Ctrl+C / ウィンドウ閉鎖)
    Note over C: cua-driver / cua-driver-uia 停止 → .cualink-runtime削除 →<br/>デタッチcmd起動で cualink-boot-<id> 自己削除
```

---

## 3. CLI インターフェース仕様

### 3.1 `CuaLinkHost.exe` 追加オプション

`run` コマンド（既定コマンド）に以下のオプションを追加する。**未指定時はブートストラップ配信を完全に無効**とし、従来どおり TLS トンネル接続のみを受け付ける。

| オプション | 説明 |
| :--- | :--- |
| `-b, --bootstrap` | ブートストラップ配信を有効化して起動する。配信は**逆接続トンネルの認証が1回成功するまで**有効で、成功した時点で当該プロセスの配信を恒久停止する（以後のブートストラップ要求は `410 Gone`）。認証成功前であれば、ダウンロード失敗や UAC キャンセル後に同じワンライナーで再取得できる |

対象PCの再起動を挟む作業などで再配信が必要な場合は、`CuaLinkHost.exe` を再起動する（新しい PIN が発行される）。

#### Host 起動時の事前検証・コンソール出力

1. `CuaLinkHost.exe` と同じディレクトリ（`AppDomain.CurrentDomain.BaseDirectory`）に `CuaLinkClient.exe`・`cua-driver.exe`・`cua-driver-uia.exe` が存在することを検証する。いずれかが欠けている場合はエラーメッセージを出して終了コード `1` で終了する。
2. `HostService.IsFirewallRulePresent(cfg.TunnelPort)` を確認し、未登録の場合は `[WARN]` ログで `CuaLinkHost.exe fw add` の実行を案内する。
3. 前提条件（§1.1）を1行の `[WARN]` で表示する（例: `Bootstrap requires a trusted direct/closed network. Do not use on shared LANs.`）。
4. コンソールに以下のワンライナーを出力する（形式は §5.1）：
   - `cfg.HostAddress` を用いたコマンド
   - 有効なローカルネットワークインターフェース（Up かつ Loopback / Tunnel 以外）の IPv4 アドレスを用いたフォールバック用コマンド（インターフェース名を併記）

#### 配信停止時のログ

- トンネル認証成功により停止した場合: `Bootstrap disabled (tunnel authenticated)`
- PIN ロックアウトにより停止した場合: `[WARN] Bootstrap locked out (too many PIN failures)`。復旧には Host の再起動が必要。

### 3.2 `CuaLinkClient.exe` 追加オプション

| オプション | 説明 |
| :--- | :--- |
| `--ephemeral` | ブートストラップ用エフェメラルモード。`cualink.ini` を読まず、Host から接続設定をメモリ上に取得する。古い `cualink-boot-*` の掃除、および終了時（起動失敗を含む）の展開フォルダ自己削除を実行する |
| `--bootstrap-pin <pin>` | 接続設定取得に使う6桁PIN。`--ephemeral` 指定時は必須 |

`--ephemeral` 指定時は `--host`・`--tunnel-port`・`--cert-sha256`・`--bootstrap-pin` を必須とし、`-c/--config`・`--token`・`--tunnel-token` との併用はエラーとする。`--driver-port`・`--debug` は併用可。

---

## 4. プロトコル・エンドポイント仕様

### 4.1 `TunnelPort`（既定 `:9000`）先頭バイト多重化仕様

`--bootstrap` 指定時、`ReverseTunnelServer` は TCP 接続確立後、以下のとおり先頭バイトで分岐する。`--bootstrap` 未指定時は従来どおり先頭バイトを判定せず TLS ハンドシェイクへ進む（既存動作不変）。

| 段階 | 先頭バイト | 判定結果と遷移先 |
| :--- | :--- | :--- |
| 生 TCP 受信直後 | `'G'` (`0x47`) | **平文 HTTP リクエスト** → Stage 1 ハンドラへ委譲 |
| 生 TCP 受信直後 | `0x16` | **TLS 1.2 ハンドシェイク** (`TunnelTls.AuthenticateServerAsync`) へ進む |
| 生 TCP 受信直後 | 上記以外 | 不正接続として即時ソケット切断 |
| TLS 復号直後 | `0x01` (`Auth`) | **既存逆接続トンネル** (`TunnelSession`) へ遷移 |
| TLS 復号直後 | `'G'` (`0x47`) | **HTTPS リクエスト** → Stage 1 / 2 / 3 ハンドラへ委譲 |
| TLS 復号直後 | 上記以外 | 不正フレームとして即時ソケット切断 |

実装方針：

- **生 TCP 段階**は `Socket.Receive(buf, 0, 1, SocketFlags.Peek)` で先頭バイトを覗き見る（ストリームを消費しないため巻き戻し不要）。待ち時間は `5000ms` で、超過時は切断する。
- **TLS 復号後**は覗き見できないため、読み取った1バイトを先頭に戻す `PrependByteStream` で `SslStream` をラップして `TunnelSession` に渡す。トンネル通信の全データがこのラッパーを経由するため、`ReadAsync` / `WriteAsync` / `FlushAsync` / `Dispose` を内部ストリームへ正しく委譲し、先頭バイト返却後は追加コピーなしで素通しすること。
- **同時接続数の管理**: 先頭バイト判定と TLS ハンドシェイクが終わるまでは、既存の認証待ち上限（`MaxPendingAuthConnections = 8`）のカウント対象とする。HTTP / HTTPS リクエストと判定した時点で認証待ちカウントから外し、ブートストラップ専用の同時処理上限（`MaxBootstrapConnections = 2`）へ移す。上限超過時は即時切断する。これにより、遅い回線で Stage 2 の転送が長引いても本来のトンネル接続が枠不足で拒否されない。
- **配信停止後**（トンネル認証成功後・ロックアウト後）も多重化分岐は維持し、HTTP / HTTPS リクエストにはリクエストを解析せず固定の `410 Gone` / `403 Forbidden` を返して切断する。

### 4.2 HTTP / HTTPS エンドポイント仕様

共通制約：
- リクエストヘッダ最大長：`8192 bytes`、ヘッダ読み取りタイムアウト：`5000ms`
- レスポンス送信は `64 KiB` 単位で書き込み、1回の書き込みごとに `10000ms` のタイムアウトを適用する（バンドル全体に単一のタイムアウトは適用しない）
- 許可メソッド：`GET` のみ（他メソッドは `405 Method Not Allowed`）
- すべてのレスポンスに `Content-Length`、`Cache-Control: no-store`、`Connection: close` を付与する（`Transfer-Encoding: chunked` は使用しない）。

| エンドポイント | プロトコル | 正常応答 | 内容 |
| :--- | :--- | :--- | :--- |
| `GET /<pin>` または `GET /<pin>/` | HTTP (平文)<br>※HTTPSでも可 | `200 OK`<br>`text/plain; charset=utf-8` | Stage 1 PowerShell ローダースクリプト |
| `GET /<pin>/bundle.zip` | **HTTPS 必須**<br>※平文HTTPは `400` 拒否 | `200 OK`<br>`application/zip` | 実行ファイル3点のみの ZIP バンドル |
| `GET /<pin>/config` | **HTTPS 必須**<br>※平文HTTPは `400` 拒否 | `200 OK`<br>`text/plain; charset=utf-8` | 接続設定（INI形式）。**Host プロセスにつき1回限り** |

`/config` 応答の送信完了時、Host は取得元 IP をログに出力する（`Bootstrap config delivered to <ip>`）。2回目以降の要求は `410 Gone` とし、`[WARN] Bootstrap config was already delivered; rejected request from <ip>` を出力する。正規の Client が `410` を受けた場合は、第三者による先取りの可能性を示すエラーとして表示する（§6.2）。

#### PIN 照合と失敗カウント

- パスが `^/[0-9]{6}(/.*)?$` に一致する場合のみ PIN 照合を行い、不一致を失敗として数える。
- それ以外のパス（ブラウザが自動要求する `/favicon.ico` 等）は失敗に数えず `404 Not Found` を返す。
- PIN が一致しても下位パスが上表に該当しない場合は `404 Not Found` とする（失敗に数えない）。

#### エラー応答一覧

| ステータス | 発生条件 |
| :--- | :--- |
| `400 Bad Request` | 不正な HTTP リクエスト行・ヘッダ超過・平文 HTTP での `/bundle.zip` / `/config` 要求 |
| `403 Forbidden` | PIN 不一致、または5回失敗によるロックアウト後 |
| `404 Not Found` | PIN 形式でないパス、または PIN 一致後の未定義パス |
| `405 Method Not Allowed` | `GET` 以外の HTTP メソッド |
| `410 Gone` | トンネル認証成功により配信停止済み、または `/config` が配信済み |

### 4.3 `<resolvedHost>` 解決ルール

Stage 1 リクエスト受信時、HTTP `Host` ヘッダのホスト部（`:port` を除去したもの）を抽出する。PowerShell インジェクション防止のため `^[A-Za-z0-9.\-]+$`（最大253文字）に一致する場合のみ採用し、不一致またはヘッダ欠落時は受信ソケットの `LocalEndPoint.Address`（IPv4）へフォールバックする。

### 4.4 Stage 2 ZIP バンドル構造

Host 起動時にメモリ上で `System.IO.Compression.ZipArchive`（`CompressionLevel.Fastest`）を用いて1回だけ構築し、バイト列と SHA-256 ハッシュ（`BundleSha256`）を保持する。

| ZIP内エントリ名 | 生成元 |
| :--- | :--- |
| `CuaLinkClient.exe` | Host 実行フォルダの `CuaLinkClient.exe` |
| `cua-driver.exe` | Host 実行フォルダの `cua-driver.exe` |
| `cua-driver-uia.exe` | Host 実行フォルダの `cua-driver-uia.exe`（`cua-driver.exe` と同じフォルダへ展開する UIAccess ワーカー） |

> **バンドルには `cualink.ini`（トークン類）と `cualink-host.pfx` をいかなる場合も含めない。** バンドル自体は機密を含まず、ピン留め TLS とハッシュ検証は改ざん防止のために行う。

### 4.5 Stage 3 接続設定

`/config` の応答本文は、Host の有効設定（CLI 一時上書き値を含む `effectiveCfg`）を `CuaLinkConfig.Serialize()` で INI 形式の文字列にしたものとする（UTF-8、BOMなし）。既存の `Save(path)` はファイル書き込みと一体のため、文字列化部分を `Serialize()` に切り出し、`Save` はそれを利用する形に変更する。

Client 側は応答本文を `CuaLinkConfig.TryParseText(string)`（新規。既存 `TryLoad` の解析部分を切り出す）でメモリ上の `CuaLinkConfig` に変換する。ファイルには一切書き出さない。

---

## 5. Stage 1 PowerShell 仕様

Windows 10 / 11 の初期状態（Windows PowerShell 5.1、`ExecutionPolicy = Restricted`、IE初回設定未完了、システムプロキシ設定残存、既定TLSバージョン差異）で動作するよう、以下の仕様で生成する。

### 5.1 ワンライナー

`irm` はシステムのプロキシ設定を経由し、直結環境ではプロキシ設定が残っているだけで失敗するため、プロキシを無効化した `WebClient` を使用する。

```powershell
$w=New-Object Net.WebClient;$w.Proxy=$null;iex $w.DownloadString('http://MY-HOST.local:9000/482910')
```

### 5.2 ローダースクリプト

1. **機密情報の非含有**: スクリプト内に埋め込む値は `<resolvedHost>`、`<port>`、`<pin>`、`HostCertSha256`、`BundleSha256` のみとする。
2. **アセンブリ読込**: PS 5.1 では `ZipFile` が既定で読み込まれないため、`Add-Type -AssemblyName System.IO.Compression.FileSystem` を実行する。
3. **一時ディレクトリ作成**: `%TEMP%\cualink-boot-<16桁ランダム16進>` を新規作成し、直下にマーカーファイル `.cualink-boot`（内容は `<16桁ランダム16進>` の ASCII 文字列）を書き込む。
4. **ピン留め TLS 1.2 による取得**:
   - `HttpWebRequest` と証明書検証コールバックの組み合わせは、コールバックが別スレッドで呼ばれると PowerShell スクリプトブロックが実行できない（Runspace がない）ことがあるため使用しない。
   - 代わりに `Net.Sockets.TcpClient` で `<resolvedHost>:<port>` へ直接接続し（プロキシを経由しない）、`Net.Security.SslStream` の**同期版** `AuthenticateAsClient($host, $null, [Security.Authentication.SslProtocols]::Tls12, $false)` を呼ぶ。同期版では検証コールバックが呼び出し元スレッドで実行される。
   - 検証コールバックでは、サーバ証明書の `GetRawCertData()` の SHA-256 ハッシュ（小文字16進）が `HostCertSha256` と一致する場合のみ `$true` を返す（`.GetCertHashString()` は SHA-1 を返すため使用しない）。
   - `GET /<pin>/bundle.zip HTTP/1.1`、`Host`、`Connection: close` を送信し、ステータス行が `200` であること、`Content-Length` を確認したうえで本文を一時ディレクトリの `bundle.zip` へ書き出す。`200` 以外の場合はステータスを表示して例外とする（`410` は「配信停止済み。Host を再起動してください」と表示）。
5. **完全性検証と展開**:
   - `bundle.zip` の SHA-256 を算出し、`BundleSha256` と一致しない場合は例外とする。
   - `ZipFile::ExtractToDirectory` で一時ディレクトリへ展開後、`bundle.zip` を削除する。
6. **昇格起動とロールバック**:
   - `Start-Process -FilePath "$dir\CuaLinkClient.exe" -Verb RunAs -ArgumentList @('--ephemeral','--host',$h,'--tunnel-port',$port,'--cert-sha256',$fp,'--bootstrap-pin',$pin)` を実行する。引数値はすべて Host 側で検証済みの英数字・記号のみで構成され、空白を含まない。
   - `-Verb RunAs` 指定時は作業ディレクトリが指定どおりにならないため、Client は作業ディレクトリに依存せず `AppDomain.CurrentDomain.BaseDirectory` を基準に動作する。
   - UAC 拒否（`Start-Process` が例外を送出）や通信・検証エラーが発生した場合は `catch` 節で `$dir` を再帰削除し、エラー表示して終了する。

### 5.3 動作しない環境（制約として README に記載）

- AppLocker / WDAC により PowerShell が制限言語モード（ConstrainedLanguage）で動作する環境では、.NET 型の直接利用が拒否されるため本機能は使用できない。
- `irm|iex` 型の「ダウンロードして即実行」は、Microsoft Defender の AMSI 検査により不審な動作として検知・遮断される場合がある。その場合は物理メディア等による従来の配置を使用する。

---

## 6. エフェメラル実行・自動クリーンアップ仕様（対象PC側）

`CuaLinkClient.exe --ephemeral` で起動された場合、通常の `.cualink-runtime-<id>` 隔離に加えて以下を実行する。

### 6.1 起動処理の全体を自己削除で包む

自己削除は `RunClientAsync` の `finally` だけでなく、`Main` の**最外周**の `try/finally` で実行する。引数エラー、ドライバ不在、ポート使用中、設定取得失敗などの早期終了経路でも、展開フォルダが残らないようにする。

### 6.2 接続設定の取得

1. `https://<host>:<tunnel-port>/<pin>/config` へ、既存の `TunnelTls.AuthenticateClientAsync`（`HostCertSha256` ピン留め、TLS 1.2）を使って接続し、本文を取得する。タイムアウトは `10000ms`。
2. 本文を `CuaLinkConfig.TryParseText` でメモリ上に読み込み、`HostAddress` と `TunnelPort` を CLI 引数の `--host` / `--tunnel-port` で上書きする（Stage 1 で到達できたアドレスを優先するため）。`HostCertSha256` は CLI 引数の値と一致することを確認する。
3. 取得結果が `410 Gone` の場合は、`Connection settings were already retrieved by another client. Possible interception: restart CuaLinkHost and retry on a trusted network.` を表示して終了コード `1` で終了する。
4. 取得した設定は既存の `ClientCliOptions.TryLoadEffectiveConfig` と同じ検証（`Token` / `TunnelToken` / `HostCertSha256`）にかける。応答本文のバッファは解析後に破棄する。

### 6.3 排他ロック取得と前回残骸の掃除

1. 自己削除ガード条件（§6.4）を満たす場合、`baseDir\.bootlock` を `FileShare.None` で開いて終了まで保持する。
2. 以下の2か所の直下にある自分以外の `cualink-boot-*` フォルダを走査する：`baseDir` の親ディレクトリ、および `Path.GetTempPath()`（別アカウントで昇格した場合に両者は異なる）。
3. 各フォルダについて、§6.4 のガード条件を満たし、かつ次のいずれかに該当する場合に削除する：
   - `.bootlock` が存在し、排他オープンできる（過去の強制電源断等で残ったもの）
   - `.bootlock` が存在せず、フォルダ作成から10分以上経過している（UAC キャンセル後の削除失敗、起動直前の中断等で残ったもの）

### 6.4 自己削除の誤削除防止ガード条件

以下を**すべて**満たす場合のみ、フォルダの削除（自己削除・残骸掃除）を実行する。親ディレクトリが `%TEMP%` と一致することは条件にしない（UAC で別の管理者アカウントの資格情報を入力すると、昇格後プロセスの `%TEMP%` は展開先と異なるため）。

1. パスを `GetLongPathName` で長いパス形式に正規化したうえで判定する（ユーザー名が長い、または空白を含む場合に `GetTempPath()` が `C:\Users\FOOBAR~1\...` 形式を返すため）。
2. フォルダ名が `cualink-boot-` + 16桁の16進数（大小文字無視）であること。
3. フォルダおよびその中の全エントリがジャンクション / シンボリックリンク（`ReparsePoint`）でないこと。
4. マーカーファイル `.cualink-boot` が存在し、内容がフォルダ名の16桁16進数と一致すること。
5. フォルダ直下のエントリが許可リスト（`CuaLinkClient.exe`、`cua-driver.exe`、`cua-driver-uia.exe`、`bundle.zip`、`.cualink-boot`、`.bootlock`、`.cualink-runtime-*`）以外を含まないこと。
6. パスにシェルメタ文字（`" & | < > ^ % ! \r \n \0`）を含まず、末尾が `\` でないこと。

### 6.5 終了時の自己削除

- 実行タイミング: `cua-driver.exe`・`cua-driver-uia.exe` の終了、`.cualink-runtime-*` の削除、`.bootlock` の解放が完了した後、かつ `ConsoleShutdownGuard.MarkCleanupDone()` を呼ぶ直前（`[×]` ボタン閉鎖時の強制終了前）。早期終了経路では `Main` の最外周 `finally` で実行する（§6.1）。
- デタッチ削除プロセス:
  - Windows Job Object には**登録せず**、`WorkingDirectory = Environment.SystemDirectory`（削除対象フォルダのハンドル保持防止）、`UseShellExecute = false`、`CreateNoWindow = true` で `cmd.exe` を起動する。
  - 最大15回、`rmdir /s /q "<baseDir>"` を実行し、フォルダが消えた時点で終了する。リトライ間の待機は `ping -n 2 127.0.0.1 >nul`（約1秒）で行う（`timeout` コマンドはコンソール入力がないと失敗するため使用しない）。
- 再起動時削除による予備:
  - ログオフ・シャットダウン（`CTRL_LOGOFF_EVENT` / `CTRL_SHUTDOWN_EVENT`）で終了する場合、または削除プロセスの起動に失敗した場合に限り、`MoveFileEx(path, null, MOVEFILE_DELAY_UNTIL_REBOOT)` でフォルダ内の各ファイルとフォルダ自体を次回起動時の削除に登録する（Client は昇格済みのため登録できる）。通常終了時はレジストリに痕跡を残さないよう登録しない。

---

## 7. セキュリティ仕様まとめ

| 脅威 / リスク | 対策仕様 |
| :--- | :--- |
| **Stage 1 の改ざん（経路上の攻撃者）** | 技術的には防げない。**信頼できる通信経路（直結・閉域）での使用を前提条件とする**（§1.1）。Host 起動時に警告を表示し、README に明記する |
| **PIN の盗聴・総当たり** | `RandomNumberGenerator`（棄却サンプリング）による6桁PIN生成、定数時間比較（`FixedTimeEquals`）、PIN 形式パスへの通算5回の不一致で当該 Host プロセスの配信を恒久ロックアウト（`/favicon.ico` 等は数えない）。PIN を盗聴されても、取得できるのは機密を含まないバンドルと、1回限りの接続設定のみ |
| **接続設定（トークン）の先取り** | `/config` は Host プロセスにつき1回限り、ピン留め TLS 上でのみ配信。取得元 IP をログに出力し、2回目以降は `410` で拒否して警告。正規 Client 側でも `410` を先取りの兆候として表示する |
| **接続後の再取得** | 逆接続トンネルの認証が1回成功した時点で配信を恒久停止する |
| **ロックアウトによる妨害** | LAN 上の第三者が5回失敗させれば配信を止められる。前提条件（§1.1）の範囲では許容し、Host の再起動で復旧する |
| **バンドルの改ざん** | Stage 2 で `HostCertSha256` による証明書ピン留め＋ `BundleSha256` 整合性検証を実施 |
| **秘密鍵漏洩** | `cualink-host.pfx` はバンドル生成時に読み込まない。バンドルは実行ファイル3点固定 |
| **対象PC上のトークン残存** | `cualink.ini` を対象PCのディスクに一切作成せず、接続設定はメモリ上でのみ保持する |
| **展開ファイルの残存** | 早期終了を含む全経路で自己削除。強制終了・電源断の残骸は次回起動時に掃除し、ログオフ・シャットダウン時は再起動時削除で補完する |
| **誤削除** | マーカーファイル照合・フォルダ名形式・許可リスト・ReparsePoint 拒否・長いパス正規化を組み合わせたガード条件（§6.4） |
| **ダウンロード元の印（MotW）** | PowerShell のストリーム経由で書き出したファイルには `Zone.Identifier` が付与されないため、MotW に基づく実行時警告は表示されない。一方、Defender の AMSI 検査で遮断される場合がある（§5.3） |

---

## 8. 実装対象ファイルとテスト項目

### 実装・変更ファイル

- `src/CuaLinkHost/CuaLinkHost.csproj`, `src/CuaLinkClient/CuaLinkClient.csproj`, `src/CuaLink.Tests/CuaLink.Tests.csproj`: `System.IO.Compression` 参照追加
- `src/Shared/BootstrapService.cs`（新規）: PIN管理・ロックアウト・配信停止状態・`/config` 1回限り管理・ZIPバンドル生成・HTTP/HTTPSハンドラ・Stage 1スクリプト生成・`PrependByteStream`・ローカルIPv4列挙
- `src/Shared/CuaLinkCommon.cs`: `CuaLinkConfig.Serialize()` / `CuaLinkConfig.TryParseText()` の切り出し
- `src/Shared/TunnelTls.cs`: `AuthenticateServerAsync` の内部 `Stream` 指定オーバーロード追加
- `src/Shared/ReverseTunnelServer.cs`: `BootstrapService` オプション受け入れ、先頭バイト多重化分岐、ブートストラップ専用の同時処理上限、トンネル認証成功時の配信停止通知
- `src/Shared/RuntimeDirectoryManager.cs`: `cualink-boot-*` のロック・残骸掃除・ガード条件判定（長いパス正規化・マーカー照合・許可リスト）
- `src/CuaLinkHost/HostCliOptions.cs`, `src/CuaLinkHost/Program.cs`: `-b/--bootstrap` 解析・事前チェック・前提条件警告・ワンライナー出力
- `src/CuaLinkClient/ClientCliOptions.cs`, `src/CuaLinkClient/Program.cs`: `--ephemeral` / `--bootstrap-pin` 解析・併用チェック・接続設定のメモリ取得・最外周での自己削除・再起動時削除の予備
- `src/CuaLink.Tests/BootstrapTests.cs`（新規）, `src/CuaLink.Tests/Program.cs`: 単体・結合テスト追加
- `README.md`: ブートストラップ配信の使い方・前提条件・動作しない環境・CLIリファレンス追記

### 自動テスト項目（`CuaLink.Tests`）

1. `--bootstrap` 無効時に `:9000` へ HTTP リクエストを送っても即切断され、既存のトンネル接続が従来どおり動作すること
2. Stage 1 (`GET /<pin>`) が正常にスクリプトを返し、本文に `Token` / `TunnelToken` の値が含まれないこと
3. Stage 2 (`GET /<pin>/bundle.zip`) が平文 HTTP では `400` となり、ピン留め TLS でのみ取得でき、展開した3ファイルが Host 実行フォルダのものと一致し、`BundleSha256` が一致し、`cualink.ini` と `pfx` が含まれないこと
4. Stage 3 (`GET /<pin>/config`) が平文 HTTP では `400` となり、ピン留め TLS で1回だけ取得でき、2回目が `410` になること。取得した本文を `TryParseText` で解析した値が Host の有効設定と一致すること
5. 同一ポートで Stage 1 → 2 → 3 の後に `ReverseTunnelClient` が逆接続トンネルを確立してデータ往復でき、認証成功後のブートストラップ要求がすべて `410` になること
6. 認証成功前は Stage 1 / 2 を繰り返し取得できること
7. 誤った PIN を5回送信するとロックアウトされ、以後正しい PIN でも `403` になること。`/favicon.ico` 等の PIN 形式でないパスは何回送っても失敗に数えられず `404` になること
8. ブートストラップ専用の同時処理上限に達した状態でも、トンネル接続が確立できること
9. `PrependByteStream` 経由のトンネルで、大きなデータの往復と切断処理が既存と同等に動作すること
10. ガード条件判定: 短縮パス（8.3形式）の TEMP 配下でも正しく許可されること。フォルダ名不正・マーカー不一致・許可リスト外のファイル・ReparsePoint・シェルメタ文字を含むパスを確実に拒否すること
11. 残骸掃除: `.bootlock` が解放されたフォルダ、および `.bootlock` がなく10分以上経過したフォルダが削除され、ロック中のフォルダと10分未満のフォルダが残ること
12. `--ephemeral` の併用チェック（必須引数の欠落、`--config` / `--token` との併用がエラーになること）
13. 早期終了経路（設定取得失敗・ドライバ不在・ポート使用中）でも自己削除が実行されること（削除プロセスの起動部分は差し替え可能にしてテストする）
14. 生成した Stage 1 スクリプトを `powershell.exe` で実行する結合テスト（昇格起動部分はテスト用に差し替え、ダウンロード・ピン留め検証・ハッシュ検証・展開・マーカー作成・エラー時のロールバックを確認する）
