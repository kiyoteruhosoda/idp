# ARCHITECTURE

本プロジェクトの設計・レイヤー構成・命名規則をまとめる（DDD の実装パターン解説）。
操作手順は `OPERATIONS.md`、API 仕様は自動生成の OpenAPI（`/api/openapi.json`・Swagger UI `/api/docs`）を参照。

## レイヤー構成（DDD 4層）

依存方向は **Presentation → Application → Domain**。Infrastructure は Domain のトレイトを実装する
（依存性逆転、DIP）。単一バイナリクレート（lib + bin 構成、`src/lib.rs::run()` がブートストラップ）。

```
src/
  main.rs             # エントリポイント（lib.rs::run() を呼ぶだけ）
  lib.rs              # 起動シーケンス: 設定 → ログ → DB 接続 → スキーマ照合 → 鍵ブートストラップ → HTTP
  config.rs           # 設定（環境変数 > DB system_settings > 既定値）。生の env 参照は禁止
  telemetry.rs        # tracing の JSON 構造化ログ初期化

  domain/             # ビジネスロジック（フレームワーク・DB 非依存）
    user.rs client.rs auth_session.rs sso_session.rs authorization_code.rs signing_key.rs
    values.rs         # 文字列 enum（DB の VARCHAR+CHECK に対応する許可値の集中管理）
    pkce.rs           # PKCE S256 検証（純粋関数）
    repositories.rs   # リポジトリトレイト（DIP 境界）
    clock.rs password.rs rate_limit.rs   # 時刻・ハッシュ・レート制限の抽象
    password_policy.rs # パスワード要件（長さ・再利用・有効期限）と漏えい照合ポート（AP7）
    audit.rs          # 監査イベント型（設計仕様 §7）
    error.rs          # DomainError と OAuth/OIDC エラーコード

  application/        # ユースケース（トレイト越しに Infrastructure へ依存）
    register.rs       # ユーザー登録（§4.1）
    authorize.rs      # 認可リクエスト検証・SSO 復元・AuthSession 作成（§4.2）
    login.rs          # 認証・ロックポリシー・SSO 発行（§4.3）
    code_issuance.rs  # authorization code 発行の共通モジュール（§4.2/§4.3 で共用）
    token.rs          # client 認証・code 消費・PKCE 検証・トークン発行（§4.4, §5）
    userinfo.rs       # Access Token 検証と scope 別クレーム返却（§4.7）
    key_service.rs    # 署名鍵ブートストラップ・JWKS 構築
    audit.rs          # AuditService（tracing + audit_log テーブルへ二重出力）

  infrastructure/     # Domain トレイトの実装
    repositories/     # sqlx（MariaDB）実装。UUID=CHAR(36)、JSON カラムはバイト列で受けて parse
    jwt.rs            # RS256 署名・JWK 変換・検証キー生成
    crypto.rs         # 乱数トークン・SHA-256・AES-256-GCM（秘密鍵の暗号化保存）
    password.rs       # argon2 実装
    clock.rs          # SystemClock
    rate_limit.rs     # インメモリのログインレート制限（単一インスタンス前提）
    db.rs             # 接続プール（セッション TZ を UTC 固定）・スキーマ version 照合

  presentation/       # axum ハンドラ・ルータ・DTO
    router.rs         # ルータ集約（merge/nest）・ミドルウェア適用
    handlers/         # エンドポイント別ハンドラ（authorize/login/token/userinfo/discovery/…）
    state.rs          # AppState（依存注入の組み立ては AppState::build に集約）
    dto.rs            # 〇〇Request / 〇〇Response（serde + utoipa::ToSchema）
    cookies.rs        # Cookie 読み書き（HttpOnly/Secure/SameSite=Lax/Path=/）
    correlation.rs    # correlation_id（x-request-id）ミドルウェア
    i18n.rs           # fluent によるログイン画面の翻訳（en/ja）
    openapi.rs        # utoipa の ApiDoc（OpenAPI 生成の唯一の出所）
    error.rs          # ApiError → HTTP ステータス/JSON 変換
```

## 実装パターン

- **DIP 境界はトレイト**: `domain/repositories.rs` の各トレイト（`UserRepository` 等）と
  `Clock` / `PasswordHasher` / `LoginRateLimiter`。Application 層はこれらのみに依存し、
  `Arc<dyn Trait>` でコンストラクタ注入する。組み立ては `AppState::build` に集約。
- **axum への注入**: ハンドラは `State<AppState>`（または `FromRef` による部分注入）で
  サービスを受け取る。リクエスト由来の値は extractor（`Query` / `Form` / `Json`）で受ける。
- **DTO と Domain の分離**: serde DTO から直接 Domain モデルを作らず、Application 層の
  Command（`RegisterCommand` 等）へ詰め替える。
- **列挙の集中管理**: DB は `VARCHAR` + `CHECK`、Rust 側は `domain/values.rs` の
  `string_enum!` で許可値を一元管理（DB ネイティブ ENUM は使わない）。
- **時刻**: 常に UTC。取得は `Clock` トレイト越し（テストで固定実装に差し替える）。
  JWT の `exp` 検証も `Clock` 経由で自前判定する（±60 秒のスキュー許容）。
- **秘匿値の保存**: authorization code / SSO session_id は平文を DB に置かず
  `SHA-256` ハッシュのみ保存。署名秘密鍵は AES-256-GCM で暗号化（鍵は DB 外 = 環境変数）。
- **識別子**: DB キーに使うランダム識別子（`auth_sessions.id`・session_id）は
  ci 照合下でも厳密一致になるよう小文字 16 進で生成する（`crypto::random_hex`）。
- **CPU バウンド処理の退避**: 実行時間の長い同期 CPU 処理（RSA 鍵生成）は非同期タスクの中で直接
  呼ばず、`tokio::task::spawn_blocking` で blocking プールへ退避する。ワーカースレッド上で実行すると
  そのスレッドに載っている他の全 future（HTTP リクエスト処理・DB I/O・排他区間を保持したタスク）が
  完了まで進まず、並走数がワーカー数を超えるとランタイム全体が停止する。

## 集約の作り方（AuthSession を例に）

状態を持つドメインの型は、**公開フィールドを持たない集約**として作る。`domain/auth_session.rs`
（認可フローの一時状態）がその見本である。

```
AuthSession（集約ルート。フィールドは非公開）
 ├─ AuthorizationRequest   受理済みの認可要求（値オブジェクト。domain/authorization_request.rs）
 │   └─ PkceChallenge
 ├─ PendingHandoff         未交換の単回ハンドル（交換すると消える）
 └─ AuthenticationProgress Anonymous → PasswordVerified → Authenticated(Authentication)
```

- **生成の口を絞る。** 新しい値は検証を通る口からしか作れない（`AuthorizationRequest::accept`・
  `AuthSession::start`）。永続化からの復元は `reconstitute(〇〇Parts)` に分け、`Parts` は
  Infrastructure と試験のためだけに公開する（検証済みの値として扱う）。
- **状態は意図を表すメソッドで変える。** `exchange_handoff` / `record_password_verification` /
  `complete_authentication` は集約を書き換え、**変更を表す値**（`HandoffExchange` など）を返す。
  リポジトリはその値を受け取って**1 文で**永続化する（`save_〇〇`）。変更の中身は集約が決め、
  書き込みの原子性（条件付き UPDATE・id の付け替えとの同時性）はリポジトリが持つ。
- **問いも集約に置く。** 「第二段を待っている利用者は誰か」「同意が code を発行する根拠はあるか」は
  列の組み合わせで判定せず、`password_verified_user()` / `completed_authentication()` に聞く。
- **秘密は型で分ける。** 平文（`AuthSessionId`・`HandoffHandle`）とハッシュ（`〜Hash`）は別の型で、
  平文は `Debug` に出ず、リポジトリはハッシュしか受け取らない。
- **同じ形の集約**: `domain/authorization_code.rs`（AuthorizationCode）も同じ作り。`issue` で発行し、
  消費（単回・期限・テナント）はリポジトリの条件付き UPDATE、照合（相手・`redirect_uri`・PKCE）は
  `redeem` が持つ。
- **試験の保存先はメモリ上の実装を共有する**（`infrastructure/repositories/in_memory_auth_session.rs`）。
  書き込みは sqlx 実装の UPDATE と同じ規則（旧い id の行を、記録された列だけ書き換える）で行う。

## 経路をまたぐ手順の置き場所

複数のログイン経路が同じ手順を踏むところは、経路ごとに写さず Application 層の 1 つのサービスに置く。
結論をどう画面へ返すか（各経路の `〇〇Outcome`）だけを経路に残す。

| 手順 | 置き場所 |
|---|---|
| 認証ポリシーの評価の材料集め（宛先の読み替え・既定の効果・有効なポリシー） | `authentication_policy_gate::AuthenticationPolicyGate` |
| 認証の前半（回数制限 → 利用者を引く → ロックと無効 → パスワードの照合 → 失敗回数を数える・0 に戻す）。回数制限の監査と、入れない口座の断り方（時間をそろえる照合と監査）はどの入口でも同じ。入口ごとの違いは `Attempt::client_id` だけ | `credential_check::CredentialCheck` |
| 2 段目の番号の照合（TOTP・回復コード・ワンタイムコード。OIDC のサインインと、ポータル・管理画面の両方）と、直接のサインイン（ポータル・管理画面）でパスワードの後に渡す署名付きの札。札にはどちらの入口のものかが入り、片方の札はもう片方で通らない。間違いを数えるのは前半と同じ `CredentialCheck::count_failure`。OIDC の 2 段目とパスキーのサインインも、回数制限は `CredentialCheck::admit` を通る | `second_factor_check::SecondFactorCheck` |
| 認証が成立した後（SSO の確立 → 認証の記録 → 同意 → code 発行）。ポータルと管理画面は認可の流れを持たないので、SSO の確立（`establish_sso`）だけを使う | `sign_in_completion::SignInCompletion` |
| 全端末からのサインアウト（SSO セッションを消す → リフレッシュトークンを失効 → 未使用の認可コードを失効。3 つとも必ず試す）。呼び出し元ごとの違いは `SessionToKeep`（本人のパスワード変更だけ今のセッションを残す）と `sign_out`／`sign_out_or_fail`（失敗を記録して進むか、最初の失敗を返すか）で表す。失効のあとで RP へ「止めた」と知らせる（`sign_out_or_fail` は全部失効できたときだけ）。監査は呼び出し元に残す | `sign_out_everywhere::SignOutEverywhere` |
| 自分の SSH 鍵と登録端末の画面が、操作の前に確かめる 2 つ（今の SSO セッションが有効で本人が使える状態か・数分以内にパスキーで確かめたか。ADR-0071） | `signed_in_session::SignedInSessions` |
| 組織のメールの経路でメールを送る（その組織の SMTP → 全体の SMTP → なし。ADR-0058 §8）。メールの確認・招待・パスワードのリセット・メールの使い捨て番号の 4 つが使う。経路が無いとき・送れなかったときの扱いはメールごとに違うので呼び出し元に残す | `tenant_mailer::TenantMailer` |
| パスワードの置き換え（方針で確かめる → ハッシュ → 読んだときのハッシュのままなら書き換え → 履歴に残す）。本人の変更・OIDC／ポータル／管理画面の強制変更・リセットのリンクの 5 か所が使う。書き換えに負けたとき（同時に別の変更が入ったとき）に何と返すかは入口ごとに違うので、呼び出し元が決める | `password_replacement::PasswordReplacement` |
| パスワードの置き換え（方針で確かめる → ハッシュ → 読んだときのハッシュのままなら書き換え → 履歴に残す）。本人の変更・OIDC／ポータル／管理画面の強制変更・リセットのリンクの 5 か所が使う。書き換えに負けたとき（同時に別の変更が入ったとき）に何と返すかは入口ごとに違うので、呼び出し元が決める。管理者の再発行（方針を見ず、次に変更が要る印を付ける）も `replace_by_admin` で使う | `password_replacement::PasswordReplacement` |
| 利用者の 2 段目の認証をすべて外す（TOTP・パスキー・登録簿の行。登録簿には回復コードとメールの使い捨て番号も入る）。一部だけ外すと古い回復コードなどが使えたまま残るので、まとめて外す | `second_factor_removal::SecondFactorRemoval` |
| code の発行と、アプリの利用可否の判定（ADR-0054） | `code_issuance::CodeIssuanceService` |
| トークンの署名（今の署名鍵とそのアルゴリズム・種類ごとの `typ`・テナントごとの `iss`・種類ごとの有効期間 `TokenLifetimes`）。`/token` の 3 つのグラントと、SSO から換える管理トークンが使う。時計は持たない（呼び出し元が 1 回取った「今」を使う） | `token_signer::TokenSigner` |
| `/token` のクライアントの確かめ（client_id を決める → 有効なクライアントか → 認証 → 失敗を監査）。3 つのグラントが使う | `token::TokenClientVerifier` |
| 同意済みかの判定 | `consent::consent_is_granted` |

順序に意味がある手順は、前の段の結果を次の段の引数にして型で守る（`continue_authorization` は
`establish_sso` が返した `EstablishedSso` を受け取る ——SSO を保存する前に認証を記録できない）。

## 引数の多いコンストラクタ

引数が多すぎる（clippy のしきい値 5 を超える）コンストラクタに印を残している理由は [CONSTRUCTOR_ARGUMENTS.md](CONSTRUCTOR_ARGUMENTS.md) の表にまとめてある。印を足す前・依存を足して 6 個以上になる前に見る。

## 命名規則

- スキーマ: `〇〇Request`（Deserialize） / `〇〇Response`（Serialize）。
- ユースケースは `〇〇Service`＋`〇〇Command`／`〇〇Outcome`。
- ドメイン語彙（ユビキタス言語）を使う。`util` / `helper` は作らない。

## 横断関心

- **監査ログ（§7）**: `AuditService` が全イベントを tracing（JSON）と `audit_log` テーブルへ
  二重出力する。`correlation_id` は `presentation/correlation.rs` のミドルウェアが
  リクエスト単位で採番（`x-request-id`）し、HTTP → ユースケース → 監査イベントを一気通貫で追跡する。
- **CSRF**: ログインフォームのトークンは `SHA-256("csrf:" + auth_session_id)` を埋め込み、
  POST 時に Cookie から再計算して照合する（同期トークン方式。サーバ側の追加保存は不要）。
- **ロック/レート制限**: username 単位は `users.failed_login_count`／`locked_until`
  （連続 10 回失敗 → 15 分）。IP 単位は `LoginRateLimiter`（MVP はインメモリ実装）。
- **スキーマ整合**: 起動時に sqlx マイグレーション version と `_sqlx_migrations` を突合し、
  DB が期待未満なら fail-fast（ADR-0004。適用そのものは行わない）。
