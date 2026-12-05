//! Keys, log retention, limits of the token endpoint, headers and alerts.

use crate::domain::system_setting::*;

pub(super) const ROWS: &[SettingDefinition] = &[
    // Shared keys whose cookie attributes must match between api and web (MT26 / ADR-0013). Both
    // services receive the DB value through the same route (api's /internal/runtime-settings), so
    // attributes do not diverge even when DB-managed. When unset, each service derives the default
    // from **the scheme of its own public origin** (ADR-0012 §2).
    SettingDefinition {
        key: "COOKIE_SECURE",
        scope: SettingScope::Global,
        shared_with_web: true,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Dangerous,
        kind: SettingKind::Boolean,
        default_value: None,
        description: "セッション Cookie に `Secure` 属性を付けるか。HTTPS 配置では `true` 必須。\
                      api・web の両方が使うため、変更の反映には両サービスの再起動が必要。",
    },
    SettingDefinition {
        key: "KEY_ENCRYPTION_KEY",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::EnvLocked,
        secret: true,
        restart_required: true,
        default_risk: DefaultRisk::Dangerous,
        kind: SettingKind::Text,
        default_value: None,
        description: "署名鍵（SigningKeys.private_key_encrypted）を暗号化する 32 バイト鍵。\
                      DB 内 secret の復号に必要な bootstrap 値のため DB 上書き不可。",
    },
    SettingDefinition {
        key: "KEY_ROTATION_LEAD_DAYS",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::UnsignedInteger,
        default_value: Some("30"),
        description: "署名鍵ローテーションの先行日数。`not_after` のこの日数前に後継鍵を公開する。",
    },
    SettingDefinition {
        key: "KEY_ROTATION_PUBLISH_LEAD_HOURS",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::UnsignedInteger,
        default_value: Some("24"),
        description: "後継鍵を JWKS へ公開してから署名に使い始めるまでの時間。\
                      JWKS をキャッシュしている RP が新しい kid を取り込む猶予。\
                      0 にすると公開と同時に署名へ切り替わる（キャッシュを持つ RP の検証が落ちうる）。",
    },
    SettingDefinition {
        key: "APP_LOG_RETENTION_DAYS",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::UnsignedInteger,
        default_value: Some("30"),
        description: "エラー・警告ログ（`log` テーブル）の保持日数。これより古い行は定期的に削除する。\
                      `0` を指定すると削除しない（テーブルが際限なく増えるため、外部でログを退避して \
                      いる場合にのみ選ぶこと）。",
    },
    SettingDefinition {
        key: "AUDIT_LOG_RETENTION_DAYS",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::UnsignedInteger,
        default_value: Some("0"),
        description: "監査ログ（`audit_log` テーブル）の保持日数。これより古い行は定期的に削除する。\
                      既定の `0` は**削除しない**。監査ログの保存期間は法令・契約で決まる運用側の \
                      判断であり、既定値で消し始めてよいものではないため、明示的に指定したときだけ \
                      削除する。",
    },
    SettingDefinition {
        key: "TOKEN_ENDPOINT_MAX_CONCURRENCY",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::UnsignedInteger,
        default_value: Some("8"),
        description: "`/token`・`/introspect`・`/revoke` を同時に処理する最大数（SEC10）。この 3 つは \
                      client_secret を Argon2id（19 MiB）で照合するため、上限がピークメモリ \
                      （上限 × 19 MiB）と CPU を決める。溢れた要求は待たせず 503 で落とす。\
                      `0` は無制限（メモリ増幅型 DoS に対する防御線が無くなるため非推奨）。",
    },
    SettingDefinition {
        key: "TOKEN_ENDPOINT_RATE_LIMIT_MAX_REQUESTS",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::UnsignedInteger,
        default_value: Some("300"),
        description: "`/token`・`/introspect`・`/revoke` の接続元 IP 単位のレート制限（SEC10）。\
                      単一の送信元が同時実行枠を占有して正規の RP を締め出すのを防ぐ。`0` は無効。\
                      接続元 IP が分かるとき（`TRUST_FORWARDED_HEADERS = true`）のみ効く。",
    },
    SettingDefinition {
        key: "TOKEN_ENDPOINT_RATE_LIMIT_WINDOW_SECS",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::UnsignedInteger,
        default_value: Some("60"),
        description: "`TOKEN_ENDPOINT_RATE_LIMIT_MAX_REQUESTS` を数えるウィンドウ（秒）。",
    },
    SettingDefinition {
        key: "API_DOCS_ENABLED",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::Boolean,
        default_value: Some("false"),
        description: "Swagger UI（`/api/docs`）と OpenAPI 文書（`/api/openapi.json`）を配信するか。\
                      既定は無効。api 面は公開されるため、有効にすると管理 API を含む全エンドポイントの\
                      仕様が無認証で読める（秘密は含まないが攻撃対象の把握を助ける）。開発・検証環境で\
                      のみ有効にすること。",
    },
    SettingDefinition {
        key: "CORS_ALLOWED_ORIGINS",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::Text,
        default_value: Some(""),
        description: "ブラウザからの越境アクセス（CORS）を追加で許可するオリジンのカンマ区切り \
                      （例 `https://app.example.com,https://admin.example.com`）。既定は空で、\
                      許可されるのはテナント内 public クライアントの `redirect_uris` から導いた \
                      オリジンだけ。公開メタデータ（`/.well-known/*`・`/saml/metadata`）は本設定に \
                      関わらず誰でも取得できる。api はブラウザ Cookie を読まないため \
                      `Access-Control-Allow-Credentials` は付けない。",
    },
    SettingDefinition {
        key: "EXPIRED_RECORD_PURGE_INTERVAL_SECS",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::UnsignedInteger,
        default_value: Some("3600"),
        description: "期限切れレコード（認可セッション・authorization code・refresh token・SSO \
                      セッション・失効 jti・パスキーチャレンジ・各種一時トークン）を掃除する間隔（秒）。\
                      いずれも期限を過ぎれば認証には使えないため、頻度は容量とレイテンシのための\
                      調整値である。`0` を指定すると掃除しない（表が際限なく増えるため非推奨）。",
    },
    SettingDefinition {
        key: "STEP_UP_MAX_AGE_SECS",
        scope: SettingScope::TenantOverridable,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: false,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::UnsignedInteger,
        default_value: Some("300"),
        description: "Step-up 認証（AP5）の再確認間隔（秒）。パスワード変更・認証器の追加削除などの \
                      重要操作は、直近の本人確認からこの秒数を超えていると本人確認をやり直させる。\
                      短くするほど盗まれたセッションで悪用できる窓が狭まり、長くするほど操作の \
                      たびの再入力が減る。",
    },
    SettingDefinition {
        key: "BACKCHANNEL_LOGOUT_MAX_ATTEMPTS",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::UnsignedInteger,
        default_value: Some("8"),
        description: "Back-channel logout 通知の再送上限回数。指数バックオフ（30 秒 → 最大 1 時間）で \
                      再試行し、この回数に達した通知は打ち切る（打ち切りの記録は残る）。`0` は \
                      「1 度も送らない」ではなく「送信を無効化する」意味になるため指定しないこと。",
    },
    SettingDefinition {
        key: "BACKCHANNEL_LOGOUT_POLL_INTERVAL_SECS",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::UnsignedInteger,
        default_value: Some("15"),
        description: "Back-channel logout 送信ワーカーが送信キューを確認する間隔（秒）。短くするほど \
                      通知が速く届くが、DB へのポーリングが増える。",
    },
    SettingDefinition {
        key: "BACKCHANNEL_LOGOUT_RETENTION_DAYS",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::UnsignedInteger,
        default_value: Some("7"),
        description: "Back-channel logout 送信キューの決着済み（送信成功・打ち切り）の行を保持する \
                      日数。これより古い行は定期的に削除する。`0` を指定すると削除しない。",
    },
    SettingDefinition {
        key: "TRUST_FORWARDED_HEADERS",
        scope: SettingScope::Global,
        // web uses the same gate too (SEC1). Since ADR-0018 the login entrance is web, and the IP
        // web assembles is passed in the body to api's rate limiter and audit log. If only web
        // trusted the headers unconditionally, api's gate would be bypassed on the login path
        // (evading IP rate limits, polluting the audit log).
        shared_with_web: true,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Review,
        kind: SettingKind::Boolean,
        default_value: Some("false"),
        description: "リバースプロキシの `X-Forwarded-For` / `X-Forwarded-Proto` を信頼するか。\
                      信頼できるプロキシ配下でのみ `true` にする（クライアント IP・スキーム判定に影響）。\
                      api と web の両方に効く。",
    },
    // Shared key whose security headers must match between api/web (MT26 / ADR-0013).
    SettingDefinition {
        key: "HSTS_MAX_AGE",
        scope: SettingScope::Global,
        shared_with_web: true,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Dangerous,
        kind: SettingKind::UnsignedInteger,
        default_value: Some("0"),
        description: "HSTS レスポンスヘッダの `max-age`（秒）。0 で HSTS を付与しない。HTTPS 配置では\
                      正の値を設定。api・web の両方が使うため、変更の反映には両サービスの再起動が必要。",
    },
    SettingDefinition {
        key: "SILENT_AUTH_FRAME_ANCESTORS",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::EnvLocked,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::Text,
        default_value: Some(""),
        description: "画面を出さずに試す往復（`prompt=none`）を枠（iframe）に入れてよい親（空白区切り。\
                      例 `https://*.nolumia.com`。task #888・ADR-0076）。各アプリが切れたログインを見えない枠で \
                      問い合わせて続けるための口で、`/authorize` と `/login` の引き継ぎの 302 にだけ効く。\
                      ほかの画面は枠に入れない。空なら枠を許さない。web も環境変数から同じ値を読む。",
    },
    SettingDefinition {
        key: "SECURITY_ALERT_WEBHOOK_URL",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::EnvLocked,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::Text,
        default_value: Some(""),
        description: "セキュリティの知らせ（登録していない端末でのログインなど。task #872）を送る \
                      Webhook の URL（nolumia notice の `POST /api/notices` と同じ形の JSON を送る）。\
                      空なら送らない。通信先なので環境変数でだけ決める（画面・DB から変えさせない）。",
    },
    SettingDefinition {
        key: "SECURITY_ALERT_WEBHOOK_TOKEN_FILE",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::EnvLocked,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::Text,
        default_value: Some(""),
        description: "セキュリティの知らせの Webhook に `Authorization: Bearer` で載せる鍵を読むファイルの \
                      パス（task #872）。値そのものは環境変数にも DB にも置かない。",
    },
];
