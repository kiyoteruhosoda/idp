//! Sign-in: lockout, the password policy, devices and what a tenant decides.

use crate::domain::system_setting::*;

pub(super) const ROWS: &[SettingDefinition] = &[
    // Account lockout policy (user authentication / auth policy spec §17). Makes the previously
    // hard-coded "10 failures / 15-minute lock" adjustable in operations. Applies uniformly to all
    // paths: OIDC login, portal login, and admin console login.
    SettingDefinition {
        key: "LOGIN_MAX_FAILED_ATTEMPTS",
        scope: SettingScope::TenantOverridable,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: false,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::UnsignedInteger,
        default_value: Some("10"),
        description: "アカウントロックまでの連続ログイン失敗の許容回数。成功でリセットされる。",
    },
    SettingDefinition {
        key: "LOGIN_LOCK_DURATION_SECS",
        scope: SettingScope::TenantOverridable,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: false,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::UnsignedInteger,
        default_value: Some("900"),
        description: "連続失敗でロックした際のロック時間（秒）。経過後は自動で再試行できる（恒久ロックはしない）。",
    },
    SettingDefinition {
        key: "LOGIN_MAX_LOCK_DURATION_SECS",
        scope: SettingScope::TenantOverridable,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: false,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::UnsignedInteger,
        default_value: Some("86400"),
        description: "段階的ロックの上限（秒。AP6）。ロック時間は失敗が重なるたびに \
                      `LOGIN_LOCK_DURATION_SECS` から倍々で伸び、この値で頭打ちになる。\
                      `LOGIN_LOCK_DURATION_SECS` 以下にすると段階化しない（従来どおりの固定時間）。",
    },
    // ── Password policy (AP7; spec §11.2) ────────────────────────────── Applies uniformly to
    // every path that sets a password (self-registration, forced change, self-service change,
    // reset).
    SettingDefinition {
        key: "PASSWORD_MIN_LENGTH",
        scope: SettingScope::TenantOverridable,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: false,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::UnsignedInteger,
        default_value: Some("8"),
        description: "新しいパスワードに要求する最小文字数（バイト長で判定する）。既存のパスワードは \
                      次の変更まで再判定されない。",
    },
    SettingDefinition {
        key: "PASSWORD_HISTORY_COUNT",
        scope: SettingScope::TenantOverridable,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: false,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::UnsignedInteger,
        default_value: Some("5"),
        description: "再利用を禁じる直近パスワードの数（**現行を含む**）。`1` は現行と同じ値だけを \
                      拒否し、`0` は履歴を見ない。退役したハッシュはこの件数だけ保持し、超えた分は \
                      削除する。",
    },
    SettingDefinition {
        key: "PASSWORD_MAX_AGE_DAYS",
        scope: SettingScope::TenantOverridable,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: false,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::UnsignedInteger,
        default_value: Some("0"),
        description: "パスワードの有効日数。経過後は**次のログインで**パスワード変更画面へ誘導する \
                      （ログイン自体は拒否しない）。`0` は無期限。設定時刻が未記録の利用者は \
                      アカウント作成時刻を起点に測る。",
    },
    SettingDefinition {
        key: "PASSWORD_BREACH_CHECK_ENABLED",
        scope: SettingScope::TenantOverridable,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: false,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::Boolean,
        default_value: Some("false"),
        description: "漏えい済みパスワードを拒否するか。有効にすると `PASSWORD_BREACH_API_BASE_URL` \
                      への外向き HTTPS が必要になる（送るのは SHA-1 の先頭 5 桁のみ。パスワードも \
                      利用者も渡らない）。照合先へ到達できないときは拒否せずに通す。",
    },
    SettingDefinition {
        key: "PASSWORD_BREACH_API_BASE_URL",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::Text,
        default_value: Some(crate::domain::password_policy::DEFAULT_BREACH_API_BASE_URL),
        description: "漏えい済みパスワードの照合先（k-匿名性のレンジ API）。`{base}/{接頭辞5桁}` を \
                      GET する。閉じた環境では互換のミラーを立ててここを向ける。",
    },
    SettingDefinition {
        key: "UNREGISTERED_DEVICE_ALERTS_ENABLED",
        scope: SettingScope::TenantOverridable,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: false,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::Boolean,
        default_value: Some("false"),
        description: "利用者が登録していない端末（ブラウザ）でログインしたとき、運用者の知らせの宛先へ \
                      知らせるか（task #872）。利用者は「アカウントのセキュリティ」→「端末」でいつも使う \
                      端末を登録でき、登録した端末では鳴らない。端末の登録・取り消し・期限切れもこれが \
                      有効なテナントだけ知らせる。送り先は `SECURITY_ALERT_WEBHOOK_URL`（環境変数）。\
                      出来事は有効・無効にかかわらず監査ログに残る。",
    },
    SettingDefinition {
        key: "REGISTERED_DEVICE_REQUIRED",
        scope: SettingScope::TenantOverridable,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: false,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::Boolean,
        default_value: Some("false"),
        description: "登録した端末からだけログインできるようにするか（task #916・ADR-0079）。有効にすると、\
                      この組織に属する利用者は、登録した端末（ブラウザ）か認証アプリの承認でしかログインを \
                      終えられない。登録していない端末で正しく入ろうとすると、パスキーで確かめてその端末を \
                      登録する画面へ進む（パスキーが無ければ入れない）。家の中か外かは見分けない。⚠ 有効に \
                      する前に、全員がいつもの端末を登録していることを確かめる（登録していない人が居るうちは \
                      有効にできない）。",
    },
    SettingDefinition {
        key: "SSH_KEYS_ENABLED",
        scope: SettingScope::TenantOverridable,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: false,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::Boolean,
        default_value: Some("false"),
        description: "利用者が「アカウントのセキュリティ」→「SSH の鍵」で sk 型の SSH 公開鍵を登録できるか \
                      （task #885。ADR-0072）。登録した鍵は、`idp.ssh-keys:read` を持つ機械クライアントが \
                      `GET /{tenant}/admin/ssh-keys` で読み、各機器へ配る。無効の組織では画面に出ず、口は空の \
                      一覧を返す（登録済みの鍵は消さない）。登録・取り消しは監査ログに残り、\
                      `SECURITY_ALERT_WEBHOOK_URL` があれば知らせる。",
    },
    SettingDefinition {
        key: "OUTBOUND_TRUSTED_HOSTS",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::Text,
        default_value: Some(""),
        description: "外へ送る要求（バックチャネルログアウト・外部 IdP）で、名前を引いた結果が内部の住所でも \
                      送ってよい名前（カンマ区切り。`example.com` は `*.example.com` も含む。task #585）。\
                      既定は空（内部の住所に引ける宛先へは送らない）。公開名が内側の前段へ引ける配置 \
                      （split DNS）でだけ、その公開ドメインを書く。",
    },
    SettingDefinition {
        key: "PASSWORD_BREACH_CHECK_TIMEOUT_SECS",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::UnsignedInteger,
        default_value: Some("3"),
        description: "漏えい照合の 1 リクエストの上限時間（秒）。超えたら拒否せずに通す（外部の \
                      不調でパスワード変更が止まらないようにする）。",
    },
    // Default effect when no authentication policy (authentication_policies) matches (same spec
    // §9.4).
    SettingDefinition {
        key: "AUTH_POLICY_DEFAULT_EFFECT",
        // Decided by the tenant (ADR-0058 §4). api reads the tenant's value on every lookup.
        scope: SettingScope::TenantOverridable,
        // ⚠ Not distributed to web (ADR-0058 §10). When the admin console (AP1) shows the default
        // effect above the list, it draws the tenant's value carried in api's list response. A
        // startup snapshot cannot represent per-tenant values.
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: false,
        default_risk: DefaultRisk::Review,
        kind: SettingKind::Choice(&[
            SettingChoice { value: "allow", locks_out: false },
            SettingChoice { value: "deny", locks_out: true },
        ]),
        default_value: Some("allow"),
        description: "認証ポリシーが 1 件も一致しない場合の既定動作（`allow` / `deny`）。`deny` にすると\
                      許可ポリシーを明示したクライアント・ユーザーしかログインできなくなるため注意。",
    },
    // How far the app assignment check goes (phased rollout of ADR-0054).
    SettingDefinition {
        key: "APPLICATION_ASSIGNMENT_ENFORCEMENT",
        // Decided by the tenant (ADR-0058 §4). Tenants whose rosters are ready can flip to
        // `enforce`.
        scope: SettingScope::TenantOverridable,
        // Not distributed to web (web's code never read it; ADR-0058 §10). The app list's "only
        // recording for now" is drawn from the tenant's value in api's response (`enforcement`).
        shared_with_web: false,
        owner: SettingOwner::DbManaged,
        secret: false,
        restart_required: false,
        default_risk: DefaultRisk::Review,
        kind: SettingKind::Choice(&[
            SettingChoice { value: "record_only", locks_out: false },
            SettingChoice { value: "enforce", locks_out: true },
        ]),
        default_value: Some("record_only"),
        description: "アプリの利用者割り当ての判定をどこまでやるか（`record_only` / `enforce`）。\
                      `record_only` は判定を走らせるが断らず、「割り当てが無いのに来た人」を監査ログ\
                      （`application.access_denied` の成功行）へ残す。**移行の漏れが無いことを\
                      ログで確かめてから** `enforce` にすること。⚠ `enforce` にした瞬間、名簿に\
                      載っていない利用者は「個別」のアプリへ入れなくなる。",
    },
];
