//! The authenticator app, and the values the service is locked to at start.

use crate::domain::system_setting::*;

pub(super) const ROWS: &[SettingDefinition] = &[
    SettingDefinition {
        key: "APP_APPROVER_PACKAGE_NAME",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::EnvLocked,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::Text,
        default_value: Some(""),
        description: "認証アプリ（「アプリで続ける」。task #892・ADR-0077）の Android のパッケージ名。\
                      空なら認証アプリの口は全部閉じる（404）。Key Attestation と assetlinks.json の両方に使う。",
    },
    SettingDefinition {
        key: "APP_APPROVER_SIGNING_CERT_SHA256",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::EnvLocked,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::Text,
        default_value: Some(""),
        description: "認証アプリの署名の証明書の SHA-256（`AB:CD:…` の形・カンマ区切りで複数可）。\
                      Key Attestation で受けるアプリと、assetlinks.json で App Link を許すアプリを決める。",
    },
    SettingDefinition {
        key: "APP_APPROVER_EXTRA_ATTESTATION_ROOTS_FILE",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::EnvLocked,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::Text,
        default_value: Some(""),
        description: "Google の根に加えて信じる Key Attestation の根（PEM の証明書のファイル）。\
                      ⚠ stg の確かめの台本のためだけに使い、本番では空にする。",
    },
    SettingDefinition {
        key: "APP_APPROVER_ALLOW_SOFTWARE_ATTESTATION",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::EnvLocked,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::Boolean,
        default_value: Some("false"),
        description: "ソフトウェアの鍵と、起動が検証されていない端末の鍵も受けるか。\
                      ⚠ stg の確かめの台本のためだけに使い、本番では false のままにする。",
    },
    SettingDefinition {
        key: "APP_APPROVER_INSTALL_URL",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::EnvLocked,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::Text,
        default_value: Some(""),
        description: "認証アプリの入手先（`https://` の URL）。App Link（`/app/approve`・`/app/enrolled`）が \
                      ブラウザで開かれたときの案内に、このリンクを出す。空ならリンクを出さない。",
    },
    SettingDefinition {
        key: "INTERNAL_SERVICE_TOKEN",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::EnvLocked,
        secret: true,
        restart_required: true,
        default_risk: DefaultRisk::Dangerous,
        kind: SettingKind::Text,
        default_value: None,
        description: "web→api の `/internal/*` 呼び出しを保護する共有トークン。api/web で一致必須のため DB 上書き不可。",
    },
    SettingDefinition {
        key: "CSRF_SECRET",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::EnvLocked,
        secret: true,
        restart_required: true,
        default_risk: DefaultRisk::Dangerous,
        kind: SettingKind::Text,
        default_value: None,
        description: "CSRF トークンを導出する HMAC 鍵（32 バイト）。api/web で一致必須のため DB 上書き不可。",
    },
    // Must be the same value in api (used as the other side's URL for redirects and mail links) and
    // web (used as its own origin for Secure decisions and absolute URL generation), so EnvLocked
    // (ADR-0012 §2; changed from DbManaged).
    SettingDefinition {
        key: "PUBLIC_WEB_BASE_URL",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::EnvLocked,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Review,
        kind: SettingKind::Text,
        default_value: None,
        description: "利用者がブラウザで開く web 画面の公開ベース URL。api は /authorize からログイン・\
                      同意画面への 302 とメールリンク生成に、web は自オリジンとして使う。api/web で\
                      一致必須のため DB 上書き不可。未設定なら issuer と同一オリジン。**ホスト名を\
                      変えると登録済みの Passkey が使えなくなる（WebAuthn の RP ID はこの URL の\
                      ホスト名から導出する。ADR-0019 決定 2）。**",
    },
    // EnvLocked because api/web cookie cleanup behavior must match (ADR-0012 §2).
    SettingDefinition {
        key: "COOKIE_DOMAIN",
        scope: SettingScope::Global,
        shared_with_web: false,
        owner: SettingOwner::EnvLocked,
        secret: false,
        restart_required: true,
        default_risk: DefaultRisk::Safe,
        kind: SettingKind::Text,
        default_value: None,
        description: "旧 ADR-0012 構成でブラウザに残った Domain 付きセッション Cookie\
                      （sso_session_id・auth_session_id）を掃除するための旧 Domain 値\
                      （例 `example.com`）。セッション Cookie は常に host-only で発行される\
                      （ADR-0018 決定 2・4）ため、移行期間だけ設定し、掃除が済んだら未設定へ戻す。\
                      未設定（既定）= 掃除なし。",
    },
];
