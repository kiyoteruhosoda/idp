//! Resolving one setting from the environment, a file or the default, and remembering where it came from.

use super::*;

pub(super) struct ConfigResolver<'a> {
    pub(super) db_settings: &'a HashMap<String, String>,
}

impl<'a> ConfigResolver<'a> {
    pub(super) fn new(db_settings: &'a HashMap<String, String>) -> Self {
        Self { db_settings }
    }

    /// Resolves the effective value. Precedence is "default < ENV < DB".
    ///
    /// Only `DbManaged` keys prefer the DB (the idea that it can later be overridden in the DB).
    /// Others (`EnvLocked` / undefined keys) look only at ENV without consulting the DB. If neither DB nor ENV has it,
    /// `None` (the caller falls back to the default).
    pub(super) fn optional_string(&self, key: &str) -> Option<String> {
        let db_allowed = runtime_setting_definition(key)
            .map(|def| def.owner == SettingOwner::DbManaged)
            .unwrap_or(false);
        // For DB-managed keys the DB value takes top priority (overrides ENV).
        if db_allowed {
            if let Some(v) = self.db_settings.get(key).filter(|v| !v.is_empty()) {
                return Some(v.clone());
            }
        }
        env_lookup(key)
    }

    pub(super) fn string(&self, key: &str, default: &str) -> String {
        self.optional_string(key)
            .unwrap_or_else(|| default.to_string())
    }

    pub(super) fn parse<T>(&self, key: &str, default: T) -> anyhow::Result<T>
    where
        T: std::str::FromStr,
        T::Err: std::fmt::Display,
    {
        match self.optional_string(key) {
            Some(v) => v
                .parse::<T>()
                .map_err(|e| anyhow::anyhow!("invalid value for {key}: {e}")),
            None => Ok(default),
        }
    }

    /// Returns the source of the effective value (same precedence as [`optional_string`]: default < ENV < DB).
    pub(super) fn source(&self, key: &str) -> SettingSource {
        let db_allowed = runtime_setting_definition(key)
            .map(|def| def.owner == SettingOwner::DbManaged)
            .unwrap_or(false);
        // For DB-managed keys, a DB value, if present, is effective (takes precedence over ENV).
        if db_allowed
            && self
                .db_settings
                .get(key)
                .filter(|v| !v.is_empty())
                .is_some()
        {
            return SettingSource::Db;
        }
        if env_lookup(key).is_some() {
            return SettingSource::Env;
        }
        SettingSource::Builtin
    }

    pub(super) fn safety_status(
        &self,
        key: &str,
        default_risk: DefaultRisk,
    ) -> SettingSafetyStatus {
        match key {
            "KEY_ENCRYPTION_KEY" if env_lookup(key).is_none() => SettingSafetyStatus::NeedsAction,
            "INTERNAL_SERVICE_TOKEN" if env_lookup(key).is_none() => {
                SettingSafetyStatus::NeedsAction
            }
            "CSRF_SECRET" if env_lookup(key).is_none() => SettingSafetyStatus::NeedsAction,
            "COOKIE_SECURE" => match self.optional_string(key) {
                Some(v) if v.eq_ignore_ascii_case("false") => SettingSafetyStatus::NeedsAction,
                None => SettingSafetyStatus::NeedsAction,
                _ => SettingSafetyStatus::Safe,
            },
            "HSTS_MAX_AGE" => match self.optional_string(key) {
                Some(v) if v != "0" => SettingSafetyStatus::Safe,
                _ => SettingSafetyStatus::NeedsAction,
            },
            _ if default_risk == DefaultRisk::Dangerous
                && self.source(key) == SettingSource::Builtin =>
            {
                SettingSafetyStatus::NeedsAction
            }
            _ => SettingSafetyStatus::Safe,
        }
    }

    pub(super) fn safety_reason(&self, key: &str, default_risk: DefaultRisk) -> String {
        match key {
            "KEY_ENCRYPTION_KEY" | "INTERNAL_SERVICE_TOKEN" | "CSRF_SECRET"
                if env_lookup(key).is_none() =>
            {
                "開発用の既知 secret が使われています。環境変数でランダム値を設定してください。".to_string()
            }
            "COOKIE_SECURE" if self.safety_status(key, default_risk) == SettingSafetyStatus::NeedsAction => {
                "Cookie Secure が無効または組み込み既定です。HTTPS 配置では true にしてください。".to_string()
            }
            "HSTS_MAX_AGE" if self.safety_status(key, default_risk) == SettingSafetyStatus::NeedsAction => {
                "HSTS が無効です。HTTPS 配置では正の max-age を設定してください。".to_string()
            }
            _ if self.source(key) == SettingSource::Builtin && default_risk == DefaultRisk::Dangerous => {
                "危険な組み込み既定値が使われています。環境変数または DB 管理値で上書きしてください。".to_string()
            }
            _ if self.source(key) == SettingSource::Builtin && default_risk == DefaultRisk::Review => {
                "組み込み既定値です。配置環境に適しているか確認してください。".to_string()
            }
            _ => "現在の出所では要対応項目は検出されていません。".to_string(),
        }
    }

    pub(super) fn resolved_settings(&self) -> Vec<ResolvedSetting> {
        RUNTIME_SETTING_DEFINITIONS
            .iter()
            .map(|def| ResolvedSetting {
                key: def.key.to_string(),
                owner: def.owner,
                source: match def.owner {
                    SettingOwner::Builtin => SettingSource::Builtin,
                    SettingOwner::EnvLocked | SettingOwner::DbManaged => self.source(def.key),
                },
                secret: def.secret,
                restart_required: def.restart_required,
                default_risk: def.default_risk,
                status: self.safety_status(def.key, def.default_risk),
                reason: self.safety_reason(def.key, def.default_risk),
                value: (!def.secret)
                    .then(|| {
                        self.optional_string(def.key)
                            .or_else(|| def.default_value.map(str::to_string))
                    })
                    .flatten(),
                default_value: (!def.secret)
                    .then(|| def.default_value.map(str::to_string))
                    .flatten(),
                description: def.description.to_string(),
            })
            .collect()
    }
}
