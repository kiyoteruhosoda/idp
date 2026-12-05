use super::*;

/// Unknown query values are not mapped to translation keys (PRG queries can carry arbitrary values from the browser,
/// and showing them as is would be a reflected display).
#[test]
fn only_known_banner_values_map_to_message_keys() {
    assert_eq!(
        saved_key_for("session-revoked"),
        Some("user-security-saved-session-revoked")
    );
    assert_eq!(
        saved_key_for("tokens-none"),
        Some("user-security-saved-tokens-none")
    );
    assert_eq!(saved_key_for("<script>"), None);
    assert_eq!(error_key_for("csrf"), Some("user-security-error-csrf"));
    assert_eq!(error_key_for("anything-else"), None);
}
