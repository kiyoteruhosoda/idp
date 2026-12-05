use super::*;
use time::macros::datetime;

fn at(hour: u32, minute: u32) -> OffsetDateTime {
    // 2026-08-05 is a Wednesday (weekday 3).
    datetime!(2026-08-05 00:00:00 UTC)
        + time::Duration::hours(i64::from(hour))
        + time::Duration::minutes(i64::from(minute))
}

fn ctx_with(
    ip: Option<&'static str>,
    now: OffsetDateTime,
    acr: &'static [String],
) -> AuthenticationContext<'static> {
    AuthenticationContext {
        application_id: None,
        user_id: Uuid::nil(),
        ip_address: ip,
        now,
        requested_acr: acr,
    }
}

#[test]
fn ipv4_cidr_matches_only_inside_the_range() {
    let range = IpRange::parse("192.0.2.128/25").unwrap();
    assert!(range.contains("192.0.2.130".parse().unwrap()));
    assert!(range.contains("192.0.2.255".parse().unwrap()));
    assert!(!range.contains("192.0.2.127".parse().unwrap()));
    assert!(!range.contains("192.0.3.130".parse().unwrap()));
}

#[test]
fn a_bare_address_is_a_single_host_range() {
    let range = IpRange::parse("203.0.113.7").unwrap();
    assert!(range.contains("203.0.113.7".parse().unwrap()));
    assert!(!range.contains("203.0.113.8".parse().unwrap()));
}

#[test]
fn ipv6_cidr_matches_on_the_prefix() {
    let range = IpRange::parse("2001:db8:abcd::/48").unwrap();
    assert!(range.contains("2001:db8:abcd:1::1".parse().unwrap()));
    assert!(!range.contains("2001:db8:abce::1".parse().unwrap()));
}

/// v4 and v6 are not matched across. Equating them would create gaps like
/// "coming via IPv6 escapes IPv4 deny ranges".
#[test]
fn address_families_do_not_cross_match() {
    let v4 = IpRange::parse("0.0.0.0/0").unwrap();
    assert!(!v4.contains("::1".parse().unwrap()));
}

#[test]
fn malformed_cidrs_are_rejected_at_validation_time() {
    assert!(IpRange::parse("192.0.2.0/33").is_err());
    assert!(IpRange::parse("not-an-ip").is_err());
    assert!(IpRange::parse("192.0.2.0/abc").is_err());
}

/// For requests without evaluation inputs, policies with network conditions do not match.
#[test]
fn a_network_condition_does_not_match_without_a_client_ip() {
    let conditions = PolicyConditions {
        ip_cidrs: vec!["10.0.0.0/8".to_string()],
        ..Default::default()
    };
    assert!(!conditions.matches(&ctx_with(None, at(12, 0), &[])));
    assert!(conditions.matches(&ctx_with(Some("10.1.2.3"), at(12, 0), &[])));
    assert!(!conditions.matches(&ctx_with(Some("192.0.2.1"), at(12, 0), &[])));
}

#[test]
fn a_time_window_matches_inside_the_range_only() {
    let window = TimeWindow {
        days: vec![],
        start_minute: 9 * 60,
        end_minute: 18 * 60,
        utc_offset_minutes: 0,
    };
    assert!(window.contains(at(9, 0)));
    assert!(window.contains(at(17, 59)));
    assert!(
        !window.contains(at(18, 0)),
        "the end time is exclusive (half-open interval)"
    );
    assert!(!window.contains(at(8, 59)));
}

/// A window crossing midnight (22:00-06:00) treats the next day's early morning as "the previous day's window" too. Getting this
/// wrong combined with weekday specification would make a window starting Friday 22:00 end at Saturday 00:00.
#[test]
fn a_window_that_crosses_midnight_keeps_the_starting_day() {
    let window = TimeWindow {
        days: vec![3], // Wednesday
        start_minute: 22 * 60,
        end_minute: 6 * 60,
        utc_offset_minutes: 0,
    };
    assert!(
        window.contains(at(23, 0)),
        "Wednesday 23:00 is inside the window"
    );
    // Thursday 02:00 is the continuation of "the window starting Wednesday".
    let thursday_early = datetime!(2026-08-06 02:00:00 UTC);
    assert!(window.contains(thursday_early));
    // Thursday 23:00 belongs to the window starting Thursday, so it does not match a Wednesday specification.
    let thursday_night = datetime!(2026-08-06 23:00:00 UTC);
    assert!(!window.contains(thursday_night));
}

#[test]
fn the_utc_offset_shifts_the_window() {
    // JST 09:00-18:00 = UTC 00:00-09:00.
    let window = TimeWindow {
        days: vec![],
        start_minute: 9 * 60,
        end_minute: 18 * 60,
        utc_offset_minutes: 540,
    };
    assert!(window.contains(at(1, 0)), "UTC 01:00 = JST 10:00");
    assert!(!window.contains(at(10, 0)), "UTC 10:00 = JST 19:00");
}

#[test]
fn requested_acr_matches_any_of_the_requested_values() {
    let conditions = PolicyConditions {
        requested_acr: vec!["urn:mace:incommon:iap:silver".to_string()],
        ..Default::default()
    };
    let requested = vec!["urn:mace:incommon:iap:silver".to_string()];
    assert!(conditions.matches(&ctx_with(
        None,
        at(12, 0),
        Box::leak(requested.into_boxed_slice())
    )));
    assert!(!conditions.matches(&ctx_with(None, at(12, 0), &[])));
}

#[test]
fn required_methods_are_satisfied_by_any_listed_method() {
    let requirement = RequiredMethods {
        methods: vec![AuthenticationMethod::WebAuthn, AuthenticationMethod::Totp],
        user_verification: false,
    };
    assert!(requirement.satisfied_by(&[AuthenticationMethod::Totp], false));
    assert!(requirement.satisfied_by(
        &[
            AuthenticationMethod::Password,
            AuthenticationMethod::WebAuthn
        ],
        false
    ));
    assert!(!requirement.satisfied_by(&[AuthenticationMethod::Password], false));
}

/// UV required means "even if the method matches, it does not pass without UV" (§12.2).
#[test]
fn user_verification_is_required_independently_of_the_method() {
    let requirement = RequiredMethods {
        methods: vec![AuthenticationMethod::WebAuthn],
        user_verification: true,
    };
    assert!(!requirement.satisfied_by(&[AuthenticationMethod::WebAuthn], false));
    assert!(requirement.satisfied_by(&[AuthenticationMethod::WebAuthn], true));
}

/// Method specification takes effect before MFA requirements. Otherwise a "WebAuthn required" user would pass with TOTP.
#[test]
fn a_specific_method_requirement_wins_over_require_mfa() {
    let mut specific = policy_for_test("specific", 10, PolicyEffect::RequireSpecificMethod);
    specific.effect_params = Some(RequiredMethods {
        methods: vec![AuthenticationMethod::WebAuthn],
        user_verification: false,
    });
    let mfa = policy_for_test("mfa", 1, PolicyEffect::RequireMfa);
    let decision = evaluate_policies(
        &[mfa, specific],
        &ctx_with(None, at(12, 0), &[]),
        DefaultPolicyEffect::Allow,
    );
    let PolicyDecision::RequireMethods { requirements } = &decision else {
        panic!("expected RequireMethods, got {decision:?}");
    };
    assert_eq!(requirements.len(), 1);
    assert_eq!(requirements[0].policy_code, "specific");
    assert!(decision
        .unmet_method_requirement(&[AuthenticationMethod::Totp], false)
        .is_some());
    assert!(decision
        .unmet_method_requirement(&[AuthenticationMethod::WebAuthn], true)
        .is_none());
}

/// **All** matching method specifications are held and all must be satisfied. Taking only the first would
/// break the convention "AND is expressed by splitting into 2 policies", letting one pass by satisfying just the higher-priority
/// one and ignoring the other.
#[test]
fn every_matching_method_requirement_must_be_satisfied() {
    let mut webauthn = policy_for_test("webauthn", 1, PolicyEffect::RequireSpecificMethod);
    webauthn.effect_params = Some(RequiredMethods {
        methods: vec![AuthenticationMethod::WebAuthn],
        user_verification: false,
    });
    let mut totp = policy_for_test("totp", 2, PolicyEffect::RequireSpecificMethod);
    totp.effect_params = Some(RequiredMethods {
        methods: vec![AuthenticationMethod::Totp],
        user_verification: false,
    });
    let decision = evaluate_policies(
        &[webauthn, totp],
        &ctx_with(None, at(12, 0), &[]),
        DefaultPolicyEffect::Allow,
    );
    let PolicyDecision::RequireMethods { requirements } = &decision else {
        panic!("expected RequireMethods, got {decision:?}");
    };
    assert_eq!(
        requirements.len(),
        2,
        "holds all matching method specifications"
    );

    // Satisfying only the higher-priority WebAuthn still leaves the TOTP requirement.
    let unmet = decision
        .unmet_method_requirement(&[AuthenticationMethod::WebAuthn], true)
        .expect("totp requirement is still unmet");
    assert_eq!(unmet.policy_code, "totp");
    // Satisfying both passes.
    assert!(decision
        .unmet_method_requirement(
            &[AuthenticationMethod::WebAuthn, AuthenticationMethod::Totp],
            true
        )
        .is_none());
}

/// Deny takes precedence even over method specifications (spec §9.3).
#[test]
fn deny_still_wins_over_a_specific_method_requirement() {
    let mut specific = policy_for_test("specific", 1, PolicyEffect::RequireSpecificMethod);
    specific.effect_params = Some(RequiredMethods {
        methods: vec![AuthenticationMethod::WebAuthn],
        user_verification: false,
    });
    let deny = policy_for_test("deny", 99, PolicyEffect::Deny);
    assert!(matches!(
        evaluate_policies(
            &[specific, deny],
            &ctx_with(None, at(12, 0), &[]),
            DefaultPolicyEffect::Allow
        ),
        PolicyDecision::Deny { .. }
    ));
}

/// ADR-0043 decision 1. Even with no policies and a default of allow, the reserved-word request alone makes it MFA.
/// Without this, "sending this value gives MFA" could not be published.
#[test]
fn the_reserved_word_requires_mfa_without_any_policy() {
    let requested = [ACR_MULTI_FACTOR.to_string()];
    assert!(matches!(
        evaluate_policies(
            &[],
            &AuthenticationContext {
                application_id: None,
                user_id: Uuid::nil(),
                ip_address: None,
                now: at(12, 0),
                requested_acr: &requested,
            },
            DefaultPolicyEffect::Allow
        ),
        PolicyDecision::RequireMfa { ref policy_code } if policy_code == BUILTIN_ACR_POLICY_CODE
    ));
}

/// Unknown strings remain merely "inputs to policy conditions" as before, so as not to break tenants writing
/// their own values in conditions.
#[test]
fn an_unknown_acr_value_requires_nothing_by_itself() {
    let requested = ["urn:example:loa2".to_string()];
    assert!(matches!(
        evaluate_policies(
            &[],
            &AuthenticationContext {
                application_id: None,
                user_id: Uuid::nil(),
                ip_address: None,
                now: at(12, 0),
                requested_acr: &requested,
            },
            DefaultPolicyEffect::Allow
        ),
        PolicyDecision::Allow { .. }
    ));
}

/// The RP's request does not vanish even with a method-specifying policy. Returning the method specification and stopping would
/// let the MFA requirement slip through whenever a single policy requires only `password`.
#[test]
fn the_reserved_word_survives_a_specific_method_policy() {
    let mut specific = policy_for_test("pwd-only", 10, PolicyEffect::RequireSpecificMethod);
    specific.effect_params = Some(RequiredMethods {
        methods: vec![AuthenticationMethod::Password],
        user_verification: false,
    });
    let requested = [ACR_MULTI_FACTOR.to_string()];
    let decision = evaluate_policies(
        &[specific],
        &AuthenticationContext {
            application_id: None,
            user_id: Uuid::nil(),
            ip_address: None,
            now: at(12, 0),
            requested_acr: &requested,
        },
        DefaultPolicyEffect::Allow,
    );
    // Password alone does not satisfy it (the second-factor requirement remains).
    assert!(decision
        .unmet_method_requirement(&[AuthenticationMethod::Password], false)
        .is_some());
    // Password + TOTP satisfies both.
    assert!(decision
        .unmet_method_requirement(
            &[AuthenticationMethod::Password, AuthenticationMethod::Totp],
            false
        )
        .is_none());
}

/// Deny takes precedence over reserved words (spec §9.3). It does not pass just because it was requested.
#[test]
fn deny_still_wins_over_the_reserved_word() {
    let deny = policy_for_test("deny-all", 1, PolicyEffect::Deny);
    let requested = [ACR_MULTI_FACTOR.to_string()];
    assert!(matches!(
        evaluate_policies(
            &[deny],
            &AuthenticationContext {
                application_id: None,
                user_id: Uuid::nil(),
                ip_address: None,
                now: at(12, 0),
                requested_acr: &requested,
            },
            DefaultPolicyEffect::Allow
        ),
        PolicyDecision::Deny { .. }
    ));
}

fn policy_for_test(code: &str, priority: i32, effect: PolicyEffect) -> AuthenticationPolicy {
    AuthenticationPolicy {
        id: Uuid::nil(),
        tenant_id: TenantId::from(Uuid::nil()),
        policy_code: code.to_string(),
        policy_name: code.to_string(),
        priority,
        enabled: true,
        effect,
        effect_params: None,
        conditions: PolicyConditions::default(),
        created_at: at(0, 0),
        updated_at: at(0, 0),
    }
}

/// `require_specific_method` is meaningless without a requirement (it would line up looking like `allow`).
#[test]
fn effect_params_must_match_the_effect() {
    assert!(AuthenticationPolicy::validate_effect_params(
        PolicyEffect::RequireSpecificMethod,
        None
    )
    .is_err());
    assert!(AuthenticationPolicy::validate_effect_params(
        PolicyEffect::RequireSpecificMethod,
        Some(&RequiredMethods::default())
    )
    .is_err());
    assert!(AuthenticationPolicy::validate_effect_params(
        PolicyEffect::Allow,
        Some(&RequiredMethods {
            methods: vec![AuthenticationMethod::Totp],
            user_verification: false,
        })
    )
    .is_err());
    assert!(AuthenticationPolicy::validate_effect_params(PolicyEffect::Deny, None).is_ok());
}
