use super::*;
use time::macros::datetime;

fn fixed_now() -> OffsetDateTime {
    datetime!(2026-08-01 00:00:00 UTC)
}

fn tenant() -> TenantId {
    TenantId::from(Uuid::from_u128(0x0197_0000_0000_7000_8000_0000_0000_0001))
}

fn policy(
    code: &str,
    priority: i32,
    effect: PolicyEffect,
    conditions: PolicyConditions,
) -> AuthenticationPolicy {
    AuthenticationPolicy {
        id: Uuid::new_v4(),
        effect_params: None,
        tenant_id: tenant(),
        policy_code: code.to_string(),
        policy_name: code.to_string(),
        priority,
        enabled: true,
        effect,
        conditions,
        created_at: fixed_now(),
        updated_at: fixed_now(),
    }
}

/// The app used in conditions (fixed value for tests).
fn an_application() -> Uuid {
    Uuid::from_u128(0x0199_0000_0000_7000_8000_0000_0000_0001)
}

/// An app different from the one above.
fn another_application() -> Uuid {
    Uuid::from_u128(0x0199_0000_0000_7000_8000_0000_0000_0002)
}

fn ctx(user_id: Uuid, application_id: Option<Uuid>) -> AuthenticationContext<'static> {
    AuthenticationContext {
        application_id,
        user_id,
        ip_address: None,
        now: fixed_now(),
        requested_acr: &[],
    }
}

#[test]
fn no_policies_falls_back_to_default_effect() {
    let user = Uuid::new_v4();
    assert_eq!(
        evaluate_policies(&[], &ctx(user, None), DefaultPolicyEffect::Allow),
        PolicyDecision::Allow {
            matched_policy_code: None
        }
    );
    assert_eq!(
        evaluate_policies(&[], &ctx(user, None), DefaultPolicyEffect::Deny),
        PolicyDecision::Deny {
            policy_code: "(default)".to_string()
        }
    );
}

#[test]
fn empty_conditions_match_everything() {
    let user = Uuid::new_v4();
    let p = policy(
        "all",
        100,
        PolicyEffect::RequireMfa,
        PolicyConditions::default(),
    );
    assert_eq!(
        evaluate_policies(
            &[p],
            &ctx(user, Some(an_application())),
            DefaultPolicyEffect::Allow
        ),
        PolicyDecision::RequireMfa {
            policy_code: "all".to_string()
        }
    );
}

/// Spec §9.3: deny always takes precedence over allow and MFA (regardless of priority values).
#[test]
fn deny_wins_over_allow_and_mfa_regardless_of_priority() {
    let user = Uuid::new_v4();
    let policies = vec![
        policy(
            "allow-any",
            1,
            PolicyEffect::Allow,
            PolicyConditions::default(),
        ),
        policy(
            "mfa-any",
            2,
            PolicyEffect::RequireMfa,
            PolicyConditions::default(),
        ),
        policy(
            "deny-any",
            999,
            PolicyEffect::Deny,
            PolicyConditions::default(),
        ),
    ];
    assert_eq!(
        evaluate_policies(&policies, &ctx(user, None), DefaultPolicyEffect::Allow),
        PolicyDecision::Deny {
            policy_code: "deny-any".to_string()
        }
    );
}

/// Spec §9.3: additional authentication (MFA) policies take precedence over plain allow.
#[test]
fn require_mfa_wins_over_allow() {
    let user = Uuid::new_v4();
    let policies = vec![
        policy(
            "allow-any",
            1,
            PolicyEffect::Allow,
            PolicyConditions::default(),
        ),
        policy(
            "mfa-any",
            100,
            PolicyEffect::RequireMfa,
            PolicyConditions::default(),
        ),
    ];
    assert_eq!(
        evaluate_policies(&policies, &ctx(user, None), DefaultPolicyEffect::Allow),
        PolicyDecision::RequireMfa {
            policy_code: "mfa-any".to_string()
        }
    );
}

#[test]
fn disabled_policies_are_ignored() {
    let user = Uuid::new_v4();
    let mut p = policy(
        "deny-any",
        1,
        PolicyEffect::Deny,
        PolicyConditions::default(),
    );
    p.enabled = false;
    assert_eq!(
        evaluate_policies(&[p], &ctx(user, None), DefaultPolicyEffect::Allow),
        PolicyDecision::Allow {
            matched_policy_code: None
        }
    );
}

#[test]
fn an_application_condition_limits_scope() {
    let user = Uuid::new_v4();
    let p = policy(
        "deny-legacy",
        1,
        PolicyEffect::Deny,
        PolicyConditions {
            application_ids: vec![an_application()],
            user_ids: vec![],
            ..Default::default()
        },
    );
    // Deny only the target app.
    assert!(matches!(
        evaluate_policies(
            std::slice::from_ref(&p),
            &ctx(user, Some(an_application())),
            DefaultPolicyEffect::Allow
        ),
        PolicyDecision::Deny { .. }
    ));
    // Other clients and no client (portal) do not match.
    assert!(matches!(
        evaluate_policies(
            std::slice::from_ref(&p),
            &ctx(user, Some(another_application())),
            DefaultPolicyEffect::Allow
        ),
        PolicyDecision::Allow { .. }
    ));
    assert!(matches!(
        evaluate_policies(
            std::slice::from_ref(&p),
            &ctx(user, None),
            DefaultPolicyEffect::Allow
        ),
        PolicyDecision::Allow { .. }
    ));
}

#[test]
fn user_condition_limits_scope_and_conditions_are_anded() {
    let target = Uuid::new_v4();
    let other = Uuid::new_v4();
    let p = policy(
        "mfa-target-on-app",
        1,
        PolicyEffect::RequireMfa,
        PolicyConditions {
            application_ids: vec![an_application()],
            user_ids: vec![target],
            ..Default::default()
        },
    );
    // Holds when both conditions match (AND).
    assert!(matches!(
        evaluate_policies(
            std::slice::from_ref(&p),
            &ctx(target, Some(an_application())),
            DefaultPolicyEffect::Allow
        ),
        PolicyDecision::RequireMfa { .. }
    ));
    // Only one does not hold.
    assert!(matches!(
        evaluate_policies(
            std::slice::from_ref(&p),
            &ctx(other, Some(an_application())),
            DefaultPolicyEffect::Allow
        ),
        PolicyDecision::Allow { .. }
    ));
    assert!(matches!(
        evaluate_policies(
            std::slice::from_ref(&p),
            &ctx(target, Some(another_application())),
            DefaultPolicyEffect::Allow
        ),
        PolicyDecision::Allow { .. }
    ));
}

/// When several policies with the same effect match, the first by ascending priority is recorded (for tracing in the audit).
#[test]
fn lowest_priority_value_wins_within_same_effect() {
    let user = Uuid::new_v4();
    let policies = vec![
        policy(
            "mfa-low",
            100,
            PolicyEffect::RequireMfa,
            PolicyConditions::default(),
        ),
        policy(
            "mfa-high",
            10,
            PolicyEffect::RequireMfa,
            PolicyConditions::default(),
        ),
    ];
    assert_eq!(
        evaluate_policies(&policies, &ctx(user, None), DefaultPolicyEffect::Allow),
        PolicyDecision::RequireMfa {
            policy_code: "mfa-high".to_string()
        }
    );
}

#[test]
fn effect_round_trips_through_str() {
    for effect in [
        PolicyEffect::Allow,
        PolicyEffect::Deny,
        PolicyEffect::RequireMfa,
    ] {
        assert_eq!(PolicyEffect::parse(effect.as_str()).unwrap(), effect);
    }
    assert!(PolicyEffect::parse("unknown").is_err());
}

#[test]
fn policy_code_validation_rejects_unsafe_values() {
    assert!(AuthenticationPolicy::validate_code("deny-high_risk.v2").is_ok());
    assert!(AuthenticationPolicy::validate_code("").is_err());
    assert!(AuthenticationPolicy::validate_code(&"a".repeat(101)).is_err());
    assert!(AuthenticationPolicy::validate_code("スペース入り code").is_err());
    assert!(AuthenticationPolicy::validate_code("slash/code").is_err());
}

#[test]
fn lockout_policy_locks_only_at_threshold() {
    let policy = LockoutPolicy {
        max_failed_attempts: 5,
        lock_duration_secs: 900,
        max_lock_duration_secs: 900,
    };
    let now = fixed_now();
    assert_eq!(policy.locked_until_after_failure(4, now), None);
    assert_eq!(
        policy.locked_until_after_failure(5, now),
        Some(now + time::Duration::seconds(900))
    );
    assert!(policy.locked_until_after_failure(6, now).is_some());
}

/// AP6: the lock duration doubles each time failures pile up, capped at the upper bound.
#[test]
fn lock_duration_doubles_until_it_reaches_the_cap() {
    let policy = LockoutPolicy {
        max_failed_attempts: 5,
        lock_duration_secs: 900,
        max_lock_duration_secs: 7_200,
    };
    // Exactly at the threshold is the first duration. Then doubled with each further failure.
    assert_eq!(policy.lock_duration_secs_for(5), 900);
    assert_eq!(policy.lock_duration_secs_for(6), 1_800);
    assert_eq!(policy.lock_duration_secs_for(7), 3_600);
    assert_eq!(policy.lock_duration_secs_for(8), 7_200);
    // Once the upper bound is reached it grows no further.
    assert_eq!(policy.lock_duration_secs_for(9), 7_200);
    assert_eq!(policy.lock_duration_secs_for(i32::MAX), 7_200);
}

/// Even if the upper bound is set shorter than the first, the first lock duration always applies (so a misconfiguration
/// does not effectively disable locking).
#[test]
fn a_cap_below_the_base_duration_does_not_shorten_the_first_lock() {
    let policy = LockoutPolicy {
        max_failed_attempts: 3,
        lock_duration_secs: 900,
        max_lock_duration_secs: 60,
    };
    assert_eq!(policy.lock_duration_secs_for(3), 900);
    assert_eq!(policy.lock_duration_secs_for(30), 900);
}

/// The list of stages is ordered "largest excess first". SQL `CASE` takes the first matching WHEN, so
/// in reverse order the first duration would always be chosen and progression would not work.
#[test]
fn the_escalation_ladder_is_ordered_from_the_longest_lock_down() {
    let policy = LockoutPolicy {
        max_failed_attempts: 5,
        lock_duration_secs: 900,
        max_lock_duration_secs: 3_600,
    };
    let ladder = policy.escalation_ladder();
    assert_eq!(ladder, vec![(7, 3_600), (6, 1_800), (5, 900)]);
    // Each stage matches the domain formula (the SQL side only chooses from this list).
    for (threshold, duration) in &ladder {
        assert_eq!(policy.lock_duration_secs_for(*threshold), *duration);
    }
}

/// A non-progressive setting (upper bound = first) has only one stage.
#[test]
fn a_fixed_duration_policy_yields_a_single_step() {
    let policy = LockoutPolicy {
        max_failed_attempts: 10,
        lock_duration_secs: 900,
        max_lock_duration_secs: 900,
    };
    assert_eq!(policy.escalation_ladder(), vec![(10, 900)]);
}

#[test]
fn conditions_serde_round_trip() {
    let user = Uuid::new_v4();
    let conditions = PolicyConditions {
        application_ids: vec![an_application()],
        user_ids: vec![user],
        ..Default::default()
    };
    let json = serde_json::to_string(&conditions).unwrap();
    assert_eq!(
        serde_json::from_str::<PolicyConditions>(&json).unwrap(),
        conditions
    );
    // Empty conditions become `{}` (keeps the DB JSON column concise).
    assert_eq!(
        serde_json::to_string(&PolicyConditions::default()).unwrap(),
        "{}"
    );
    // Unknown keys are rejected (prevents accidents where a typo makes a condition ignored and everything allowed).
    assert!(serde_json::from_str::<PolicyConditions>(r#"{"clientIds": []}"#).is_err());
}
