use super::*;

/// Owning-tenant resolution looks up the registry by the requested tenant (same key as `user_login_identifiers_lookup_idx`).
#[test]
fn home_scope_filters_the_registry_by_the_requested_tenant() {
    let sql = login_identifier_sql(IdentifierScope::Home, 2);
    assert!(
        sql.contains("WHERE i.tenant_id = ? AND i.is_active = 1"),
        "{sql}"
    );
    assert!(!sql.contains("tenant_memberships"), "{sql}");
    // On the owning-tenant path, requested tenant = owning tenant, and the middleware stops DISABLED with a 404.
    // JOINing tenants here would leak the condition into non-login paths such as uniqueness checks.
    assert!(!sql.contains("JOIN tenants"), "{sql}");
    // One (?, ?) pair per candidate.
    assert!(sql.contains("IN ((?, ?), (?, ?)) LIMIT 2"), "{sql}");
}

/// Guest resolution looks up the requested tenant's ACTIVE GUEST in that user's owning tenant's registry.
/// Dropping `i.tenant_id = u.tenant_id` would let identifiers of other tenants resolve, so
/// the presence of the condition is pinned here.
#[test]
fn active_guest_scope_joins_membership_and_stays_in_the_home_registry() {
    let sql = login_identifier_sql(IdentifierScope::ActiveGuest, 1);
    assert!(
        sql.contains("JOIN tenant_memberships m ON m.user_id = u.id"),
        "{sql}"
    );
    // Don't resolve if the owning tenant is DISABLED (ADR-0009 §8). Dropping this JOIN would create users who
    // "can still get in via a joined tenant after the owning tenant was stopped".
    assert!(
        sql.contains("JOIN tenants home ON home.id = u.tenant_id AND home.status = 'ACTIVE'"),
        "{sql}"
    );
    assert!(
        sql.contains("WHERE m.tenant_id = ? AND m.membership_type = ? AND m.status = ?"),
        "{sql}"
    );
    assert!(sql.contains("AND i.tenant_id = u.tenant_id"), "{sql}");
    assert!(sql.contains("AND i.is_active = 1"), "{sql}");
    assert!(sql.contains("IN ((?, ?)) LIMIT 2"), "{sql}");
}

/// The number of binds matches the SQL placeholders (if they drift, a match key would be used as a tenant ID
/// and silently nobody would resolve).
#[test]
fn scope_binds_match_the_placeholders_in_the_scope_fragment() {
    let tenant: TenantId = uuid::Uuid::now_v7().into();
    let home_tenant: TenantId = uuid::Uuid::now_v7().into();
    for (scope, expected) in [
        (IdentifierScope::Home, 1),
        (IdentifierScope::ActiveGuest, 3),
        (IdentifierScope::MemberWithHomeTenant(home_tenant), 3),
    ] {
        assert_eq!(scope.binds(tenant).len(), expected, "{scope:?}");
        assert_eq!(scope.sql().matches('?').count(), expected, "{scope:?}");
    }
    assert_eq!(
        IdentifierScope::ActiveGuest.binds(tenant),
        vec![
            tenant.to_string(),
            "GUEST".to_string(),
            "ACTIVE".to_string()
        ]
    );
    // The order must match the SQL's `?` sequence (m.tenant_id -> m.status -> u.tenant_id).
    assert_eq!(
        IdentifierScope::MemberWithHomeTenant(home_tenant).binds(tenant),
        vec![
            tenant.to_string(),
            "ACTIVE".to_string(),
            home_tenant.to_string()
        ]
    );
}
