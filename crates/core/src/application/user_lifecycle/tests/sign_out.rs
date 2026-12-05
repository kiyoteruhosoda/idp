//! Signing out everywhere (task #1186).
//!
//! Disabling, password reissue and MFA removal all end every session of the user. These pin, per caller,
//! that all three revocations run, in which order, what a failed revocation does to the operation, and
//! whether the relying parties are told.

use super::*;

const SIGN_OUT_STEPS: [&str; 3] = ["sso_sessions", "refresh_tokens", "authorization_codes"];

fn sign_out_then_announce() -> Vec<&'static str> {
    let mut steps = SIGN_OUT_STEPS.to_vec();
    steps.push("announce");
    steps
}

fn admin_request(tenant: TenantId) -> (TenantContext, AdminActor, RequestContext) {
    (
        TenantContext::new(tenant),
        AdminActor::User(Uuid::now_v7()),
        ctx(),
    )
}

#[tokio::test]
async fn disabling_a_user_signs_out_everywhere_then_tells_the_relying_parties() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    f.users.create(&user(target, tenant)).await.unwrap();
    let (tenant_ctx, actor, request_ctx) = admin_request(tenant);

    f.svc
        .set_status(
            AdminRequest::new(tenant_ctx, &actor, &request_ctx),
            target,
            UserStatus::Disabled,
        )
        .await
        .expect("disable");

    assert_eq!(*f.sso.revoked_users.lock().unwrap(), vec![target]);
    assert_eq!(*f.refresh.revoked_users.lock().unwrap(), vec![target]);
    assert_eq!(*f.codes.revoked_users.lock().unwrap(), vec![target]);
    assert_eq!(*f.steps.lock().unwrap(), sign_out_then_announce());
}

/// Disabling tolerates a failed revocation: the account is disabled anyway, which is a line of defence
/// of its own. The rest is still revoked and the relying parties are still told.
#[tokio::test]
async fn disabling_a_user_succeeds_even_when_sessions_cannot_be_revoked() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    let row = user(target, tenant);
    let sub = row.sub;
    f.users.create(&row).await.unwrap();
    *f.sso.fail_revoke.lock().unwrap() = true;
    let (tenant_ctx, actor, request_ctx) = admin_request(tenant);

    f.svc
        .set_status(
            AdminRequest::new(tenant_ctx, &actor, &request_ctx),
            target,
            UserStatus::Disabled,
        )
        .await
        .expect("a failed revocation does not fail disabling");

    assert_eq!(f.users.rows.lock().unwrap()[0].status, UserStatus::Disabled);
    assert_eq!(*f.refresh.revoked_users.lock().unwrap(), vec![target]);
    assert_eq!(*f.codes.revoked_users.lock().unwrap(), vec![target]);
    assert_eq!(*f.steps.lock().unwrap(), sign_out_then_announce());
    assert_eq!(*f.announcer.announced.lock().unwrap(), vec![(tenant, sub)]);
    let events = f.sink.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, AuditEventType::UserStatusChanged);
}

#[tokio::test]
async fn reissuing_a_password_signs_out_everywhere_then_tells_the_relying_parties() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    f.users.create(&user(target, tenant)).await.unwrap();
    let (tenant_ctx, actor, request_ctx) = admin_request(tenant);

    f.svc
        .reset_password(AdminRequest::new(tenant_ctx, &actor, &request_ctx), target)
        .await
        .expect("reset");

    assert_eq!(*f.steps.lock().unwrap(), sign_out_then_announce());
}

/// Password reissue tolerates a failed revocation too: the old password no longer works.
#[tokio::test]
async fn reissuing_a_password_succeeds_even_when_sessions_cannot_be_revoked() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    let row = user(target, tenant);
    let sub = row.sub;
    f.users.create(&row).await.unwrap();
    *f.sso.fail_revoke.lock().unwrap() = true;
    let (tenant_ctx, actor, request_ctx) = admin_request(tenant);

    let reset = f
        .svc
        .reset_password(AdminRequest::new(tenant_ctx, &actor, &request_ctx), target)
        .await
        .expect("a failed revocation does not fail the reissue");

    assert_eq!(reset.user_id, target);
    assert_eq!(*f.refresh.revoked_users.lock().unwrap(), vec![target]);
    assert_eq!(*f.codes.revoked_users.lock().unwrap(), vec![target]);
    assert_eq!(*f.steps.lock().unwrap(), sign_out_then_announce());
    assert_eq!(*f.announcer.announced.lock().unwrap(), vec![(tenant, sub)]);
    assert_eq!(
        f.sink.events.lock().unwrap()[0].event_type,
        AuditEventType::UserPasswordReset
    );
}

#[tokio::test]
async fn resetting_mfa_signs_out_everywhere_then_tells_the_relying_parties() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    let row = user(target, tenant);
    let sub = row.sub;
    f.users.create(&row).await.unwrap();
    let (tenant_ctx, actor, request_ctx) = admin_request(tenant);

    f.svc
        .reset_mfa(AdminRequest::new(tenant_ctx, &actor, &request_ctx), target)
        .await
        .expect("reset mfa");

    assert_eq!(*f.steps.lock().unwrap(), sign_out_then_announce());
    assert_eq!(*f.announcer.announced.lock().unwrap(), vec![(tenant, sub)]);
}

/// MFA removal is the strict caller: after a failed revocation the rest is still attempted, but the
/// relying parties are not told (saying "stopped" while a session survives would mislead them).
#[tokio::test]
async fn mfa_reset_does_not_tell_the_relying_parties_when_revocation_fails() {
    let tenant: TenantId = Uuid::now_v7().into();
    let f = fixture();
    let target = Uuid::now_v7();
    f.users.create(&user(target, tenant)).await.unwrap();
    *f.sso.fail_revoke.lock().unwrap() = true;
    let (tenant_ctx, actor, request_ctx) = admin_request(tenant);

    f.svc
        .reset_mfa(AdminRequest::new(tenant_ctx, &actor, &request_ctx), target)
        .await
        .expect_err("revocation failure must fail the reset");

    assert_eq!(*f.steps.lock().unwrap(), SIGN_OUT_STEPS.to_vec());
    assert!(f.announcer.announced.lock().unwrap().is_empty());
}
