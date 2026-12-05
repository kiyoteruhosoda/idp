
use super::*;
use crate::domain::clock::Clock;
use crate::domain::error::Result as RepoResult;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use time::OffsetDateTime;
use tokio::sync::Notify;

/// A clock that can be advanced (`rotate_if_needed` behaves differently depending on "when it was called").
struct TestClock(Mutex<OffsetDateTime>);

impl TestClock {
    fn at(rfc3339: &str) -> Arc<Self> {
        Arc::new(Self(Mutex::new(parse(rfc3339))))
    }
    fn advance(&self, by: Duration) {
        let mut now = self.0.lock().unwrap();
        *now += by;
    }
}

impl Clock for TestClock {
    fn now(&self) -> OffsetDateTime {
        *self.0.lock().unwrap()
    }
}

fn parse(rfc3339: &str) -> OffsetDateTime {
    assay_contracts::utc::parse_rfc3339(rfc3339).expect("valid timestamp")
}

/// In-memory signing key repository. `find_active` selects by **the same rule** as the production SQL
/// (`current_signer_at`). Writing a different rule here would make tests pass while behaving differently from production.
#[derive(Default)]
struct FakeRepo(Mutex<Vec<SigningKey>>);

impl FakeRepo {
    fn with(keys: Vec<SigningKey>) -> Arc<Self> {
        Arc::new(Self(Mutex::new(keys)))
    }
    fn snapshot(&self) -> Vec<SigningKey> {
        self.0.lock().unwrap().clone()
    }
    fn get(&self, kid: &str) -> SigningKey {
        self.snapshot()
            .into_iter()
            .find(|key| key.kid == kid)
            .expect("key exists")
    }
}

#[async_trait::async_trait]
impl SigningKeyRepository for FakeRepo {
    async fn insert(&self, key: &SigningKey) -> RepoResult<()> {
        self.0.lock().unwrap().insert(0, key.clone());
        Ok(())
    }
    async fn insert_if_no_active(&self, _key: &SigningKey) -> RepoResult<bool> {
        // The production condition is the same as `find_active` (ACTIVE and within validity), with the time taken from
        // the SQL side's `UTC_TIMESTAMP(6)`. An approximation here would drift from production, so it is not used.
        unreachable!("not exercised by these tests")
    }
    async fn find_active(&self) -> RepoResult<Option<SigningKey>> {
        unreachable!("rotate_if_needed reads the whole list")
    }
    async fn list_published(&self) -> RepoResult<Vec<SigningKey>> {
        unreachable!("not exercised by these tests")
    }
    async fn find_by_kid(&self, kid: &str) -> RepoResult<Option<SigningKey>> {
        Ok(self.snapshot().into_iter().find(|key| key.kid == kid))
    }
    async fn list_all(&self) -> RepoResult<Vec<SigningKey>> {
        // Descending creation order, same as production.
        let mut keys = self.snapshot();
        keys.sort_by_key(|key| std::cmp::Reverse(key.created_at));
        Ok(keys)
    }
    async fn update_status(&self, kid: &str, status: SigningKeyStatus) -> RepoResult<()> {
        let mut keys = self.0.lock().unwrap();
        match keys.iter_mut().find(|key| key.kid == kid) {
            Some(key) => {
                key.status = status;
                Ok(())
            }
            None => Err(DomainError::NotFound),
        }
    }
    async fn delete(&self, kid: &str) -> RepoResult<()> {
        self.0.lock().unwrap().retain(|key| key.kid != kid);
        Ok(())
    }
}

/// A stand-in for an existing key. **Uses ES256** —— RSA key generation is heavy for tests.
fn existing(kid: &str, status: SigningKeyStatus, not_before: &str, not_after: &str) -> SigningKey {
    SigningKey {
        kid: kid.to_string(),
        algorithm: "ES256".to_string(),
        public_key: String::new(),
        private_key_encrypted: String::new(),
        status,
        not_before: parse(not_before),
        not_after: parse(not_after),
        created_at: parse(not_before),
        updated_at: parse(not_before),
    }
}

fn service(repo: Arc<FakeRepo>, clock: Arc<TestClock>) -> KeyService {
    KeyService::new(repo, clock, [7u8; 32])
}

const LEAD_DAYS: u32 = 30;
const PUBLISH_LEAD_HOURS: u32 = 24;

/// Stage 1: when expiry approaches, **only publish a successor key**. The old key keeps signing and is not retired.
///
/// Retiring the old key here would leave no key that can sign until the successor's `not_before` arrives.
/// Publishing and starting to sign at the same time makes verification fail at RPs caching the JWKS.
#[tokio::test]
async fn a_key_near_expiry_gets_a_successor_that_is_published_but_not_signing() {
    let clock = TestClock::at("2026-08-27T00:00:00Z");
    let repo = FakeRepo::with(vec![existing(
        "old",
        SigningKeyStatus::Active,
        "2025-09-01T00:00:00Z",
        "2026-09-06T00:00:00Z", // 10 days left < lead 30 days
    )]);
    service(repo.clone(), clock.clone())
        .rotate_if_needed(LEAD_DAYS, PUBLISH_LEAD_HOURS)
        .await
        .expect("rotate");

    let keys = repo.snapshot();
    assert_eq!(keys.len(), 2, "a successor must be published");
    let now = clock.now();
    let successor = keys.iter().find(|key| key.kid != "old").expect("successor");
    assert!(
        successor.is_pending_at(now),
        "the successor must not sign yet"
    );
    assert_eq!(successor.not_before, now + Duration::hours(24));
    // Signing still uses the old key. It has not been retired either.
    assert_eq!(
        current_signer_at(&keys, now).map(|key| key.kid.as_str()),
        Some("old")
    );
    assert_eq!(repo.get("old").status, SigningKeyStatus::Active);
    // The algorithm is carried over.
    assert_eq!(successor.algorithm, "ES256");
}

/// Calls while waiting do not recreate the successor key (idempotent). Recreating it would make the
/// wait never end.
#[tokio::test]
async fn a_waiting_successor_is_not_generated_again() {
    let clock = TestClock::at("2026-08-27T00:00:00Z");
    let repo = FakeRepo::with(vec![existing(
        "old",
        SigningKeyStatus::Active,
        "2025-09-01T00:00:00Z",
        "2026-09-06T00:00:00Z",
    )]);
    let keys = service(repo.clone(), clock.clone());
    keys.rotate_if_needed(LEAD_DAYS, PUBLISH_LEAD_HOURS)
        .await
        .expect("rotate");
    clock.advance(Duration::hours(1));
    keys.rotate_if_needed(LEAD_DAYS, PUBLISH_LEAD_HOURS)
        .await
        .expect("rotate again");
    assert_eq!(repo.snapshot().len(), 2);
}

/// Stages 2 and 3: after `not_before`, signing moves over, and **a later call** retires the old key.
#[tokio::test]
async fn the_old_key_is_retired_only_after_the_successor_takes_over() {
    let clock = TestClock::at("2026-08-27T00:00:00Z");
    let repo = FakeRepo::with(vec![existing(
        "old",
        SigningKeyStatus::Active,
        "2025-09-01T00:00:00Z",
        "2026-09-06T00:00:00Z",
    )]);
    let keys = service(repo.clone(), clock.clone());
    keys.rotate_if_needed(LEAD_DAYS, PUBLISH_LEAD_HOURS)
        .await
        .expect("rotate");

    clock.advance(Duration::hours(25));
    let now = clock.now();
    // Signing has moved without waiting for a call (the selection rule looks at `not_before`).
    let successor_kid = repo
        .snapshot()
        .into_iter()
        .find(|key| key.kid != "old")
        .expect("successor")
        .kid;
    assert_eq!(
        current_signer_at(&repo.snapshot(), now).map(|key| key.kid.clone()),
        Some(successor_kid.clone())
    );

    keys.rotate_if_needed(LEAD_DAYS, PUBLISH_LEAD_HOURS)
        .await
        .expect("rotate");
    assert_eq!(repo.get("old").status, SigningKeyStatus::Retired);
    assert_eq!(repo.get(&successor_kid).status, SigningKeyStatus::Active);
    // Retired keys don't disappear from the JWKS (usable for verification until `not_after`).
    assert!(repo.get("old").not_after > now);
}

/// Even if manual generation leaves two ACTIVE keys, the overtaken one is retired at the next check. Left alone,
/// a state of "two ACTIVE keys, unclear which one signs" would remain for up to a year.
#[tokio::test]
async fn an_active_key_overtaken_by_a_newer_one_is_retired() {
    let clock = TestClock::at("2026-08-27T00:00:00Z");
    let repo = FakeRepo::with(vec![
        existing(
            "older",
            SigningKeyStatus::Active,
            "2026-01-01T00:00:00Z",
            "2027-01-01T00:00:00Z",
        ),
        existing(
            "newer",
            SigningKeyStatus::Active,
            "2026-08-26T00:00:00Z",
            "2027-08-26T00:00:00Z",
        ),
    ]);
    service(repo.clone(), clock.clone())
        .rotate_if_needed(LEAD_DAYS, PUBLISH_LEAD_HOURS)
        .await
        .expect("rotate");
    assert_eq!(repo.get("older").status, SigningKeyStatus::Retired);
    assert_eq!(repo.get("newer").status, SigningKeyStatus::Active);
    assert_eq!(repo.snapshot().len(), 2, "no new key is needed here");
}

/// Even if the grace period is longer than the current key's remaining life, **the handover happens before the current key expires**.
/// Letting it pass would leave no key that can sign from the moment of expiry until `not_before`.
#[tokio::test]
async fn the_publish_lead_never_pushes_the_handover_past_the_current_key_expiry() {
    let clock = TestClock::at("2026-08-27T00:00:00Z");
    let expiry = "2026-09-06T00:00:00Z"; // 10 days left = 240 hours
    let repo = FakeRepo::with(vec![existing(
        "old",
        SigningKeyStatus::Active,
        "2025-09-01T00:00:00Z",
        expiry,
    )]);
    service(repo.clone(), clock.clone())
        .rotate_if_needed(LEAD_DAYS, 1_000)
        .await
        .expect("rotate");

    let successor = repo
        .snapshot()
        .into_iter()
        .find(|key| key.kid != "old")
        .expect("successor");
    assert_eq!(successor.not_before, parse(expiry));
}

/// When no key can sign, one is replenished. **The algorithm is carried over from the previous key** ——
/// hard-coding it would send an environment running ES256 back to RS256 just by going through this path.
#[tokio::test]
async fn bootstrapping_after_the_last_key_was_retired_keeps_the_algorithm() {
    let clock = TestClock::at("2026-08-27T00:00:00Z");
    let repo = FakeRepo::with(vec![existing(
        "retired",
        SigningKeyStatus::Retired,
        "2026-01-01T00:00:00Z",
        "2027-01-01T00:00:00Z",
    )]);
    service(repo.clone(), clock.clone())
        .rotate_if_needed(LEAD_DAYS, PUBLISH_LEAD_HOURS)
        .await
        .expect("rotate");

    let now = clock.now();
    let fresh = repo
        .snapshot()
        .into_iter()
        .find(|key| key.kid != "retired")
        .expect("a replacement key");
    assert_eq!(fresh.algorithm, "ES256");
    // Replenishment has no grace period (with one, tokens couldn't be issued in the meantime).
    assert!(fresh.is_usable_for_signing_at(now));
}

/// **The last key that can sign is not retired.** Retiring it stops token issuance, and replenishment doesn't
/// run until the next rotation check (hourly by default).
#[tokio::test]
async fn the_last_key_that_can_sign_cannot_be_retired() {
    let clock = TestClock::at("2026-08-27T00:00:00Z");
    let repo = FakeRepo::with(vec![existing(
        "only",
        SigningKeyStatus::Active,
        "2026-01-01T00:00:00Z",
        "2027-01-01T00:00:00Z",
    )]);
    let err = service(repo.clone(), clock)
        .retire_key("only")
        .await
        .expect_err("retiring the last usable key must be refused");
    assert!(matches!(err, KeyManagementError::Validation(_)), "{err:?}");
    assert_eq!(repo.get("only").status, SigningKeyStatus::Active);
}

/// A successor that is only published does not count as "able to sign". Counting it would allow retiring
/// the current key before `not_before` arrives, creating a period with no signing key.
#[tokio::test]
async fn a_successor_that_is_only_published_does_not_unlock_retiring_the_current_key() {
    let clock = TestClock::at("2026-08-27T00:00:00Z");
    let repo = FakeRepo::with(vec![
        existing(
            "current",
            SigningKeyStatus::Active,
            "2026-01-01T00:00:00Z",
            "2027-01-01T00:00:00Z",
        ),
        existing(
            "successor",
            SigningKeyStatus::Active,
            "2026-08-28T00:00:00Z", // not yet arrived
            "2027-08-28T00:00:00Z",
        ),
    ]);
    let err = service(repo.clone(), clock)
        .retire_key("current")
        .await
        .expect_err("must be refused while the successor is still pending");
    assert!(matches!(err, KeyManagementError::Validation(_)), "{err:?}");
}

/// Once the handover is done, it can be retired.
#[tokio::test]
async fn a_superseded_key_can_be_retired_by_hand() {
    let clock = TestClock::at("2026-08-27T00:00:00Z");
    let repo = FakeRepo::with(vec![
        existing(
            "old",
            SigningKeyStatus::Active,
            "2026-01-01T00:00:00Z",
            "2027-01-01T00:00:00Z",
        ),
        existing(
            "new",
            SigningKeyStatus::Active,
            "2026-08-26T00:00:00Z",
            "2027-08-26T00:00:00Z",
        ),
    ]);
    service(repo.clone(), clock)
        .retire_key("old")
        .await
        .expect("retiring a superseded key is allowed");
    assert_eq!(repo.get("old").status, SigningKeyStatus::Retired);
}

/// **The grace period of manual generation is also capped before the current key expires.** Letting it pass would
/// leave no key that can sign from the current key's expiry until `not_before` (`rotate_if_needed` just finds the
/// published successor and waits, so this hole is not filled at the next check).
#[tokio::test]
async fn a_hand_generated_key_never_starts_signing_after_the_current_key_expires() {
    let clock = TestClock::at("2026-08-27T00:00:00Z");
    let expiry = "2026-08-27T02:00:00Z"; // 2 hours left < grace 24 hours
    let repo = FakeRepo::with(vec![existing(
        "current",
        SigningKeyStatus::Active,
        "2025-09-01T00:00:00Z",
        expiry,
    )]);
    let key = service(repo.clone(), clock)
        .generate_key(SigningAlgorithm::Es256, Duration::hours(24))
        .await
        .expect("generate");
    assert_eq!(key.not_before, parse(expiry));
}

/// If a key is generated manually when no key can sign, there is no grace period. There is no one to wait for
/// (an old key still signing), and tokens just couldn't be issued during the grace period.
#[tokio::test]
async fn a_hand_generated_key_skips_the_grace_when_nothing_can_sign() {
    let clock = TestClock::at("2026-08-27T00:00:00Z");
    let repo = FakeRepo::with(vec![existing(
        "retired",
        SigningKeyStatus::Retired,
        "2026-01-01T00:00:00Z",
        "2027-01-01T00:00:00Z",
    )]);
    let now = clock.now();
    let key = service(repo.clone(), clock)
        .generate_key(SigningAlgorithm::Es256, Duration::hours(24))
        .await
        .expect("generate");
    assert!(key.is_usable_for_signing_at(now));
}

/// Regression test that the runtime can advance other tasks during key generation (no DB needed).
///
/// On a runtime with a single worker thread, runs (A) an RSA key generation task and (B) a task that completes
/// immediately, in the order "submit B after A has started generating", and checks that **B completes first**.
/// With an implementation that generates directly on the worker thread (no `spawn_blocking`), B isn't polled
/// until A finishes generating, so the completion order is reversed and the test fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn keypair_generation_does_not_block_the_runtime_worker() {
    let completion_order = Arc::new(AtomicUsize::new(0));
    let generation_started = Arc::new(Notify::new());

    let keygen = {
        let completion_order = completion_order.clone();
        let generation_started = generation_started.clone();
        tokio::spawn(async move {
            generation_started.notify_one();
            generate_keypair(SigningAlgorithm::Rs256)
                .await
                .expect("generate RSA keypair");
            completion_order.fetch_add(1, Ordering::SeqCst)
        })
    };

    // Submit B only after A has actually started running (rules out an accidental reversal from submission order).
    generation_started.notified().await;

    let other = {
        let completion_order = completion_order.clone();
        tokio::spawn(async move { completion_order.fetch_add(1, Ordering::SeqCst) })
    };

    let other_position = other.await.expect("join the non-blocking task");
    let keygen_position = keygen.await.expect("join the keygen task");
    assert!(
            other_position < keygen_position,
            "keygen must not occupy the runtime worker: other task finished at {other_position}, keygen at {keygen_position}"
        );
}
