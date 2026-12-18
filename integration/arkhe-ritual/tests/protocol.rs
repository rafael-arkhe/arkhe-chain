use arkhe_ritual::{crypto::*, destination::*, protocol::*, store::*, Error, Result};
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use sqlx::PgPool;
use uuid::Uuid;
struct Rule(bool);
#[async_trait]
impl GatePolicy for Rule {
    async fn authorize(&self, _: &VerifiedAnalysis) -> Result<()> {
        if self.0 {
            Ok(())
        } else {
            Err(Error::Rejected("operation denied"))
        }
    }
}
struct Fixture {
    store: Store,
    request: Request,
    payload: Vec<u8>,
    challenge: Challenge,
    bundle: AnalysisBundle,
    verifier: MockPlatformVerifier,
    auth: Envelope,
    vendor: SigningKey,
    app: SigningKey,
    issuer: GateIssuer,
}
impl Fixture {
    async fn new(pool: PgPool) -> Self {
        let vendor = SigningKey::from_bytes(&[1; 32]);
        let app = SigningKey::from_bytes(&[2; 32]);
        let issuer = GateIssuer::new(SigningKey::from_bytes(&[3; 32]));
        let store = Store::new(pool, issuer.public_key(), SigningKey::from_bytes(&[4; 32]));
        store
            .register_destination(
                "test-destination",
                &SigningKey::from_bytes(&[11; 32]).verifying_key(),
            )
            .await
            .unwrap();
        let payload = b"authorized payload".to_vec();
        let request = Request {
            tenant: Uuid::new_v4(),
            operation: [5; 32],
            intent: [6; 32],
            parameters: [7; 32],
            input: [8; 32],
            policy: [9; 32],
            effect_index: 0,
            destination: "test-destination".into(),
            payload_digest: hash(b"AKG:RITUAL:PAYLOAD:v1\0", &payload),
        };
        store.set_policy(request.policy, true).await.unwrap();
        let challenge = store
            .issue_challenge(request.tenant, &request, 300)
            .await
            .unwrap();
        let verifier = MockPlatformVerifier::new(vendor.verifying_key(), [[10; 32]], true);
        let bundle = make_bundle(&vendor, &app, &request, &challenge);
        let now = store.now().await.unwrap();
        let verified = verifier
            .verify(&bundle, &challenge, &request, &payload, now)
            .unwrap();
        let auth = issuer
            .issue(&Rule(true), &verified, &challenge, now, 300)
            .await
            .unwrap();
        Self {
            store,
            request,
            payload,
            challenge,
            bundle,
            verifier,
            auth,
            vendor,
            app,
            issuer,
        }
    }
    async fn accept(&self) -> Result<Accepted> {
        self.store
            .accept(
                self.request.tenant,
                &self.request,
                &self.payload,
                &self.challenge,
                &self.bundle,
                &self.verifier,
                &self.auth,
            )
            .await
    }
    fn destination(&self) -> DatabaseDestination {
        DatabaseDestination::new(
            self.store.pool().clone(),
            self.request.destination.clone(),
            SigningKey::from_bytes(&[11; 32]),
        )
    }
    async fn second_authorization(&self) -> (Challenge, AnalysisBundle, Envelope) {
        let c = self
            .store
            .issue_challenge(self.request.tenant, &self.request, 300)
            .await
            .unwrap();
        let b = make_bundle(&self.vendor, &self.app, &self.request, &c);
        let now = self.store.now().await.unwrap();
        let v = self
            .verifier
            .verify(&b, &c, &self.request, &self.payload, now)
            .unwrap();
        let a = self
            .issuer
            .issue(&Rule(true), &v, &c, now, 300)
            .await
            .unwrap();
        (c, b, a)
    }
}
fn make_bundle(
    vendor: &SigningKey,
    app: &SigningKey,
    request: &Request,
    c: &Challenge,
) -> AnalysisBundle {
    let p = PlatformClaim {
        profile: PROFILE.into(),
        measurement: [10; 32],
        instance: [12; 32],
        app_key: app.verifying_key().to_bytes(),
        challenge: c.id,
        nonce: c.nonce,
        tenant: c.tenant,
        request: c.request,
        expires: c.expires,
    };
    let platform = Envelope::sign(&p, PLATFORM, vendor).unwrap();
    let a = Analysis {
        request: request.clone(),
        challenge: c.id,
        nonce: c.nonce,
        profile: PROFILE.into(),
        attestation: digest(b"AKG:RITUAL:PLATFORM-ENVELOPE:v1\0", &platform).unwrap(),
        output: [13; 32],
    };
    let statement = Envelope::sign(&a, ANALYSIS, app).unwrap();
    AnalysisBundle {
        platform,
        statement,
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn happy_path_and_receipt_binding(pool: PgPool) {
    let f = Fixture::new(pool).await;
    assert!(matches!(f.accept().await.unwrap(), Accepted::New(_)));
    let a = f.store.acquire("worker", 30).await.unwrap().unwrap();
    let d = f.destination();
    let evidence = d.deliver(&f.request, &f.payload).await.unwrap();
    let signed = f
        .store
        .confirm(&a, &evidence, &d.public_key())
        .await
        .unwrap();
    let receipt: ExecutionReceipt = signed.open(RECEIPT, &f.store.audit_key()).unwrap();
    assert_eq!(receipt.effect, f.request.effect_id().unwrap());
    assert!(
        arkhe_ritual::arkhe::audit_envelope(&signed, &f.store.audit_key(), f.request.policy)
            .is_ok()
    );
    assert!(arkhe_ritual::arkhe::audit_envelope(&signed, &f.store.audit_key(), [0; 32]).is_err());
    let again = f
        .store
        .confirm(&a, &evidence, &d.public_key())
        .await
        .unwrap();
    assert_eq!(again.json, signed.json);
}
#[sqlx::test(migrations = "./migrations")]
async fn policy_denies_attested_operation(pool: PgPool) {
    let f = Fixture::new(pool).await;
    let now = f.store.now().await.unwrap();
    let v = f
        .verifier
        .verify(&f.bundle, &f.challenge, &f.request, &f.payload, now)
        .unwrap();
    assert!(f
        .issuer
        .issue(&Rule(false), &v, &f.challenge, now, 300)
        .await
        .is_err());
    let consumed: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT consumed_by FROM ritual_challenges WHERE id=$1")
            .bind(f.challenge.id)
            .fetch_one(f.store.pool())
            .await
            .unwrap();
    assert!(consumed.is_none());
}
#[sqlx::test(migrations = "./migrations")]
async fn wrong_nonce_valid_signature_rejected(pool: PgPool) {
    let mut f = Fixture::new(pool).await;
    let mut c = f.challenge.clone();
    c.nonce = [99; 32];
    f.bundle = make_bundle(&f.vendor, &f.app, &f.request, &c);
    assert!(matches!(
        f.accept().await,
        Err(Error::Rejected("nonce mismatch"))
    ));
}
#[sqlx::test(migrations = "./migrations")]
async fn tampered_signature_and_unknown_vendor(pool: PgPool) {
    let mut f = Fixture::new(pool).await;
    f.bundle.statement.signature[0] ^= 1;
    assert!(f.accept().await.is_err());
    f.bundle = make_bundle(&f.vendor, &f.app, &f.request, &f.challenge);
    f.verifier = MockPlatformVerifier::new(
        SigningKey::from_bytes(&[90; 32]).verifying_key(),
        [[10; 32]],
        true,
    );
    assert!(f.accept().await.is_err());
}
#[sqlx::test(migrations = "./migrations")]
async fn mock_disabled_and_unapproved_measurement(pool: PgPool) {
    let mut f = Fixture::new(pool).await;
    f.verifier = MockPlatformVerifier::new(f.vendor.verifying_key(), [[10; 32]], false);
    assert!(f.accept().await.is_err());
    f.verifier = MockPlatformVerifier::new(f.vendor.verifying_key(), [[91; 32]], true);
    assert!(f.accept().await.is_err());
}
#[sqlx::test(migrations = "./migrations")]
async fn concurrent_same_challenge_one_effect_and_outbox(pool: PgPool) {
    let f = Fixture::new(pool).await;
    let (a, b) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(f.accept(), f.accept())
    })
    .await
    .unwrap();
    let results = [a.unwrap(), b.unwrap()];
    assert_eq!(
        results
            .iter()
            .filter(|v| matches!(v, Accepted::New(_)))
            .count(),
        1
    );
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM ritual_outbox")
        .fetch_one(f.store.pool())
        .await
        .unwrap();
    assert_eq!(n, 1);
}
#[sqlx::test(migrations = "./migrations")]
async fn different_challenges_same_effect_serialized(pool: PgPool) {
    let f = Fixture::new(pool).await;
    let (c, b, a) = f.second_authorization().await;
    let (x, y) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(
            f.accept(),
            f.store.accept(
                f.request.tenant,
                &f.request,
                &f.payload,
                &c,
                &b,
                &f.verifier,
                &a
            )
        )
    })
    .await
    .unwrap();
    assert!(x.is_ok() && y.is_ok());
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM ritual_authorizations")
        .fetch_one(f.store.pool())
        .await
        .unwrap();
    assert_eq!(n, 1);
}
#[sqlx::test(migrations = "./migrations")]
async fn payload_and_tenant_swap_before_replay(pool: PgPool) {
    let f = Fixture::new(pool).await;
    f.accept().await.unwrap();
    assert!(f
        .store
        .accept(
            Uuid::new_v4(),
            &f.request,
            &f.payload,
            &f.challenge,
            &f.bundle,
            &f.verifier,
            &f.auth
        )
        .await
        .is_err());
    assert!(f
        .store
        .accept(
            f.request.tenant,
            &f.request,
            b"different",
            &f.challenge,
            &f.bundle,
            &f.verifier,
            &f.auth
        )
        .await
        .is_err());
}
#[sqlx::test(migrations = "./migrations")]
async fn forged_gate_and_changed_analysis_rejected(pool: PgPool) {
    let mut f = Fixture::new(pool).await;
    f.auth.signature[0] ^= 1;
    assert!(f.accept().await.is_err());
    let (_, _, a) = f.second_authorization().await;
    f.auth = a;
    assert!(f.accept().await.is_err());
}
#[sqlx::test(migrations = "./migrations")]
async fn emergency_stop_and_revocation_before_dispatch(pool: PgPool) {
    let f = Fixture::new(pool).await;
    f.accept().await.unwrap();
    f.store.emergency_stop(true).await.unwrap();
    assert!(f.store.acquire("worker", 30).await.unwrap().is_none());
    f.store.emergency_stop(false).await.unwrap();
    f.store.set_policy(f.request.policy, false).await.unwrap();
    assert!(f.store.acquire("worker", 30).await.unwrap().is_none());
}
#[sqlx::test(migrations = "./migrations")]
async fn invalid_accept_does_not_consume_challenge(pool: PgPool) {
    let f = Fixture::new(pool).await;
    f.store.set_policy(f.request.policy, false).await.unwrap();
    assert!(f.accept().await.is_err());
    f.store.set_policy(f.request.policy, true).await.unwrap();
    assert!(f.accept().await.is_ok());
}
#[sqlx::test(migrations = "./migrations")]
async fn committed_destination_lost_response_reconcile_after_restart(pool: PgPool) {
    let f = Fixture::new(pool).await;
    f.accept().await.unwrap();
    let a = f.store.acquire("old", 30).await.unwrap().unwrap();
    let d = f.destination();
    let signed = d.deliver(&f.request, &f.payload).await.unwrap();
    sqlx::query("UPDATE ritual_attempts SET lease_until=0 WHERE id=$1")
        .bind(a.attempt)
        .execute(f.store.pool())
        .await
        .unwrap();
    assert!(f.store.recover_stale(a.effect).await.unwrap());
    assert!(f.store.confirm(&a, &signed, &d.public_key()).await.is_err());
    assert!(f.store.acquire("new", 30).await.unwrap().is_none());
    drop(d);
    let restarted = f.destination();
    let old = restarted.lookup(a.effect).await.unwrap().unwrap();
    f.store
        .reconcile(a.effect, &old, &restarted.public_key())
        .await
        .unwrap();
    assert!(matches!(f.accept().await.unwrap(),Accepted::Existing{state,..} if state=="confirmed"));
}
#[sqlx::test(migrations = "./migrations")]
async fn destination_two_deliveries_and_concurrency(pool: PgPool) {
    let f = Fixture::new(pool).await;
    let d = f.destination();
    let (x, y) = tokio::join!(
        d.deliver(&f.request, &f.payload),
        d.deliver(&f.request, &f.payload)
    );
    assert_eq!(x.unwrap().json, y.unwrap().json);
    let n: i32 = sqlx::query_scalar("SELECT executions FROM ritual_destination_receipts")
        .fetch_one(f.store.pool())
        .await
        .unwrap();
    assert_eq!(n, 1);
    let restarted = f.destination();
    assert!(restarted
        .lookup(f.request.effect_id().unwrap())
        .await
        .unwrap()
        .is_some());
}
#[sqlx::test(migrations = "./migrations")]
async fn wrong_destination_signature_and_effect_rejected(pool: PgPool) {
    let f = Fixture::new(pool).await;
    f.accept().await.unwrap();
    let a = f.store.acquire("worker", 30).await.unwrap().unwrap();
    let d = f.destination();
    let evidence = d.deliver(&f.request, &f.payload).await.unwrap();
    assert!(f
        .store
        .confirm(
            &a,
            &evidence,
            &SigningKey::from_bytes(&[88; 32]).verifying_key()
        )
        .await
        .is_err());
    let mut forged: DestinationEvidence = evidence.open(EVIDENCE, &d.public_key()).unwrap();
    forged.effect = [0; 32];
    let signed = Envelope::sign(&forged, EVIDENCE, &SigningKey::from_bytes(&[11; 32])).unwrap();
    assert!(f.store.confirm(&a, &signed, &d.public_key()).await.is_err());
}

#[test]
fn canonical_signature_and_unknown_fields() {
    let key = SigningKey::from_bytes(&[7; 32]);
    let a = Authorization {
        id: Uuid::nil(),
        challenge: Uuid::nil(),
        tenant: Uuid::nil(),
        request: [1; 32],
        effect: [2; 32],
        analysis: [3; 32],
        policy: [4; 32],
        profile: PROFILE.into(),
        allow: true,
        issued: 1,
        expires: 2,
    };
    let signed = Envelope::sign(&a, AUTH, &key).unwrap();
    assert!(signed
        .open::<Authorization>(AUTH, &key.verifying_key())
        .is_ok());
    assert!(signed
        .open::<Authorization>(ANALYSIS, &key.verifying_key())
        .is_err());
    let mut bad = signed.clone();
    bad.json.splice(1..1, b"\"unknown\":true,".iter().copied());
    assert!(bad
        .open::<Authorization>(AUTH, &key.verifying_key())
        .is_err());
    let bytes = canonical(&a).unwrap();
    let decoded: ciborium::Value = ciborium::from_reader(bytes.as_slice()).unwrap();
    let mut again = Vec::new();
    ciborium::into_writer(&decoded, &mut again).unwrap();
    assert_eq!(bytes, again);
}

#[test]
fn effect_identity_excludes_policy_and_analysis_but_not_destination() {
    let mut r = Request {
        tenant: Uuid::nil(),
        operation: [1; 32],
        intent: [2; 32],
        parameters: [3; 32],
        input: [4; 32],
        policy: [5; 32],
        effect_index: 0,
        destination: "first".into(),
        payload_digest: [6; 32],
    };
    let original = r.effect_id().unwrap();
    let commitment = r.commitment().unwrap();
    r.policy = [7; 32];
    r.intent = [8; 32];
    r.input = [9; 32];
    r.payload_digest = [10; 32];
    assert_eq!(original, r.effect_id().unwrap());
    assert_ne!(commitment, r.commitment().unwrap());
    r.destination = "second".into();
    assert_ne!(original, r.effect_id().unwrap());
}

#[test]
fn pinned_authorization_vector_matches_rust_encoder_and_signature() {
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("../vectors/authorization-v1.json")).unwrap();
    let json = vector["json"].as_str().unwrap();
    let auth: Authorization = serde_json::from_str(json).unwrap();
    let encoded = canonical(&auth).unwrap();
    assert_eq!(hex::encode(&encoded), vector["cbor_hex"].as_str().unwrap());
    assert_eq!(
        hex::encode(digest(AUTH, &auth).unwrap()),
        vector["digest_hex"].as_str().unwrap()
    );
    let key = SigningKey::from_bytes(&[7; 32]);
    let signed = Envelope::sign(&auth, AUTH, &key).unwrap();
    assert_eq!(
        hex::encode(key.verifying_key().to_bytes()),
        vector["public_key_hex"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(&signed.signature),
        vector["signature_hex"].as_str().unwrap()
    );
    signed
        .open::<Authorization>(AUTH, &key.verifying_key())
        .unwrap();
}

#[sqlx::test(migrations = "./migrations")]
async fn failure_after_consumption_rolls_everything_back(pool: PgPool) {
    let f = Fixture::new(pool).await;
    sqlx::query("ALTER TABLE ritual_outbox ADD CONSTRAINT injected_failure CHECK(FALSE)")
        .execute(f.store.pool())
        .await
        .unwrap();
    assert!(f.accept().await.is_err());
    let c: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT consumed_by FROM ritual_challenges WHERE id=$1")
            .bind(f.challenge.id)
            .fetch_one(f.store.pool())
            .await
            .unwrap();
    assert!(c.is_none());
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM ritual_effects")
        .fetch_one(f.store.pool())
        .await
        .unwrap();
    assert_eq!(n, 0);
    sqlx::query("ALTER TABLE ritual_outbox DROP CONSTRAINT injected_failure")
        .execute(f.store.pool())
        .await
        .unwrap();
    assert!(f.accept().await.is_ok());
}
#[sqlx::test(migrations = "./migrations")]
async fn fee_is_atomic_and_replay_is_free(pool: PgPool) {
    let mut f = Fixture::new(pool).await;
    f.store = f.store.with_simulated_fee(10).unwrap();
    f.store
        .set_simulated_balance(f.request.tenant, 9)
        .await
        .unwrap();
    assert!(f.accept().await.is_err());
    f.store
        .set_simulated_balance(f.request.tenant, 20)
        .await
        .unwrap();
    f.accept().await.unwrap();
    f.accept().await.unwrap();
    let balance: i64 =
        sqlx::query_scalar("SELECT balance FROM ritual_fee_accounts WHERE tenant=$1")
            .bind(f.request.tenant)
            .fetch_one(f.store.pool())
            .await
            .unwrap();
    assert_eq!(balance, 10);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM ritual_fee_ledger")
        .fetch_one(f.store.pool())
        .await
        .unwrap();
    assert_eq!(n, 1);
}
#[sqlx::test(migrations = "./migrations")]
async fn retry_requires_new_auth_and_durable_destination(pool: PgPool) {
    let f = Fixture::new(pool).await;
    f.accept().await.unwrap();
    let old = f.store.acquire("old", 30).await.unwrap().unwrap();
    sqlx::query("UPDATE ritual_attempts SET lease_until=0 WHERE id=$1")
        .bind(old.attempt)
        .execute(f.store.pool())
        .await
        .unwrap();
    f.store.recover_stale(old.effect).await.unwrap();
    let d = f.destination();
    assert!(f
        .store
        .retry_unknown(
            f.request.tenant,
            &f.request,
            &f.payload,
            &f.challenge,
            &f.bundle,
            &f.verifier,
            &f.auth,
            &d
        )
        .await
        .is_err());
    let (c, b, a) = f.second_authorization().await;
    assert!(f
        .store
        .retry_unknown(
            f.request.tenant,
            &f.request,
            &f.payload,
            &c,
            &b,
            &f.verifier,
            &a,
            &d
        )
        .await
        .unwrap());
    let new = f.store.acquire("new", 30).await.unwrap().unwrap();
    assert!(new.epoch > old.epoch);
    let evidence = d.deliver(&f.request, &f.payload).await.unwrap();
    assert!(f
        .store
        .confirm(&old, &evidence, &d.public_key())
        .await
        .is_err());
    f.store
        .confirm(&new, &evidence, &d.public_key())
        .await
        .unwrap();
}
#[sqlx::test(migrations = "./migrations")]
async fn signed_checkpoint_offline_wrong_root_and_key(pool: PgPool) {
    use arkhe_ritual::anchor::{self, GatewayCosignOutcome, RitualAnchorGateway};
    use arkhe_verify_core::release_keyset::message_with_domain;
    use arkhe_verify_core::rfc3161::{
        build_p256_tsa_chain_from_seeds, build_rfc3161_cms_token_from_seed,
    };
    use arkhe_wormgraph::anchor::{
        CheckpointTrust, TimestampAuthorityTrust, TimestampProof, WitnessCosignature,
        WitnessQuorumTrust,
    };
    use std::collections::BTreeMap;

    struct TestGateway {
        witnesses: Vec<SigningKey>,
        leaf_seed: [u8; 32],
        leaf_der: Vec<u8>,
        gen_time: u64,
    }

    #[async_trait::async_trait]
    impl RitualAnchorGateway for TestGateway {
        async fn timestamp_and_cosign(
            &self,
            checkpoint_digest: [u8; 32],
            timestamp_imprint: [u8; 32],
            witness_domain: &[u8],
        ) -> arkhe_ritual::Result<GatewayCosignOutcome> {
            let cms_der = build_rfc3161_cms_token_from_seed(
                &timestamp_imprint,
                1,
                self.gen_time,
                &self.leaf_seed,
                std::slice::from_ref(&self.leaf_der),
            )
            .map_err(|_| arkhe_ritual::Error::Rejected("cms"))?;
            let msg = message_with_domain(witness_domain, &checkpoint_digest);
            use ed25519_dalek::Signer;
            let witness_signatures = self
                .witnesses
                .iter()
                .map(|w| WitnessCosignature {
                    public_key: w.verifying_key().to_bytes(),
                    signature_hex: hex::encode(w.sign(&msg).to_bytes()),
                })
                .collect();
            Ok(GatewayCosignOutcome {
                timestamp_proof: TimestampProof::Rfc3161CmsToken {
                    tsa_id: "tsa-protocol-test".into(),
                    token_der_hex: hex::encode(cms_der),
                    gen_time: self.gen_time,
                    message_imprint_hex: hex::encode(timestamp_imprint),
                },
                gen_time: self.gen_time,
                witness_signatures,
            })
        }
    }

    let f = Fixture::new(pool).await;
    f.accept().await.unwrap();
    let a = f.store.acquire("worker", 30).await.unwrap().unwrap();
    let d = f.destination();
    let evidence = d.deliver(&f.request, &f.payload).await.unwrap();
    f.store
        .confirm(&a, &evidence, &d.public_key())
        .await
        .unwrap();
    let key = SigningKey::from_bytes(&[20; 32]);
    let log = [21; 32];
    let w1 = SigningKey::from_bytes(&[31; 32]);
    let w2 = SigningKey::from_bytes(&[32; 32]);
    let w3 = SigningKey::from_bytes(&[33; 32]);
    let root_seed = [0x41u8; 32];
    let leaf_seed = [0x42u8; 32];
    let (root_der, leaf_der) =
        build_p256_tsa_chain_from_seeds(&root_seed, &leaf_seed, 1_000, 3_000).unwrap();
    let gw = TestGateway {
        witnesses: vec![w1.clone(), w2.clone()],
        leaf_seed,
        leaf_der,
        gen_time: 1_800,
    };
    let mut p = anchor::append_receipt(
        f.store.pool(),
        f.request.tenant,
        a.effect,
        log,
        &key,
        &f.store.audit_key(),
        &gw,
    )
    .await
    .unwrap();
    let trust = CheckpointTrust {
        log_id: log,
        public_key: key.verifying_key().to_bytes(),
        tenant_id: f.request.tenant.to_string(),
        stream_id: "ritual-receipts-v1".into(),
        minimum_leaf_count: 1,
        maximum_leaf_count: 100,
        earliest_issued_at: 1_000,
        latest_issued_at: 3_000,
        rotated_keys: vec![],
        witness_quorum: Some(WitnessQuorumTrust {
            witness_public_keys: vec![
                w1.verifying_key().to_bytes(),
                w2.verifying_key().to_bytes(),
                w3.verifying_key().to_bytes(),
            ],
            threshold: 2,
        }),
        timestamp_trust: None,
        timestamp_authority: Some(TimestampAuthorityTrust {
            trusted_authorities: BTreeMap::new(),
            pinned_tsa_root_certs_der_hex: vec![hex::encode(&root_der)],
            max_skew_secs: 60,
            required: true,
            require_rfc3161_cms: true,
        }),
    };
    anchor::verify(&p, &trust, &f.store.audit_key()).unwrap();
    anchor::verify_authorization(&p, &trust, &f.store.audit_key(), &f.issuer.public_key()).unwrap();
    p.checkpoint.root[0] ^= 1;
    assert!(anchor::verify(&p, &trust, &f.store.audit_key()).is_err());
    // Even a correctly signed checkpoint with a different root must not validate
    // the original membership path.
    use ed25519_dalek::Signer;
    let original_signature = p.checkpoint.signature_hex.clone();
    p.checkpoint.signature_hex = hex::encode(key.sign(&p.checkpoint.signing_bytes()).to_bytes());
    assert!(anchor::verify(&p, &trust, &f.store.audit_key()).is_err());
    p.checkpoint.root[0] ^= 1;
    p.checkpoint.signature_hex = original_signature;
    let mut wrong = trust.clone();
    wrong.public_key = SigningKey::from_bytes(&[22; 32]).verifying_key().to_bytes();
    assert!(anchor::verify(&p, &wrong, &f.store.audit_key()).is_err());
    p.record[0] ^= 1;
    assert!(anchor::verify(&p, &trust, &f.store.audit_key()).is_err());
}
#[sqlx::test(migrations = "./migrations")]
async fn confirmed_effect_not_reauthorized_by_fresh_challenge(pool: PgPool) {
    let f = Fixture::new(pool).await;
    f.accept().await.unwrap();
    let a = f.store.acquire("worker", 30).await.unwrap().unwrap();
    let d = f.destination();
    let evidence = d.deliver(&f.request, &f.payload).await.unwrap();
    f.store
        .confirm(&a, &evidence, &d.public_key())
        .await
        .unwrap();
    let (c, b, a) = f.second_authorization().await;
    assert!(
        matches!(f.store.accept(f.request.tenant,&f.request,&f.payload,&c,&b,&f.verifier,&a).await.unwrap(),Accepted::Existing{state,..} if state=="confirmed")
    );
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM ritual_outbox")
        .fetch_one(f.store.pool())
        .await
        .unwrap();
    assert_eq!(n, 1);
}

fn build_restricted_url(admin_url: &str, user: &str, pass: &str) -> String {
    let rest = admin_url
        .strip_prefix("postgresql://")
        .or_else(|| admin_url.strip_prefix("postgres://"))
        .expect("DATABASE_URL must start with postgres:// or postgresql://");
    let host_and_path = match rest.split_once('@') {
        Some((_, rhs)) => rhs,
        None => rest,
    };
    format!("postgresql://{user}:{pass}@{host_and_path}")
}

fn is_insufficient_privilege(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Database(db_err) => db_err.code().as_deref() == Some("42501"),
        _ => false,
    }
}

#[tokio::test]
async fn ritual_store_enforces_force_rls_and_tenant_isolation() {
    use arkhe_ritual::anchor::{self, GatewayCosignOutcome, RitualAnchorGateway};
    use arkhe_verify_core::release_keyset::message_with_domain;
    use arkhe_verify_core::rfc3161::{
        build_p256_tsa_chain_from_seeds, build_rfc3161_cms_token_from_seed,
    };
    use arkhe_wormgraph::anchor::{TimestampProof, WitnessCosignature};
    use ed25519_dalek::Signer;
    use sqlx::postgres::PgPoolOptions;

    struct RlsTestGateway {
        witnesses: Vec<SigningKey>,
        leaf_seed: [u8; 32],
        leaf_der: Vec<u8>,
        gen_time: u64,
    }

    #[async_trait]
    impl RitualAnchorGateway for RlsTestGateway {
        async fn timestamp_and_cosign(
            &self,
            checkpoint_digest: [u8; 32],
            timestamp_imprint: [u8; 32],
            witness_domain: &[u8],
        ) -> Result<GatewayCosignOutcome> {
            let cms_der = build_rfc3161_cms_token_from_seed(
                &timestamp_imprint,
                1,
                self.gen_time,
                &self.leaf_seed,
                std::slice::from_ref(&self.leaf_der),
            )
            .map_err(|_| Error::Rejected("cms"))?;
            let msg = message_with_domain(witness_domain, &checkpoint_digest);
            let witness_signatures = self
                .witnesses
                .iter()
                .map(|w| WitnessCosignature {
                    public_key: w.verifying_key().to_bytes(),
                    signature_hex: hex::encode(w.sign(&msg).to_bytes()),
                })
                .collect();
            Ok(GatewayCosignOutcome {
                timestamp_proof: TimestampProof::Rfc3161CmsToken {
                    tsa_id: "tsa-ritual-rls-test".into(),
                    token_der_hex: hex::encode(cms_der),
                    gen_time: self.gen_time,
                    message_imprint_hex: hex::encode(timestamp_imprint),
                },
                gen_time: self.gen_time,
                witness_signatures,
            })
        }
    }

    let preprovisioned = std::env::var("ARKHE_RITUAL_TEST_DATABASE_URL")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let admin_url = std::env::var("ARKHE_TEST_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .ok()
        .filter(|v| !v.trim().is_empty());

    let restricted_url = match (preprovisioned, admin_url) {
        (Some(url), _) => url,
        (None, Some(admin_url)) => {
            let admin_pool = PgPoolOptions::new()
                .max_connections(4)
                .connect(&admin_url)
                .await
                .expect("connect postgres as admin");
            sqlx::migrate!("./migrations")
                .run(&admin_pool)
                .await
                .expect("run arkhe-ritual migrations");
            sqlx::raw_sql(
                r#"
                DO $$
                BEGIN
                  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'arkhe_ritual_test_login') THEN
                    CREATE ROLE arkhe_ritual_test_login
                      LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE INHERIT
                      PASSWORD 'arkhe_ritual_test_pw';
                  END IF;
                END $$;
                GRANT arkhe_ritual_app TO arkhe_ritual_test_login;
                "#,
            )
            .execute(&admin_pool)
            .await
            .expect("provision restricted login role inheriting arkhe_ritual_app");
            build_restricted_url(
                &admin_url,
                "arkhe_ritual_test_login",
                "arkhe_ritual_test_pw",
            )
        }
        (None, None) => {
            eprintln!("skipping ritual_store_enforces_force_rls_and_tenant_isolation (DATABASE_URL not set)");
            return;
        }
    };

    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&restricted_url)
        .await
        .expect("connect postgres as restricted ritual role");

    // 1. Verify strictly NOSUPERUSER + NOBYPASSRLS.
    let (rolsuper, rolbypassrls): (bool, bool) =
        sqlx::query_as("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user")
            .fetch_one(&pool)
            .await
            .expect("inspect current_user role flags");
    assert!(
        !rolsuper && !rolbypassrls,
        "ritual runtime role must be NOSUPERUSER NOBYPASSRLS"
    );

    // 2. Direct queries without SET LOCAL app.tenant_id MUST fail with insufficient_privilege (42501).
    for (table, query) in [
        (
            "ritual_fee_accounts",
            "SELECT count(*) FROM ritual_fee_accounts",
        ),
        (
            "ritual_challenges",
            "SELECT count(*) FROM ritual_challenges",
        ),
        ("ritual_effects", "SELECT count(*) FROM ritual_effects"),
        (
            "ritual_fee_ledger",
            "SELECT count(*) FROM ritual_fee_ledger",
        ),
        (
            "ritual_log_leaves",
            "SELECT count(*) FROM ritual_log_leaves",
        ),
        (
            "ritual_authorizations",
            "SELECT count(*) FROM ritual_authorizations",
        ),
        ("ritual_outbox", "SELECT count(*) FROM ritual_outbox"),
    ] {
        let err = sqlx::query_scalar::<_, i64>(query)
            .fetch_one(&pool)
            .await
            .expect_err(&format!(
                "querying {table} without app.tenant_id must fail closed"
            ));
        assert!(
            is_insufficient_privilege(&err),
            "expected SQLSTATE 42501 (insufficient_privilege) on {table}, got: {err:?}"
        );
    }

    // 3. Normal arkhe_ritual_app session MUST NOT mutate host control tables.
    let control_err =
        sqlx::query("UPDATE ritual_control SET emergency_stop = true WHERE singleton")
            .execute(&pool)
            .await
            .expect_err("arkhe_ritual_app must not update ritual_control");
    assert!(
        is_insufficient_privilege(&control_err),
        "expected insufficient_privilege updating ritual_control, got: {control_err:?}"
    );

    // 4. Execute full store + worker + anchor flow for Tenant A and Tenant B under restricted role.
    let vendor = SigningKey::from_bytes(&[1; 32]);
    let app = SigningKey::from_bytes(&[2; 32]);
    let issuer = GateIssuer::new(SigningKey::from_bytes(&[3; 32]));
    let dest_key = SigningKey::from_bytes(&[11; 32]);
    let store = Store::new(
        pool.clone(),
        issuer.public_key(),
        SigningKey::from_bytes(&[4; 32]),
    )
    .with_simulated_fee(5)
    .unwrap();

    let dest_name = format!("rls-dest-{}", Uuid::new_v4());
    store
        .register_destination(&dest_name, &dest_key.verifying_key())
        .await
        .expect("admin role registers destination");
    let policy = hash(b"rls-policy", Uuid::new_v4().as_bytes());
    store
        .set_policy(policy, true)
        .await
        .expect("admin role activates policy");

    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();
    store
        .set_simulated_balance(tenant_a, 100)
        .await
        .expect("fund tenant A");
    store
        .set_simulated_balance(tenant_b, 200)
        .await
        .expect("fund tenant B");

    let payload_a = b"tenant-a-payload".to_vec();
    let payload_b = b"tenant-b-payload".to_vec();
    let req_a = Request {
        tenant: tenant_a,
        operation: hash(b"op-a", tenant_a.as_bytes()),
        intent: [6; 32],
        parameters: [7; 32],
        input: [8; 32],
        policy,
        effect_index: 0,
        destination: dest_name.clone(),
        payload_digest: hash(b"AKG:RITUAL:PAYLOAD:v1\0", &payload_a),
    };
    let req_b = Request {
        tenant: tenant_b,
        operation: hash(b"op-b", tenant_b.as_bytes()),
        intent: [6; 32],
        parameters: [7; 32],
        input: [8; 32],
        policy,
        effect_index: 0,
        destination: dest_name.clone(),
        payload_digest: hash(b"AKG:RITUAL:PAYLOAD:v1\0", &payload_b),
    };

    let ch_a = store
        .issue_challenge(tenant_a, &req_a, 300)
        .await
        .expect("issue tenant A challenge");
    let ch_b = store
        .issue_challenge(tenant_b, &req_b, 300)
        .await
        .expect("issue tenant B challenge");

    let verifier = MockPlatformVerifier::new(vendor.verifying_key(), [[10; 32]], true);
    let now = store.now().await.unwrap();
    let bundle_a = make_bundle(&vendor, &app, &req_a, &ch_a);
    let verified_a = verifier
        .verify(&bundle_a, &ch_a, &req_a, &payload_a, now)
        .unwrap();
    let auth_a = issuer
        .issue(&Rule(true), &verified_a, &ch_a, now, 300)
        .await
        .unwrap();

    let bundle_b = make_bundle(&vendor, &app, &req_b, &ch_b);
    let verified_b = verifier
        .verify(&bundle_b, &ch_b, &req_b, &payload_b, now)
        .unwrap();
    let auth_b = issuer
        .issue(&Rule(true), &verified_b, &ch_b, now, 300)
        .await
        .unwrap();

    let Accepted::New(effect_a) = store
        .accept(
            tenant_a, &req_a, &payload_a, &ch_a, &bundle_a, &verifier, &auth_a,
        )
        .await
        .expect("accept tenant A effect")
    else {
        panic!("expected Accepted::New for tenant A");
    };
    let Accepted::New(effect_b) = store
        .accept(
            tenant_b, &req_b, &payload_b, &ch_b, &bundle_b, &verifier, &auth_b,
        )
        .await
        .expect("accept tenant B effect")
    else {
        panic!("expected Accepted::New for tenant B");
    };

    // Worker acquires, delivers, and confirms both effects across tenants.
    let dest = DatabaseDestination::new(pool.clone(), dest_name.clone(), dest_key);
    for _ in 0..2 {
        let acquired = store
            .acquire("rls-worker", 30)
            .await
            .expect("worker acquire")
            .expect("expected queued effect");
        let evidence = dest
            .deliver(&acquired.request, &acquired.payload)
            .await
            .expect("destination deliver");
        store
            .confirm(&acquired, &evidence, &dest.public_key())
            .await
            .expect("worker confirm");
    }

    // Anchor both receipts into ritual_log_leaves.
    let checkpoint_key = SigningKey::from_bytes(&[20; 32]);
    let w1 = SigningKey::from_bytes(&[31; 32]);
    let w2 = SigningKey::from_bytes(&[32; 32]);
    let root_seed = [0x41u8; 32];
    let leaf_seed = [0x42u8; 32];
    let (_root_der, leaf_der) =
        build_p256_tsa_chain_from_seeds(&root_seed, &leaf_seed, 1_000, 3_000).unwrap();
    let gw = RlsTestGateway {
        witnesses: vec![w1, w2],
        leaf_seed,
        leaf_der,
        gen_time: 1_800,
    };
    anchor::append_receipt(
        &pool,
        tenant_a,
        effect_a,
        [21; 32],
        &checkpoint_key,
        &store.audit_key(),
        &gw,
    )
    .await
    .expect("append tenant A receipt");
    anchor::append_receipt(
        &pool,
        tenant_b,
        effect_b,
        [21; 32],
        &checkpoint_key,
        &store.audit_key(),
        &gw,
    )
    .await
    .expect("append tenant B receipt");

    // 5. Prove PostgreSQL FORCE RLS blocks tenant A from reading or updating tenant B's rows
    // even when queries omit a WHERE tenant = ... filter.
    let mut tx = begin_tenant_tx(&pool, tenant_a)
        .await
        .expect("begin tenant A tx");

    let leaked_challenges: i64 =
        sqlx::query_scalar("SELECT count(*) FROM ritual_challenges WHERE id = $1")
            .bind(ch_b.id)
            .fetch_one(&mut *tx)
            .await
            .expect("select ritual_challenges");
    assert_eq!(
        leaked_challenges, 0,
        "tenant A must not see tenant B challenge"
    );

    let updated_challenges = sqlx::query("UPDATE ritual_challenges SET expires = 0 WHERE id = $1")
        .bind(ch_b.id)
        .execute(&mut *tx)
        .await
        .expect("update ritual_challenges")
        .rows_affected();
    assert_eq!(
        updated_challenges, 0,
        "tenant A must not update tenant B challenge"
    );

    let leaked_effects: i64 =
        sqlx::query_scalar("SELECT count(*) FROM ritual_effects WHERE id = $1")
            .bind(effect_b.as_slice())
            .fetch_one(&mut *tx)
            .await
            .expect("select ritual_effects");
    assert_eq!(leaked_effects, 0, "tenant A must not see tenant B effect");

    let updated_effects =
        sqlx::query("UPDATE ritual_effects SET state = 'cancelled' WHERE id = $1")
            .bind(effect_b.as_slice())
            .execute(&mut *tx)
            .await
            .expect("update ritual_effects")
            .rows_affected();
    assert_eq!(
        updated_effects, 0,
        "tenant A must not update tenant B effect"
    );

    let leaked_accounts: i64 =
        sqlx::query_scalar("SELECT count(*) FROM ritual_fee_accounts WHERE tenant = $1")
            .bind(tenant_b)
            .fetch_one(&mut *tx)
            .await
            .expect("select ritual_fee_accounts");
    assert_eq!(
        leaked_accounts, 0,
        "tenant A must not see tenant B fee account"
    );

    let updated_accounts =
        sqlx::query("UPDATE ritual_fee_accounts SET balance = 0 WHERE tenant = $1")
            .bind(tenant_b)
            .execute(&mut *tx)
            .await
            .expect("update ritual_fee_accounts")
            .rows_affected();
    assert_eq!(
        updated_accounts, 0,
        "tenant A must not update tenant B fee account"
    );

    let leaked_leaves: i64 =
        sqlx::query_scalar("SELECT count(*) FROM ritual_log_leaves WHERE effect = $1")
            .bind(effect_b.as_slice())
            .fetch_one(&mut *tx)
            .await
            .expect("select ritual_log_leaves");
    assert_eq!(
        leaked_leaves, 0,
        "tenant A must not see tenant B log leaves"
    );

    let leaked_ledger: i64 =
        sqlx::query_scalar("SELECT count(*) FROM ritual_fee_ledger WHERE effect = $1")
            .bind(effect_b.as_slice())
            .fetch_one(&mut *tx)
            .await
            .expect("select ritual_fee_ledger");
    assert_eq!(
        leaked_ledger, 0,
        "tenant A must not see tenant B fee ledger"
    );

    let leaked_auths: i64 =
        sqlx::query_scalar("SELECT count(*) FROM ritual_authorizations WHERE effect = $1")
            .bind(effect_b.as_slice())
            .fetch_one(&mut *tx)
            .await
            .expect("select ritual_authorizations");
    assert_eq!(
        leaked_auths, 0,
        "tenant A must not see tenant B authorizations"
    );

    let leaked_outbox: i64 =
        sqlx::query_scalar("SELECT count(*) FROM ritual_outbox WHERE effect = $1")
            .bind(effect_b.as_slice())
            .fetch_one(&mut *tx)
            .await
            .expect("select ritual_outbox");
    assert_eq!(leaked_outbox, 0, "tenant A must not see tenant B outbox");

    // Tenant A CAN see its own rows.
    let own_effects: i64 = sqlx::query_scalar("SELECT count(*) FROM ritual_effects WHERE id = $1")
        .bind(effect_a.as_slice())
        .fetch_one(&mut *tx)
        .await
        .expect("select own ritual_effects");
    assert_eq!(own_effects, 1, "tenant A must see its own effect");

    let own_leaves: i64 =
        sqlx::query_scalar("SELECT count(*) FROM ritual_log_leaves WHERE effect = $1")
            .bind(effect_a.as_slice())
            .fetch_one(&mut *tx)
            .await
            .expect("select own ritual_log_leaves");
    assert_eq!(own_leaves, 1, "tenant A must see its own log leaf");

    tx.commit().await.expect("commit tenant A tx");
}
