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

#[sqlx::test(migrations = "./migrations")]
async fn append_receipt_incremental_mmr_avoids_full_scan_and_releases_lock_before_gateway(
    pool: PgPool,
) {
    use arkhe_core::Digest32;
    use arkhe_ritual::anchor::{self, GatewayCosignOutcome, RitualAnchorGateway};
    use arkhe_verify_core::mmr::Mmr;
    use arkhe_verify_core::release_keyset::message_with_domain;
    use arkhe_verify_core::rfc3161::{
        build_p256_tsa_chain_from_seeds, build_rfc3161_cms_token_from_seed,
    };
    use arkhe_wormgraph::anchor::{
        CheckpointTrust, TimestampAuthorityTrust, TimestampProof, WitnessCosignature,
        WitnessQuorumTrust,
    };
    use arkhe_wormgraph::regenerate::rebuild;
    use ed25519_dalek::Signer;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::Notify;

    #[derive(Clone)]
    struct GateControlledGateway {
        witnesses: Vec<SigningKey>,
        leaf_seed: [u8; 32],
        leaf_der: Vec<u8>,
        gen_time: u64,
        entered: Option<Arc<Notify>>,
        release: Option<Arc<Notify>>,
        parked_once: Arc<AtomicBool>,
    }

    #[async_trait::async_trait]
    impl RitualAnchorGateway for GateControlledGateway {
        async fn timestamp_and_cosign(
            &self,
            checkpoint_digest: [u8; 32],
            timestamp_imprint: [u8; 32],
            witness_domain: &[u8],
        ) -> arkhe_ritual::Result<GatewayCosignOutcome> {
            if let (Some(entered), Some(release)) = (&self.entered, &self.release) {
                if !self.parked_once.swap(true, Ordering::SeqCst) {
                    entered.notify_one();
                    release.notified().await;
                }
            }
            let cms_der = build_rfc3161_cms_token_from_seed(
                &timestamp_imprint,
                1,
                self.gen_time,
                &self.leaf_seed,
                std::slice::from_ref(&self.leaf_der),
            )
            .map_err(|_| arkhe_ritual::Error::Rejected("cms"))?;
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
                    tsa_id: "tsa-incremental-test".into(),
                    token_der_hex: hex::encode(cms_der),
                    gen_time: self.gen_time,
                    message_imprint_hex: hex::encode(timestamp_imprint),
                },
                gen_time: self.gen_time,
                witness_signatures,
            })
        }
    }

    async fn confirm_effect(f: &Fixture, tenant: Uuid, idx: u64) -> Hash {
        let payload = format!("payload-{tenant}-{idx}").into_bytes();
        let req = Request {
            tenant,
            operation: [5; 32],
            intent: [6; 32],
            parameters: [7; 32],
            input: [8; 32],
            policy: f.request.policy,
            effect_index: idx as u32,
            destination: f.request.destination.clone(),
            payload_digest: hash(b"AKG:RITUAL:PAYLOAD:v1\0", &payload),
        };
        let challenge = f.store.issue_challenge(tenant, &req, 300).await.unwrap();
        let bundle = make_bundle(&f.vendor, &f.app, &req, &challenge);
        let now = f.store.now().await.unwrap();
        let verified = f
            .verifier
            .verify(&bundle, &challenge, &req, &payload, now)
            .unwrap();
        let auth = f
            .issuer
            .issue(&Rule(true), &verified, &challenge, now, 300)
            .await
            .unwrap();
        f.store
            .accept(
                tenant,
                &req,
                &payload,
                &challenge,
                &bundle,
                &f.verifier,
                &auth,
            )
            .await
            .unwrap();
        let acquired = f.store.acquire("worker", 30).await.unwrap().unwrap();
        let dest = f.destination();
        let evidence = dest.deliver(&req, &payload).await.unwrap();
        f.store
            .confirm(&acquired, &evidence, &dest.public_key())
            .await
            .unwrap();
        acquired.effect
    }

    let f = Fixture::new(pool).await;
    let tenant_a = f.request.tenant;
    let tenant_b = Uuid::new_v4();

    let cp_key = SigningKey::from_bytes(&[20; 32]);
    let log_id = [21; 32];
    let w1 = SigningKey::from_bytes(&[31; 32]);
    let w2 = SigningKey::from_bytes(&[32; 32]);
    let w3 = SigningKey::from_bytes(&[33; 32]);
    let root_seed = [0x41u8; 32];
    let leaf_seed = [0x42u8; 32];
    let (root_der, leaf_der) =
        build_p256_tsa_chain_from_seeds(&root_seed, &leaf_seed, 1_000, 3_000).unwrap();

    let fast_gw = GateControlledGateway {
        witnesses: vec![w1.clone(), w2.clone()],
        leaf_seed,
        leaf_der: leaf_der.clone(),
        gen_time: 1_850,
        entered: None,
        release: None,
        parked_once: Arc::new(AtomicBool::new(false)),
    };

    let make_trust = |tenant: Uuid| CheckpointTrust {
        log_id,
        public_key: cp_key.verifying_key().to_bytes(),
        tenant_id: tenant.to_string(),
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
    let trust_a = make_trust(tenant_a);
    let trust_b = make_trust(tenant_b);

    // 1. Paridade bit-a-bit de raiz, picos, mmr_size e provas ao longo de 9 folhas
    //    (cobrindo múltiplas fronteiras de potência de 2: 1, 2, 4, 8 e 9).
    let mut effects_a = Vec::new();
    let mut records_a = Vec::new();
    let mut raw_leaves_a = Vec::new();

    for idx in 0..9u64 {
        let eff = confirm_effect(&f, tenant_a, idx).await;
        effects_a.push(eff);
        let pkg = anchor::append_receipt(
            f.store.pool(),
            tenant_a,
            eff,
            log_id,
            &cp_key,
            &f.store.audit_key(),
            &fast_gw,
        )
        .await
        .unwrap();

        records_a.push(Digest32(pkg.record));
        raw_leaves_a.push(pkg.record.to_vec());

        let rebuilt = rebuild(&records_a).unwrap();
        let full_mmr = Mmr::from_raw_leaves(&raw_leaves_a);
        let full_proof = full_mmr.generate_proof(idx as usize).unwrap();

        assert_eq!(pkg.position, idx);
        assert_eq!(pkg.checkpoint.leaf_count, rebuilt.leaf_count);
        assert_eq!(pkg.checkpoint.mmr_size, rebuilt.mmr_size);
        assert_eq!(pkg.checkpoint.root, rebuilt.root.0);
        assert_eq!(pkg.checkpoint.binding().peaks, rebuilt.peaks);
        assert_eq!(pkg.proof, full_proof);

        anchor::verify(&pkg, &trust_a, &f.store.audit_key()).unwrap();
        anchor::verify_authorization(&pkg, &trust_a, &f.store.audit_key(), &f.issuer.public_key())
            .unwrap();
    }

    // Reancoragem idempotente de folhas históricas (posições 0 e 3) deve gerar prova O(log N)
    // bit-a-bit idêntica à reconstrução completa sem incrementar leaf_count.
    let full_mmr_9 = Mmr::from_raw_leaves(&raw_leaves_a);
    for hist_idx in [0usize, 3usize] {
        let reanchored = anchor::append_receipt(
            f.store.pool(),
            tenant_a,
            effects_a[hist_idx],
            log_id,
            &cp_key,
            &f.store.audit_key(),
            &fast_gw,
        )
        .await
        .unwrap();
        assert_eq!(reanchored.position, hist_idx as u64);
        assert_eq!(reanchored.checkpoint.leaf_count, 9);
        assert_eq!(reanchored.checkpoint.root, full_mmr_9.root());
        assert_eq!(
            reanchored.proof,
            full_mmr_9.generate_proof(hist_idx).unwrap()
        );
        anchor::verify(&reanchored, &trust_a, &f.store.audit_key()).unwrap();
    }

    let (persisted_leaves, persisted_mmr_size): (i64, i64) =
        sqlx::query_as("SELECT leaf_count, mmr_size FROM ritual_tenant_mmr_state WHERE tenant=$1")
            .bind(tenant_a)
            .fetch_one(f.store.pool())
            .await
            .unwrap();
    assert_eq!(persisted_leaves, 9);
    assert_eq!(persisted_mmr_size, full_mmr_9.node_count() as i64);
    let persisted_nodes: i64 =
        sqlx::query_scalar("SELECT count(*) FROM ritual_log_mmr_nodes WHERE tenant=$1")
            .bind(tenant_a)
            .fetch_one(f.store.pool())
            .await
            .unwrap();
    assert_eq!(persisted_nodes, full_mmr_9.node_count() as i64);

    // 2. Ausência de bloqueio entre tenants e liberação do lock antes do RPC externo do gateway.
    let effect_a10 = confirm_effect(&f, tenant_a, 9).await;
    let effect_b0 = confirm_effect(&f, tenant_b, 0).await;

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let blocking_gw = GateControlledGateway {
        witnesses: vec![w1.clone(), w2.clone()],
        leaf_seed,
        leaf_der,
        gen_time: 1_850,
        entered: Some(Arc::clone(&entered)),
        release: Some(Arc::clone(&release)),
        parked_once: Arc::new(AtomicBool::new(false)),
    };

    let pool_a = f.store.pool().clone();
    let cp_key_a = cp_key.clone();
    let audit_key_a = f.store.audit_key();
    let tenant_a_task = tokio::spawn(async move {
        anchor::append_receipt(
            &pool_a,
            tenant_a,
            effect_a10,
            log_id,
            &cp_key_a,
            &audit_key_a,
            &blocking_gw,
        )
        .await
    });

    // Aguarda Tenant A entrar em sign_and_attest_checkpoint (já após o commit do banco).
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("tenant A deve alcançar o gateway");

    // Enquanto Tenant A está bloqueado no gateway, Tenant B deve concluir append_receipt
    // sem qualquer bloqueio, e ritual_control também não deve estar travado.
    let pkg_b = tokio::time::timeout(
        Duration::from_secs(5),
        anchor::append_receipt(
            f.store.pool(),
            tenant_b,
            effect_b0,
            log_id,
            &cp_key,
            &f.store.audit_key(),
            &fast_gw,
        ),
    )
    .await
    .expect("tenant B não deve bloquear enquanto tenant A aguarda o gateway")
    .unwrap();
    anchor::verify(&pkg_b, &trust_b, &f.store.audit_key()).unwrap();

    tokio::time::timeout(Duration::from_secs(5), f.store.set_policy([0xEE; 32], true))
        .await
        .expect("ritual_control não deve ficar bloqueado durante RPC do gateway")
        .unwrap();

    // O estado de Tenant A já deve estar commitado com 10 folhas mesmo antes do gateway responder.
    let committed_a_leaves: i64 =
        sqlx::query_scalar("SELECT leaf_count FROM ritual_tenant_mmr_state WHERE tenant=$1")
            .bind(tenant_a)
            .fetch_one(f.store.pool())
            .await
            .unwrap();
    assert_eq!(committed_a_leaves, 10);

    // Libera o gateway de Tenant A e valida paridade bit-a-bit da 10ª folha.
    release.notify_one();
    let pkg_a10 = tokio::time::timeout(Duration::from_secs(5), tenant_a_task)
        .await
        .expect("tenant A deve concluir após liberação do gateway")
        .unwrap()
        .unwrap();
    raw_leaves_a.push(pkg_a10.record.to_vec());
    let full_mmr_10 = Mmr::from_raw_leaves(&raw_leaves_a);
    assert_eq!(pkg_a10.position, 9);
    assert_eq!(pkg_a10.checkpoint.leaf_count, 10);
    assert_eq!(pkg_a10.checkpoint.root, full_mmr_10.root());
    assert_eq!(pkg_a10.proof, full_mmr_10.generate_proof(9).unwrap());
    anchor::verify(&pkg_a10, &trust_a, &f.store.audit_key()).unwrap();
}

#[sqlx::test(migrations = "./migrations")]
async fn append_receipt_releases_lock_before_gateway_and_retries_idempotently(pool: PgPool) {
    use arkhe_ritual::anchor::{self, GatewayCosignOutcome, RitualAnchorGateway};
    use arkhe_verify_core::release_keyset::message_with_domain;
    use arkhe_verify_core::rfc3161::{
        build_p256_tsa_chain_from_seeds, build_rfc3161_cms_token_from_seed,
    };
    use arkhe_wormgraph::anchor::{
        CheckpointTrust, TimestampAuthorityTrust, TimestampProof, WitnessCosignature,
        WitnessQuorumTrust,
    };
    use ed25519_dalek::Signer;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct LockCheckingGateway {
        pool: PgPool,
        tenant: Uuid,
        expected_effect: Hash,
        witnesses: Vec<SigningKey>,
        leaf_seed: [u8; 32],
        leaf_der: Vec<u8>,
        gen_time: u64,
        fail_once: AtomicBool,
        verified_calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl RitualAnchorGateway for LockCheckingGateway {
        async fn timestamp_and_cosign(
            &self,
            checkpoint_digest: [u8; 32],
            timestamp_imprint: [u8; 32],
            witness_domain: &[u8],
        ) -> arkhe_ritual::Result<GatewayCosignOutcome> {
            // Antes de responder ao RPC, o lock `FOR UPDATE` em `ritual_control` já deve
            // ter sido liberado e a folha já deve estar comitada em `ritual_log_leaves`.
            let mut probe_tx = self.pool.begin().await?;
            sqlx::query("SELECT singleton FROM ritual_control WHERE singleton FOR UPDATE NOWAIT")
                .fetch_one(&mut *probe_tx)
                .await
                .expect("ritual_control FOR UPDATE lock must be released before gateway RPC");
            let committed_leaves: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM ritual_log_leaves WHERE tenant=$1 AND effect=$2",
            )
            .bind(self.tenant)
            .bind(self.expected_effect.as_slice())
            .fetch_one(&mut *probe_tx)
            .await?;
            probe_tx.commit().await?;
            assert_eq!(
                committed_leaves, 1,
                "ritual_log_leaves row must be committed before gateway RPC"
            );
            self.verified_calls.fetch_add(1, Ordering::SeqCst);

            if self.fail_once.swap(false, Ordering::SeqCst) {
                return Err(Error::Rejected("transient gateway failure"));
            }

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
                    tsa_id: "tsa-lock-check".into(),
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
    let a1 = f.store.acquire("worker", 30).await.unwrap().unwrap();
    let d = f.destination();
    let ev1 = d.deliver(&f.request, &f.payload).await.unwrap();
    f.store.confirm(&a1, &ev1, &d.public_key()).await.unwrap();

    // Prepara um segundo efeito confirmado no mesmo tenant para validar MMR multi-folha.
    let mut req2 = f.request.clone();
    req2.effect_index = 1;
    let c2 = f
        .store
        .issue_challenge(req2.tenant, &req2, 300)
        .await
        .unwrap();
    let b2 = make_bundle(&f.vendor, &f.app, &req2, &c2);
    let now = f.store.now().await.unwrap();
    let v2 = f.verifier.verify(&b2, &c2, &req2, &f.payload, now).unwrap();
    let auth2 = f
        .issuer
        .issue(&Rule(true), &v2, &c2, now, 300)
        .await
        .unwrap();
    f.store
        .accept(
            req2.tenant,
            &req2,
            &f.payload,
            &c2,
            &b2,
            &f.verifier,
            &auth2,
        )
        .await
        .unwrap();
    let a2 = f.store.acquire("worker", 30).await.unwrap().unwrap();
    let ev2 = d.deliver(&req2, &f.payload).await.unwrap();
    f.store.confirm(&a2, &ev2, &d.public_key()).await.unwrap();

    let key = SigningKey::from_bytes(&[20; 32]);
    let log = [21; 32];
    let w1 = SigningKey::from_bytes(&[31; 32]);
    let w2 = SigningKey::from_bytes(&[32; 32]);
    let w3 = SigningKey::from_bytes(&[33; 32]);
    let root_seed = [0x41u8; 32];
    let leaf_seed = [0x42u8; 32];
    let (root_der, leaf_der) =
        build_p256_tsa_chain_from_seeds(&root_seed, &leaf_seed, 1_000, 3_000).unwrap();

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

    let gw1 = LockCheckingGateway {
        pool: f.store.pool().clone(),
        tenant: f.request.tenant,
        expected_effect: a1.effect,
        witnesses: vec![w1.clone(), w2.clone()],
        leaf_seed,
        leaf_der: leaf_der.clone(),
        gen_time: 1_800,
        fail_once: AtomicBool::new(false),
        verified_calls: AtomicUsize::new(0),
    };
    let pkg1 = anchor::append_receipt(
        f.store.pool(),
        f.request.tenant,
        a1.effect,
        log,
        &key,
        &f.store.audit_key(),
        &gw1,
    )
    .await
    .unwrap();
    assert_eq!(pkg1.position, 0);
    assert_eq!(pkg1.checkpoint.leaf_count, 1);
    assert!(gw1.verified_calls.load(Ordering::SeqCst) >= 2);
    anchor::verify(&pkg1, &trust, &f.store.audit_key()).unwrap();
    anchor::verify_authorization(&pkg1, &trust, &f.store.audit_key(), &f.issuer.public_key())
        .unwrap();

    // Simula falha transitória do gateway após o commit e valida reexecução idempotente.
    let gw2 = LockCheckingGateway {
        pool: f.store.pool().clone(),
        tenant: req2.tenant,
        expected_effect: a2.effect,
        witnesses: vec![w1.clone(), w2.clone()],
        leaf_seed,
        leaf_der,
        gen_time: 1_805,
        fail_once: AtomicBool::new(true),
        verified_calls: AtomicUsize::new(0),
    };
    assert!(anchor::append_receipt(
        f.store.pool(),
        req2.tenant,
        a2.effect,
        log,
        &key,
        &f.store.audit_key(),
        &gw2,
    )
    .await
    .is_err());

    let pkg2 = anchor::append_receipt(
        f.store.pool(),
        req2.tenant,
        a2.effect,
        log,
        &key,
        &f.store.audit_key(),
        &gw2,
    )
    .await
    .unwrap();
    assert_eq!(pkg2.position, 1);
    assert_eq!(pkg2.checkpoint.leaf_count, 2);
    assert!(gw2.verified_calls.load(Ordering::SeqCst) >= 3);
    anchor::verify(&pkg2, &trust, &f.store.audit_key()).unwrap();
    anchor::verify_authorization(&pkg2, &trust, &f.store.audit_key(), &f.issuer.public_key())
        .unwrap();

    let total_leaves: i64 =
        sqlx::query_scalar("SELECT count(*) FROM ritual_log_leaves WHERE tenant=$1")
            .bind(f.request.tenant)
            .fetch_one(f.store.pool())
            .await
            .unwrap();
    assert_eq!(total_leaves, 2);
}

fn build_restricted_ritual_url(admin_url: &str, user: &str, pass: &str) -> String {
    let rest = admin_url
        .strip_prefix("postgresql://")
        .or_else(|| admin_url.strip_prefix("postgres://"))
        .expect("DATABASE_URL deve iniciar com postgres:// ou postgresql://");
    let host_and_path = match rest.split_once('@') {
        Some((_, rhs)) => rhs,
        None => rest,
    };
    format!("postgresql://{user}:{pass}@{host_and_path}")
}

async fn provision_restricted_ritual_url() -> Option<String> {
    if let Ok(url) = std::env::var("ARKHE_RITUAL_TEST_DATABASE_URL") {
        if !url.trim().is_empty() {
            return Some(url);
        }
    }
    let admin_url = std::env::var("ARKHE_TEST_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .ok()
        .filter(|v| !v.trim().is_empty())?;

    let admin_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&admin_url)
        .await
        .expect("conectar ao PostgreSQL como admin para provisionar role restrita");
    sqlx::migrate!("./migrations")
        .run(&admin_pool)
        .await
        .expect("aplicar migrações de arkhe-ritual antes do teste RLS");
    sqlx::raw_sql(
        r#"
        DO $$
        BEGIN
          IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'arkhe_ritual_test_login') THEN
            CREATE ROLE arkhe_ritual_test_login
              LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE INHERIT
              PASSWORD 'arkhe_ritual_test_pw';
          END IF;
        EXCEPTION WHEN duplicate_object THEN
          NULL;
        END $$;
        GRANT arkhe_ritual_app TO arkhe_ritual_test_login;
        "#,
    )
    .execute(&admin_pool)
    .await
    .expect("provisionar role restrita herdando arkhe_ritual_app");

    Some(build_restricted_ritual_url(
        &admin_url,
        "arkhe_ritual_test_login",
        "arkhe_ritual_test_pw",
    ))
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
                    tsa_id: "tsa-rls-test".into(),
                    token_der_hex: hex::encode(cms_der),
                    gen_time: self.gen_time,
                    message_imprint_hex: hex::encode(timestamp_imprint),
                },
                gen_time: self.gen_time,
                witness_signatures,
            })
        }
    }

    let Some(restricted_url) = provision_restricted_ritual_url().await else {
        eprintln!(
            "pulando ritual_store_enforces_force_rls_and_tenant_isolation (ARKHE_RITUAL_TEST_DATABASE_URL/DATABASE_URL não definido)"
        );
        return;
    };

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&restricted_url)
        .await
        .expect("conectar ao PostgreSQL com role restrita de arkhe-ritual");

    // 1. Verificar estritamente NOSUPERUSER e NOBYPASSRLS.
    let (rolsuper, rolbypassrls): (bool, bool) =
        sqlx::query_as("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user")
            .fetch_one(&pool)
            .await
            .expect("inspecionar flags de current_user");
    assert!(
        !rolsuper && !rolbypassrls,
        "role de execução de arkhe-ritual deve ser NOSUPERUSER NOBYPASSRLS"
    );

    // 2. Consultas sem app.tenant_id devem falhar fechado com insufficient_privilege (42501).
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
            "ritual_tenant_mmr_state",
            "SELECT count(*) FROM ritual_tenant_mmr_state",
        ),
        (
            "ritual_log_mmr_nodes",
            "SELECT count(*) FROM ritual_log_mmr_nodes",
        ),
    ] {
        let err = sqlx::query_scalar::<_, i64>(query)
            .fetch_one(&pool)
            .await
            .expect_err(&format!(
                "consultar {table} sem app.tenant_id deve falhar fechado sob FORCE RLS"
            ));
        let sqlstate = err
            .as_database_error()
            .and_then(|db_err| db_err.code())
            .map(|c| c.into_owned());
        assert_eq!(
            sqlstate.as_deref(),
            Some("42501"),
            "esperado SQLSTATE 42501 (insufficient_privilege) em {table}, obtido: {err:?}"
        );
    }

    // 3. Tabelas de controle de host devem ser somente-leitura para arkhe_ritual_app e arkhe_ritual_worker.
    let mut app_tx = begin_tenant_tx(&pool, Uuid::new_v4())
        .await
        .expect("abrir transação de app");
    assert!(
        sqlx::query("UPDATE ritual_control SET emergency_stop = true WHERE singleton")
            .execute(&mut *app_tx)
            .await
            .is_err(),
        "arkhe_ritual_app não pode mutar ritual_control"
    );
    app_tx.rollback().await.unwrap();

    let mut worker_tx = begin_worker_tx(&pool)
        .await
        .expect("abrir transação de worker");
    assert!(
        sqlx::query("UPDATE ritual_control SET emergency_stop = true WHERE singleton")
            .execute(&mut *worker_tx)
            .await
            .is_err(),
        "arkhe_ritual_worker não pode mutar ritual_control"
    );
    worker_tx.rollback().await.unwrap();

    // 4. Fluxo completo para tenant_a e tenant_b sob a role restrita.
    let vendor = SigningKey::from_bytes(&[1; 32]);
    let app = SigningKey::from_bytes(&[2; 32]);
    let issuer = GateIssuer::new(SigningKey::from_bytes(&[3; 32]));
    let audit = SigningKey::from_bytes(&[4; 32]);
    let dest_key = SigningKey::from_bytes(&[11; 32]);
    let dest_name = format!("rls-dest-{}", Uuid::new_v4());
    let mut policy_digest = [0u8; 32];
    policy_digest[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    policy_digest[16..].copy_from_slice(Uuid::new_v4().as_bytes());

    let store = Store::new(pool.clone(), issuer.public_key(), audit)
        .with_simulated_fee(5)
        .unwrap();
    store
        .register_destination(&dest_name, &dest_key.verifying_key())
        .await
        .expect("admin deve registrar destino");
    store
        .set_policy(policy_digest, true)
        .await
        .expect("admin deve ativar política");

    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();
    store
        .set_simulated_balance(tenant_a, 100)
        .await
        .expect("financiar saldo de tenant_a");
    store
        .set_simulated_balance(tenant_b, 200)
        .await
        .expect("financiar saldo de tenant_b");

    let verifier = MockPlatformVerifier::new(vendor.verifying_key(), [[10; 32]], true);
    let destination = DatabaseDestination::new(pool.clone(), dest_name.clone(), dest_key);

    let cp_key = SigningKey::from_bytes(&[20; 32]);
    let log_id = [21; 32];
    let w1 = SigningKey::from_bytes(&[31; 32]);
    let w2 = SigningKey::from_bytes(&[32; 32]);
    let (_root_der, leaf_der) =
        build_p256_tsa_chain_from_seeds(&[0x41u8; 32], &[0x42u8; 32], 1_000, 3_000).unwrap();
    let gw = RlsTestGateway {
        witnesses: vec![w1, w2],
        leaf_seed: [0x42u8; 32],
        leaf_der,
        gen_time: 1_800,
    };

    let mut effects = Vec::new();
    let mut challenge_ids = Vec::new();
    for (idx, tenant) in [(0u32, tenant_a), (1u32, tenant_b)] {
        let payload = format!("rls-payload-{tenant}").into_bytes();
        let req = Request {
            tenant,
            operation: [5; 32],
            intent: [6; 32],
            parameters: [7; 32],
            input: [8; 32],
            policy: policy_digest,
            effect_index: idx,
            destination: dest_name.clone(),
            payload_digest: hash(b"AKG:RITUAL:PAYLOAD:v1\0", &payload),
        };
        let challenge = store
            .issue_challenge(tenant, &req, 300)
            .await
            .expect("emitir challenge");
        let bundle = make_bundle(&vendor, &app, &req, &challenge);
        let now = store.now().await.unwrap();
        let verified = verifier
            .verify(&bundle, &challenge, &req, &payload, now)
            .unwrap();
        let auth = issuer
            .issue(&Rule(true), &verified, &challenge, now, 300)
            .await
            .unwrap();
        let accepted = store
            .accept(
                tenant, &req, &payload, &challenge, &bundle, &verifier, &auth,
            )
            .await
            .expect("aceitar efeito");
        assert!(matches!(accepted, Accepted::New(_)));
        let acquired = store
            .acquire("rls-worker", 30)
            .await
            .expect("worker deve adquirir efeito")
            .expect("efeito enfileirado deve existir");
        let evidence = destination
            .deliver(&req, &payload)
            .await
            .expect("entregar efeito no destino");
        store
            .confirm(&acquired, &evidence, &destination.public_key())
            .await
            .expect("confirmar efeito");
        anchor::append_receipt(
            &pool,
            tenant,
            acquired.effect,
            log_id,
            &cp_key,
            &store.audit_key(),
            &gw,
        )
        .await
        .expect("ancorar recibo do tenant");
        challenge_ids.push(challenge.id);
        effects.push(acquired.effect);
    }

    let challenge_b = challenge_ids[1];
    let effect_b = effects[1];

    // 5. Sob app.tenant_id = tenant_a, tenant_a NÃO pode ler nem atualizar linhas de tenant_b
    // mesmo sem cláusula WHERE tenant = ...
    let mut tx_a = begin_tenant_tx(&pool, tenant_a)
        .await
        .expect("abrir transação escopada de tenant_a");

    let leaked_challenges: i64 =
        sqlx::query_scalar("SELECT count(*) FROM ritual_challenges WHERE id = $1")
            .bind(challenge_b)
            .fetch_one(&mut *tx_a)
            .await
            .expect("consultar ritual_challenges");
    assert_eq!(
        leaked_challenges, 0,
        "FORCE RLS deve ocultar ritual_challenges de tenant_b para tenant_a"
    );

    let leaked_effects: i64 =
        sqlx::query_scalar("SELECT count(*) FROM ritual_effects WHERE id = $1")
            .bind(effect_b.as_slice())
            .fetch_one(&mut *tx_a)
            .await
            .expect("consultar ritual_effects");
    assert_eq!(
        leaked_effects, 0,
        "FORCE RLS deve ocultar ritual_effects de tenant_b para tenant_a"
    );

    let leaked_fees: i64 =
        sqlx::query_scalar("SELECT count(*) FROM ritual_fee_accounts WHERE tenant = $1")
            .bind(tenant_b)
            .fetch_one(&mut *tx_a)
            .await
            .expect("consultar ritual_fee_accounts");
    assert_eq!(
        leaked_fees, 0,
        "FORCE RLS deve ocultar ritual_fee_accounts de tenant_b para tenant_a"
    );

    let leaked_leaves: i64 =
        sqlx::query_scalar("SELECT count(*) FROM ritual_log_leaves WHERE effect = $1")
            .bind(effect_b.as_slice())
            .fetch_one(&mut *tx_a)
            .await
            .expect("consultar ritual_log_leaves");
    assert_eq!(
        leaked_leaves, 0,
        "FORCE RLS deve ocultar ritual_log_leaves de tenant_b para tenant_a"
    );

    let leaked_mmr_state: i64 =
        sqlx::query_scalar("SELECT count(*) FROM ritual_tenant_mmr_state WHERE tenant = $1")
            .bind(tenant_b)
            .fetch_one(&mut *tx_a)
            .await
            .expect("consultar ritual_tenant_mmr_state");
    assert_eq!(
        leaked_mmr_state, 0,
        "FORCE RLS deve ocultar ritual_tenant_mmr_state de tenant_b para tenant_a"
    );

    let leaked_mmr_nodes: i64 =
        sqlx::query_scalar("SELECT count(*) FROM ritual_log_mmr_nodes WHERE tenant = $1")
            .bind(tenant_b)
            .fetch_one(&mut *tx_a)
            .await
            .expect("consultar ritual_log_mmr_nodes");
    assert_eq!(
        leaked_mmr_nodes, 0,
        "FORCE RLS deve ocultar ritual_log_mmr_nodes de tenant_b para tenant_a"
    );

    let leaked_auths: i64 =
        sqlx::query_scalar("SELECT count(*) FROM ritual_authorizations WHERE effect = $1")
            .bind(effect_b.as_slice())
            .fetch_one(&mut *tx_a)
            .await
            .expect("consultar ritual_authorizations");
    assert_eq!(
        leaked_auths, 0,
        "FORCE RLS deve ocultar ritual_authorizations de tenant_b para tenant_a"
    );

    let leaked_outbox: i64 =
        sqlx::query_scalar("SELECT count(*) FROM ritual_outbox WHERE effect = $1")
            .bind(effect_b.as_slice())
            .fetch_one(&mut *tx_a)
            .await
            .expect("consultar ritual_outbox");
    assert_eq!(
        leaked_outbox, 0,
        "FORCE RLS deve ocultar ritual_outbox de tenant_b para tenant_a"
    );

    // Tentativas de UPDATE cross-tenant devem afetar 0 linhas.
    let upd_challenge = sqlx::query("UPDATE ritual_challenges SET expires = 0 WHERE id = $1")
        .bind(challenge_b)
        .execute(&mut *tx_a)
        .await
        .expect("tentar UPDATE cross-tenant em ritual_challenges");
    assert_eq!(
        upd_challenge.rows_affected(),
        0,
        "FORCE RLS deve impedir tenant_a de atualizar ritual_challenges de tenant_b"
    );

    let upd_effect = sqlx::query("UPDATE ritual_effects SET state = 'cancelled' WHERE id = $1")
        .bind(effect_b.as_slice())
        .execute(&mut *tx_a)
        .await
        .expect("tentar UPDATE cross-tenant em ritual_effects");
    assert_eq!(
        upd_effect.rows_affected(),
        0,
        "FORCE RLS deve impedir tenant_a de atualizar ritual_effects de tenant_b"
    );

    let upd_fee = sqlx::query("UPDATE ritual_fee_accounts SET balance = 0 WHERE tenant = $1")
        .bind(tenant_b)
        .execute(&mut *tx_a)
        .await
        .expect("tentar UPDATE cross-tenant em ritual_fee_accounts");
    assert_eq!(
        upd_fee.rows_affected(),
        0,
        "FORCE RLS deve impedir tenant_a de atualizar ritual_fee_accounts de tenant_b"
    );

    tx_a.commit().await.expect("commit tx_a");
}

#[tokio::test]
async fn anchor_gateway_rejects_unknown_and_duplicate_json_fields() {
    use arkhe_ritual::anchor_gateway::{HttpRitualAnchorGateway, RitualAnchorGateway};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let witness_pk_hex = hex::encode([0x11u8; 32]);
    let witness_sig_hex = hex::encode([0x22u8; 64]);
    let token_der_hex = hex::encode([0x33u8; 16]);
    let imprint_hex = hex::encode([0x44u8; 32]);

    let valid_body = format!(
        r#"{{"timestamp_proof":{{"kind":"rfc3161_cms","tsa_id":"tsa-test","token_der_hex":"{token_der_hex}","gen_time":1800,"message_imprint_hex":"{imprint_hex}"}},"witness_signatures":[{{"public_key_hex":"{witness_pk_hex}","signature_hex":"{witness_sig_hex}"}}]}}"#
    );
    let unknown_field_body = format!(
        r#"{{"timestamp_proof":{{"kind":"rfc3161_cms","tsa_id":"tsa-test","token_der_hex":"{token_der_hex}","gen_time":1800,"message_imprint_hex":"{imprint_hex}"}},"witness_signatures":[{{"public_key_hex":"{witness_pk_hex}","signature_hex":"{witness_sig_hex}"}}],"unexpected_extra":true}}"#
    );
    let duplicate_top_level_body = format!(
        r#"{{"timestamp_proof":{{"kind":"rfc3161_cms","tsa_id":"tsa-test","token_der_hex":"{token_der_hex}","gen_time":1800,"message_imprint_hex":"{imprint_hex}"}},"witness_signatures":[{{"public_key_hex":"{witness_pk_hex}","signature_hex":"{witness_sig_hex}"}}],"witness_signatures":[{{"public_key_hex":"{witness_pk_hex}","signature_hex":"{witness_sig_hex}"}}]}}"#
    );
    let duplicate_nested_body = format!(
        r#"{{"timestamp_proof":{{"kind":"rfc3161_cms","tsa_id":"tsa-test","token_der_hex":"{token_der_hex}","gen_time":1800,"gen_time":9999,"message_imprint_hex":"{imprint_hex}"}},"witness_signatures":[{{"public_key_hex":"{witness_pk_hex}","signature_hex":"{witness_sig_hex}"}}]}}"#
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock anchor gateway");
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        for body in [
            valid_body,
            unknown_field_body,
            duplicate_top_level_body,
            duplicate_nested_body,
        ] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let header_end = loop {
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break raw.len(),
                    Ok(n) => raw.extend_from_slice(&buf[..n]),
                }
            };
            let head = String::from_utf8_lossy(&raw[..header_end]);
            let content_len = head
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while raw.len() < header_end.saturating_add(content_len) {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => raw.extend_from_slice(&buf[..n]),
                }
            }
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    let gateway = HttpRitualAnchorGateway::new(format!("http://{addr}"), "test-bearer-token")
        .expect("construir HttpRitualAnchorGateway de teste");

    let valid = gateway
        .timestamp_and_cosign([0xAA; 32], [0x44; 32], b"AKG:RITUAL:WITNESS:v1\0")
        .await
        .expect("resposta válida do gateway deve ser aceita");
    assert_eq!(valid.gen_time, 1800);
    assert_eq!(valid.witness_signatures.len(), 1);

    let err_unknown = gateway
        .timestamp_and_cosign([0xAA; 32], [0x44; 32], b"AKG:RITUAL:WITNESS:v1\0")
        .await;
    assert!(
        matches!(err_unknown, Err(Error::Rejected(_))),
        "campo desconhecido em /v1/timestamp-and-cosign deve ser rejeitado com Error::Rejected; obtido: {err_unknown:?}"
    );

    let err_dup_top = gateway
        .timestamp_and_cosign([0xAA; 32], [0x44; 32], b"AKG:RITUAL:WITNESS:v1\0")
        .await;
    assert!(
        matches!(err_dup_top, Err(Error::Rejected(_))),
        "chave duplicada no topo em /v1/timestamp-and-cosign deve ser rejeitada com Error::Rejected; obtido: {err_dup_top:?}"
    );

    let err_dup_nested = gateway
        .timestamp_and_cosign([0xAA; 32], [0x44; 32], b"AKG:RITUAL:WITNESS:v1\0")
        .await;
    assert!(
        matches!(err_dup_nested, Err(Error::Rejected(_))),
        "chave duplicada aninhada em /v1/timestamp-and-cosign deve ser rejeitada com Error::Rejected; obtido: {err_dup_nested:?}"
    );

    server.await.unwrap();
}
