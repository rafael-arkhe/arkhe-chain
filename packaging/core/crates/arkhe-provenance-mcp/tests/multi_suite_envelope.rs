//! Multi-suite envelope verification, tenant Ed25519 legacy policy, and
//! WormGraph evidence recording tests for `arkhe-provenance-mcp`.

use arkhe_core::evidence::EvidenceReader;
use arkhe_core::{Digest32, WorkloadAttestationKind, WorkloadIdentity};
use arkhe_provenance_mcp::{
    verify_and_record_envelope, Fips204Context, MmrProofRef, ReceiptEnvelope, SuiteId,
    TenantRosters, RECEIPT_ENVELOPE_VERSION_V1, TENANT_ROSTERS_SCHEMA,
};
use arkhe_verify_primitives::blake3_bytes;
use arkhe_wormgraph::WormGraph;
use ed25519_dalek::{Signer as _, SigningKey};
use std::collections::{BTreeMap, BTreeSet};

#[tokio::test]
async fn verifies_ml_dsa_65_and_gates_ed25519_legacy_by_tenant_roster() {
    let wormgraph = WormGraph::new();
    let payload_digest = blake3_bytes(b"arkhe-cross-repo-golden-receipt-v1");
    let mmr = Some(MmrProofRef {
        root: [0x5Au8; 32],
        leaf_index: 1,
        total_leaves: 4,
    });
    let wi = WorkloadIdentity::new(
        "spiffe://arkhe.local/ns/tenant-legacy/sa/verifier",
        Digest32::blake3(b"TEST:MULTI:BIN", b"verifier-v1"),
        None,
        WorkloadAttestationKind::AfirMlDsa65,
        Digest32::blake3(b"TEST:MULTI:QUOTE", b"quote-v1"),
    )
    .expect("valid workload identity");

    // 1. ML-DSA-65 envelope succeeds with default policy and records into WormGraph.
    let (pk65, sk65) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x65u8; 32]);
    let mut env65 = ReceiptEnvelope::new_ml_dsa_65(
        Fips204Context::ReceiptEnvelopeV1,
        payload_digest,
        mmr,
        Vec::new(),
    );
    let d65 = env65.canonical_digest();
    env65.signature = sk65
        .sign_deterministic(&d65, env65.context.as_bytes())
        .expect("sign 65")
        .to_vec();

    let recorded =
        verify_and_record_envelope(&env65, &pk65.to_bytes(), None, None, None, &wormgraph)
            .await
            .expect("ml-dsa-65 must pass and record");
    assert!(wormgraph.get(recorded).await.expect("read").is_some());

    // 2. Legacy Ed25519 envelope is rejected by default (downgrade protection).
    let sk_ed = SigningKey::from_bytes(&[0x25u8; 32]);
    let pk_ed = sk_ed.verifying_key().to_bytes();
    let mut env_ed = ReceiptEnvelope {
        version: RECEIPT_ENVELOPE_VERSION_V1,
        suite: SuiteId::Ed25519,
        context: Fips204Context::ReceiptEnvelopeV1,
        payload_digest,
        mmr_proof: mmr,
        signature: Vec::new(),
    };
    let d_ed = env_ed.canonical_digest();
    env_ed.signature = sk_ed.sign(&d_ed).to_bytes().to_vec();

    let mut legacy_tenants = BTreeSet::new();
    legacy_tenants.insert("tenant-legacy".to_string());
    let rosters = TenantRosters {
        schema: TENANT_ROSTERS_SCHEMA.to_string(),
        tenants: BTreeMap::new(),
        ed25519_legacy_tenants: legacy_tenants,
    };

    assert!(verify_and_record_envelope(
        &env_ed,
        &pk_ed,
        Some("tenant-strict"),
        Some(&rosters),
        Some(&wi),
        &wormgraph,
    )
    .await
    .is_err());

    // 2b. Even authorized legacy tenant fails closed under TenantRosters when workload_identity is None.
    assert!(verify_and_record_envelope(
        &env_ed,
        &pk_ed,
        Some("tenant-legacy"),
        Some(&rosters),
        None,
        &wormgraph,
    )
    .await
    .is_err());

    // 3. Authorized legacy tenant with valid WorkloadIdentity verifies Ed25519 receipt and records into WormGraph.
    let legacy_recorded = verify_and_record_envelope(
        &env_ed,
        &pk_ed,
        Some("tenant-legacy"),
        Some(&rosters),
        Some(&wi),
        &wormgraph,
    )
    .await
    .expect("authorized legacy tenant must pass");
    assert!(wormgraph
        .get(legacy_recorded)
        .await
        .expect("read")
        .is_some());
}
