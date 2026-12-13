//! Generates a governance-signed `SignedPolicyBundle` and matching `TrustStore`
//! JSON for `arkhe/spdx23-obligations` using Ed25519 keys supplied via environment
//! variables (or deterministic seed hex for reproducible CI fixtures).
//!
//! Usage:
//!   ARKHE_GOV_SIGNING_KEY_HEX=<64-hex> ARKHE_SBOM_ISSUER_PUBKEY_HEX=<64-hex> \
//!     cargo run -p arkhe-governance --example generate_license_policy_bundle -- \
//!     governance/license-policy/spdx23-obligations.bundle.json \
//!     governance/license-policy/trust-store.json

use arkhe_core::formal_proof::LicensePolicy;
use arkhe_governance::license_policy::{adopted_obligation_table, sign_license_policy_bundle};
use ed25519_dalek::SigningKey;
use std::collections::BTreeMap;

fn parse_hex_32(val: &str, name: &str) -> [u8; 32] {
    let raw = hex::decode(val.trim()).unwrap_or_else(|e| panic!("invalid {name} hex: {e}"));
    raw.try_into()
        .unwrap_or_else(|_| panic!("{name} must be 32 bytes (64 hex chars)"))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!(
            "usage: {} <bundle_out.json> <trust_store_out.json>",
            args[0]
        );
        std::process::exit(2);
    }

    let gov_key_hex = std::env::var("ARKHE_GOV_SIGNING_KEY_HEX")
        .expect("ARKHE_GOV_SIGNING_KEY_HEX must be set (64 hex chars)");
    let issuer_pk_hex = std::env::var("ARKHE_SBOM_ISSUER_PUBKEY_HEX")
        .expect("ARKHE_SBOM_ISSUER_PUBKEY_HEX must be set (64 hex chars)");

    let gov_key = SigningKey::from_bytes(&parse_hex_32(&gov_key_hex, "ARKHE_GOV_SIGNING_KEY_HEX"));
    let issuer_pk = parse_hex_32(&issuer_pk_hex, "ARKHE_SBOM_ISSUER_PUBKEY_HEX");

    let (obligations, permitted_obligations) = adopted_obligation_table();
    let policy = LicensePolicy {
        version: 1,
        obligations,
        permitted_obligations,
        require_zk: false,
        zk_config: None,
        trusted_sbom_issuers: BTreeMap::from([("arkhe-release-sbom-issuer-v1".into(), issuer_pk)]),
        sbom_issuer_threshold: 1,
        require_tee: false,
        tee_config: None,
    };

    // Valid 2026-01-01T00:00:00Z .. 2036-01-01T00:00:00Z
    let issued_at: i64 = 1_767_225_600;
    let expires_at: i64 = 2_082_758_400;
    let key_id = "arkhe-gov-license-policy-v1";

    let bundle = sign_license_policy_bundle(
        &policy,
        1,
        1,
        "arkhe-governance",
        key_id,
        issued_at,
        expires_at,
        &gov_key,
    )
    .expect("sign_license_policy_bundle");

    let trust_store = serde_json::json!({
        "version": 1,
        "anchors": [
            {
                "key_id": key_id,
                "public_key_hex": hex::encode(gov_key.verifying_key().to_bytes()),
            }
        ]
    });

    for path in [&args[1], &args[2]] {
        if let Some(parent) = std::path::Path::new(path).parent() {
            std::fs::create_dir_all(parent).expect("create parent dir");
        }
    }
    std::fs::write(
        &args[1],
        format!("{}\n", serde_json::to_string_pretty(&bundle).unwrap()),
    )
    .expect("write bundle");
    std::fs::write(
        &args[2],
        format!("{}\n", serde_json::to_string_pretty(&trust_store).unwrap()),
    )
    .expect("write trust store");
    eprintln!("Wrote {} and {}", args[1], args[2]);
}
