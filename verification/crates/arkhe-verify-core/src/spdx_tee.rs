//! Intel TDX hardware-attested confidential SPDX-2.3 receipt verifier for
//! `arkhe/spdx23-obligations/v2-tee`.
//!
//! Pure verifier: performs no filesystem, network, or wall-clock I/O.
//! Validates pinned TDX measurements (`MRTD` and `RTMR0..3`), `report_data`
//! binding via `arkhe_tee::derive_report_data`, collateral freshness and
//! strictness via `arkhe_tee::TdxVerifier` and `enforce_strict_collateral`,
//! and DCAP quote authenticity without disclosing raw SBOM or artifact bytes.

#[cfg(feature = "tee-tdx")]
use arkhe_core::formal_proof::{TeeCollateralPolicy, TeeMeasurementPin};
use arkhe_core::{
    formal_proof::{LicensePolicy, TeeLicenseConfig, TeeSpdxReceipt, CHECKER_SPDX_V2_TEE},
    Digest32,
};

#[cfg(feature = "tee-tdx")]
use arkhe_tee::{
    derive_report_data, enforce_strict_collateral, parse_tdx_quote, report_data_matches,
    select_collateral_with_policy, CachedCollateral, CollateralPolicy, CollateralSource,
    CollateralValidity, Digest48, QuoteCollateralV3, QuoteVerification, TdxQuoteMetadata,
    TdxVerifier,
};
#[cfg(feature = "tee-tdx")]
use core::time::Duration;

pub const CHECKER_TEE: &str = CHECKER_SPDX_V2_TEE;

#[cfg(feature = "tee-tdx")]
const MAX_TDX_QUOTE_BYTES: usize = 64 * 1024;
#[cfg(feature = "tee-tdx")]
const MAX_COLLATERAL_JSON_BYTES: usize = 256 * 1024;

/// Derive the expected 64-byte TDX `report_data` commitment for a TEE SPDX
/// journal digest using `arkhe_tee::derive_report_data`.
#[cfg(feature = "tee-tdx")]
pub fn tee_report_data_for_journal(journal_digest: Digest32) -> [u8; 64] {
    derive_report_data(&journal_digest.0)
}

/// Validate that a `TeeLicenseConfig` has non-empty, well-formed trust pins.
pub fn validate_tee_config(cfg: &TeeLicenseConfig) -> Result<(), &'static str> {
    if cfg.pinned_measurements.is_empty()
        || cfg.max_collateral_ttl_secs == 0
        || cfg.governance_public_key == [0u8; 32]
        || cfg.governance_key_id.trim().is_empty()
        || cfg.policy_bundle_digest == Digest32::ZERO
        || cfg.min_policy_version == 0
        || cfg.allowed_tcb_statuses.is_empty()
    {
        return Err("incomplete TEE attestation trust pins in policy");
    }
    for pin in &cfg.pinned_measurements {
        if !is_valid_48byte_hex(&pin.mr_td_hex) {
            return Err("invalid pinned MRTD hex in TEE policy");
        }
        for rtmr in pin.rtmrs_hex.iter().flatten() {
            if !is_valid_48byte_hex(rtmr) {
                return Err("invalid pinned RTMR hex in TEE policy");
            }
        }
    }
    Ok(())
}

fn is_valid_48byte_hex(value: &str) -> bool {
    value.len() == 96
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Check that the parsed TDX quote measurements (`MRTD` and every pinned
/// `RTMR0..3`) match at least one pinned measurement entry in `pins`.
#[cfg(feature = "tee-tdx")]
pub fn verify_measurement_pins(
    meta: &TdxQuoteMetadata,
    pins: &[TeeMeasurementPin],
) -> Result<(), &'static str> {
    if pins.is_empty() {
        return Err("missing pinned TDX measurements in policy");
    }
    for pin in pins {
        let expected_mrtd =
            Digest48::from_hex(&pin.mr_td_hex).map_err(|_| "invalid pinned MRTD hex")?;
        if meta.mr_td != expected_mrtd {
            continue;
        }
        let mut rtmrs_ok = true;
        for (idx, expected_opt) in pin.rtmrs_hex.iter().enumerate() {
            if let Some(expected_hex) = expected_opt {
                let expected_rtmr =
                    Digest48::from_hex(expected_hex).map_err(|_| "invalid pinned RTMR hex")?;
                if meta.rtmrs[idx] != expected_rtmr {
                    rtmrs_ok = false;
                    break;
                }
            }
        }
        if rtmrs_ok {
            return Ok(());
        }
    }
    Err("TDX quote MRTD/RTMR measurements do not match any pinned enclave measurement")
}

/// Decode a receipt's bundled collateral into `arkhe_tee::CachedCollateral`.
#[cfg(feature = "tee-tdx")]
fn decode_receipt_collateral(receipt: &TeeSpdxReceipt) -> Result<CachedCollateral, &'static str> {
    let bundled = receipt
        .collateral
        .as_ref()
        .ok_or("missing PCCS collateral in TEE SPDX receipt")?;
    if bundled.collateral_json.len() > MAX_COLLATERAL_JSON_BYTES {
        return Err("TEE collateral JSON exceeds size limit");
    }
    let collateral: QuoteCollateralV3 = crate::from_json_str_strict(&bundled.collateral_json)
        .map_err(|_| "malformed QuoteCollateralV3 JSON in TEE receipt")?;
    let source = match &bundled.pccs_url {
        Some(url) if !url.trim().is_empty() => CollateralSource::Pccs { url: url.clone() },
        _ => CollateralSource::LocalCache {
            path: "bundled-local-cache".into(),
        },
    };
    Ok(CachedCollateral::new(
        collateral,
        bundled.fetched_at_unix_us,
        source,
    ))
}

/// Shared structural, policy, measurement, `report_data`, and collateral
/// freshness verification pipeline, parameterized over the final DCAP quote
/// cryptographic verification step.
///
/// Production callers MUST use [`verify_spdx_tee_receipt`], which binds the
/// final step to real `arkhe_tee::TdxVerifier` (`dcap_qvl::verify::verify`).
#[cfg(feature = "tee-tdx")]
pub fn verify_spdx_tee_receipt_with<F>(
    receipt: &TeeSpdxReceipt,
    policy: &LicensePolicy,
    verify_quote_fn: F,
) -> Result<(), &'static str>
where
    F: FnOnce(
        &TdxVerifier,
        &[u8],
        CachedCollateral,
        u64,
        TeeCollateralPolicy,
    ) -> Result<QuoteVerification, &'static str>,
{
    if policy.version != 1 || !policy.require_tee {
        return Err("policy does not require TEE verification");
    }
    if policy.require_zk {
        return Err("policy cannot enable both require_zk and require_tee");
    }
    let tee_cfg = policy
        .tee_config
        .as_ref()
        .ok_or("missing pinned TeeLicenseConfig in policy")?;
    validate_tee_config(tee_cfg)?;

    let pub_in = &receipt.public_inputs;
    if pub_in.checker != CHECKER_TEE
        || !pub_in.compatible
        || pub_in.policy_digest != policy.digest()
        || pub_in.policy_bundle_digest != tee_cfg.policy_bundle_digest
        || pub_in.governance_public_key != tee_cfg.governance_public_key
        || pub_in.sbom_digest == Digest32::ZERO
        || pub_in.artifact_digest == Digest32::ZERO
    {
        return Err("TEE public inputs mismatch");
    }
    if receipt.journal_digest != pub_in.digest() {
        return Err("TEE journal digest mismatch");
    }
    if receipt.verified_at_unix_secs == 0 {
        return Err("missing TEE receipt verification timestamp");
    }

    // Decode and bound raw TDX DCAP quote bytes.
    if receipt.tdx_quote_hex.len() > MAX_TDX_QUOTE_BYTES * 2 {
        return Err("TDX quote exceeds maximum allowed size");
    }
    let raw_quote =
        hex::decode(&receipt.tdx_quote_hex).map_err(|_| "invalid TDX quote hex in TEE receipt")?;
    if raw_quote.is_empty() || raw_quote.len() > MAX_TDX_QUOTE_BYTES {
        return Err("empty or oversized TDX quote in TEE receipt");
    }

    // 1. Parse TDX quote via arkhe_tee::parse_tdx_quote (dcap_qvl::quote::Quote::parse).
    let metadata = parse_tdx_quote(&raw_quote).map_err(|_| "invalid or non-TDX DCAP quote")?;

    // 2. Verify report_data binds the public journal digest via derive_report_data.
    if !report_data_matches(&receipt.journal_digest.0, metadata.report_data.as_bytes()) {
        return Err("TDX quote report_data does not match journal digest");
    }

    // 3. Enforce pinned MRTD and RTMR0..3 enclave measurements.
    verify_measurement_pins(&metadata, &tee_cfg.pinned_measurements)?;

    // 4. Decode collateral and enforce TTL / strictness policy before DCAP verification.
    let cached_collateral = decode_receipt_collateral(receipt)?;
    let ttl = Duration::from_secs(tee_cfg.max_collateral_ttl_secs);
    let now_unix_us = receipt
        .verified_at_unix_secs
        .checked_mul(1_000_000)
        .ok_or("TEE receipt verification timestamp overflow")?;
    if cached_collateral.fetched_at_unix_us > now_unix_us {
        return Err("TEE collateral timestamp is in the future");
    }

    let (network, cache) = if cached_collateral.source.is_pccs() {
        (Ok(cached_collateral.clone()), None)
    } else {
        (
            Err("local-cache collateral supplied".to_string()),
            Some(cached_collateral.clone()),
        )
    };
    let decision = select_collateral_with_policy(
        network,
        cache,
        ttl,
        now_unix_us,
        CollateralPolicy::FailClosedOnStale,
    )
    .map_err(|_| "TEE collateral expired or unavailable")?;
    if decision.validity == CollateralValidity::StaleCache {
        return Err("TEE collateral exceeded configured TTL");
    }
    if tee_cfg.collateral_policy == TeeCollateralPolicy::StrictLivePccs && decision.degraded {
        return Err("strict TEE collateral policy rejected degraded local cache");
    }

    // 5. Execute DCAP quote verification via TdxVerifier.
    let pccs_url = receipt
        .collateral
        .as_ref()
        .and_then(|c| c.pccs_url.clone())
        .unwrap_or_else(|| arkhe_tee::verifier::DEFAULT_PCCS_URL.to_string());
    let verifier = TdxVerifier::new(pccs_url, None, ttl, Duration::ZERO)
        .with_collateral_policy(CollateralPolicy::FailClosedOnStale);

    let verification = verify_quote_fn(
        &verifier,
        &raw_quote,
        cached_collateral,
        now_unix_us,
        tee_cfg.collateral_policy,
    )?;

    // 6. Re-enforce strict collateral policy on the verification outcome.
    let verification = match tee_cfg.collateral_policy {
        TeeCollateralPolicy::StrictLivePccs => enforce_strict_collateral(verification)
            .map_err(|_| "strict TEE collateral policy rejected quote verification")?,
        TeeCollateralPolicy::FreshLocalCacheAllowed => {
            if verification.collateral_validity == CollateralValidity::StaleCache {
                return Err("TEE collateral exceeded configured TTL");
            }
            verification
        }
    };

    if !verification.valid {
        return Err("TDX DCAP quote verification returned invalid");
    }
    if !verification.report_data_matches(&receipt.journal_digest.0) {
        return Err("verified TDX report_data does not match journal digest");
    }
    if !tee_cfg
        .allowed_tcb_statuses
        .iter()
        .any(|s| s == &verification.tcb_status)
    {
        return Err("TDX platform TCB status not allowed by policy");
    }

    Ok(())
}

#[cfg(feature = "tee-tdx")]
fn verify_quote_with_collateral(
    raw_quote: &[u8],
    collateral: CachedCollateral,
    now_unix_us: u64,
    collateral_ttl: Duration,
    collateral_policy: TeeCollateralPolicy,
) -> Result<QuoteVerification, &'static str> {
    let metadata = parse_tdx_quote(raw_quote).map_err(|_| "TDX quote parsing failed")?;
    let (network, cache) = if collateral.source.is_pccs() {
        (Ok(collateral), None)
    } else {
        (
            Err("offline caller-supplied local cache collateral".to_string()),
            Some(collateral),
        )
    };
    let decision = select_collateral_with_policy(
        network,
        cache,
        collateral_ttl,
        now_unix_us,
        CollateralPolicy::FailClosedOnStale,
    )
    .map_err(|_| "TEE collateral expired or unavailable")?;
    let now_secs = now_unix_us / 1_000_000;
    let report = dcap_qvl::verify::verify(raw_quote, decision.collateral(), now_secs)
        .map_err(|_| "TDX DCAP quote verification failed")?;
    let td = report
        .report
        .as_td10()
        .ok_or("TDX quote is not a TD10 report")?;
    let report_data = arkhe_tee::ReportData64::from(td.report_data);
    if report_data != metadata.report_data {
        return Err("verified TDX report_data diverged from parsed quote");
    }
    let verification = QuoteVerification {
        valid: true,
        report_data,
        tcb_status: report.status,
        advisory_ids: report.advisory_ids,
        qe_status: report.qe_status.status.to_string(),
        platform_status: report.platform_status.status.to_string(),
        quote_version: metadata.quote_version,
        report_kind: metadata.report_kind,
        collateral_source: decision.cached.source.clone(),
        collateral_age: decision.age,
        collateral_validity: decision.validity,
        degraded: decision.degraded,
        verified_at_unix_us: now_unix_us,
    };
    match collateral_policy {
        TeeCollateralPolicy::StrictLivePccs => enforce_strict_collateral(verification)
            .map_err(|_| "TDX DCAP quote verification failed under strict collateral policy"),
        TeeCollateralPolicy::FreshLocalCacheAllowed => Ok(verification),
    }
}

/// Verify a `TeeSpdxReceipt` in production using `arkhe_tee` primitives
/// (`dcap_qvl::verify::verify`, `parse_tdx_quote`, `derive_report_data`, and
/// `enforce_strict_collateral`) without requiring `dev-simulated-zk`.
#[cfg(feature = "tee-tdx")]
pub fn verify_spdx_tee_receipt(
    receipt: &TeeSpdxReceipt,
    policy: &LicensePolicy,
) -> Result<(), &'static str> {
    let collateral_ttl = Duration::from_secs(
        policy
            .tee_config
            .as_ref()
            .map(|c| c.max_collateral_ttl_secs)
            .unwrap_or(0),
    );
    verify_spdx_tee_receipt_with(
        receipt,
        policy,
        |_verifier, raw_quote, collateral, now_unix_us, collateral_policy| {
            verify_quote_with_collateral(
                raw_quote,
                collateral,
                now_unix_us,
                collateral_ttl,
                collateral_policy,
            )
        },
    )
}

/// Fail-closed stub when `tee-tdx` feature is disabled (e.g. WASM targets).
#[cfg(not(feature = "tee-tdx"))]
pub fn verify_spdx_tee_receipt(
    _receipt: &TeeSpdxReceipt,
    _policy: &LicensePolicy,
) -> Result<(), &'static str> {
    Err("TEE TDX SPDX verification requires the tee-tdx feature")
}

#[cfg(all(test, feature = "tee-tdx"))]
mod tests {
    use super::*;
    use arkhe_core::formal_proof::{TeeSpdxCollateral, TeeSpdxPublicInputs};
    use std::collections::{BTreeMap, BTreeSet};

    fn build_tdx_v4_quote(mr_td: [u8; 48], rtmrs: [[u8; 48]; 4], report_data: [u8; 64]) -> Vec<u8> {
        let mut out = Vec::with_capacity(1100);
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&0x0000_0081u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&[0u8; 20]);
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&[0u8; 48]);
        out.extend_from_slice(&[0u8; 48]);
        out.extend_from_slice(&[0u8; 8]);
        out.extend_from_slice(&[0u8; 8]);
        out.extend_from_slice(&[0u8; 8]);
        out.extend_from_slice(&mr_td);
        out.extend_from_slice(&[0x10u8; 48]);
        out.extend_from_slice(&[0x11u8; 48]);
        out.extend_from_slice(&[0x12u8; 48]);
        for r in rtmrs {
            out.extend_from_slice(&r);
        }
        out.extend_from_slice(&report_data);

        let mut qe_cert = Vec::new();
        qe_cert.extend_from_slice(&[0u8; 384]);
        qe_cert.extend_from_slice(&[0u8; 64]);
        qe_cert.extend_from_slice(&0u16.to_le_bytes());
        qe_cert.extend_from_slice(&5u16.to_le_bytes());
        qe_cert.extend_from_slice(&0u32.to_le_bytes());

        let mut auth = Vec::new();
        auth.extend_from_slice(&[0u8; 64]);
        auth.extend_from_slice(&[0u8; 64]);
        auth.extend_from_slice(&6u16.to_le_bytes());
        auth.extend_from_slice(&(qe_cert.len() as u32).to_le_bytes());
        auth.extend_from_slice(&qe_cert);

        out.extend_from_slice(&(auth.len() as u32).to_le_bytes());
        out.extend_from_slice(&auth);
        out
    }

    fn sample_collateral_json() -> String {
        serde_json::to_string(&QuoteCollateralV3 {
            pck_crl_issuer_chain: "issuer".into(),
            root_ca_crl: vec![1],
            pck_crl: vec![2],
            tcb_info_issuer_chain: "tcb-issuer".into(),
            tcb_info: "{}".into(),
            tcb_info_signature: vec![3],
            qe_identity_issuer_chain: "qe-issuer".into(),
            qe_identity: "{}".into(),
            qe_identity_signature: vec![4],
            pck_certificate_chain: None,
        })
        .unwrap()
    }

    fn test_fixture() -> (LicensePolicy, TeeSpdxReceipt, [u8; 48], [[u8; 48]; 4]) {
        let mr_td = [0xaau8; 48];
        let rtmrs = [[0x11u8; 48], [0x22u8; 48], [0x33u8; 48], [0x44u8; 48]];
        let gov_pub = [0x77u8; 32];
        let bundle_digest = Digest32([0x88u8; 32]);
        let policy = LicensePolicy {
            version: 1,
            obligations: BTreeMap::from([("MIT".into(), BTreeSet::from(["attribution".into()]))]),
            permitted_obligations: BTreeSet::from(["attribution".into()]),
            require_zk: false,
            zk_config: None,
            require_tee: true,
            tee_config: Some(TeeLicenseConfig {
                pinned_measurements: vec![TeeMeasurementPin {
                    mr_td_hex: hex::encode(mr_td),
                    rtmrs_hex: [
                        Some(hex::encode(rtmrs[0])),
                        Some(hex::encode(rtmrs[1])),
                        Some(hex::encode(rtmrs[2])),
                        None,
                    ],
                }],
                collateral_policy: TeeCollateralPolicy::StrictLivePccs,
                max_collateral_ttl_secs: 3600,
                governance_public_key: gov_pub,
                governance_key_id: "gov-root-v1".into(),
                policy_bundle_digest: bundle_digest,
                min_policy_version: 1,
                allowed_tcb_statuses: vec!["UpToDate".into()],
            }),
            trusted_sbom_issuers: BTreeMap::new(),
            sbom_issuer_threshold: 1,
            sigstore_oidc_policy: None,
        };
        let pub_in = TeeSpdxPublicInputs {
            checker: CHECKER_TEE.into(),
            policy_digest: policy.digest(),
            policy_bundle_digest: bundle_digest,
            governance_public_key: gov_pub,
            sbom_digest: Digest32([0x12u8; 32]),
            artifact_digest: Digest32([0x34u8; 32]),
            compatible: true,
            evaluated_at_unix_secs: 1_797_156_900,
        };
        let journal_digest = pub_in.digest();
        let report_data = tee_report_data_for_journal(journal_digest);
        let quote = build_tdx_v4_quote(mr_td, rtmrs, report_data);
        let receipt = TeeSpdxReceipt {
            public_inputs: pub_in,
            journal_digest,
            tdx_quote_hex: hex::encode(quote),
            collateral: Some(TeeSpdxCollateral {
                collateral_json: sample_collateral_json(),
                fetched_at_unix_us: 1_797_156_900 * 1_000_000,
                pccs_url: Some("https://pccs.example".into()),
            }),
            verified_at_unix_secs: 1_797_156_960,
        };
        (policy, receipt, mr_td, rtmrs)
    }

    fn mock_ok_dcap(
        _verifier: &TdxVerifier,
        raw_quote: &[u8],
        collateral: CachedCollateral,
        now_unix_us: u64,
        _policy: TeeCollateralPolicy,
    ) -> Result<QuoteVerification, &'static str> {
        let meta = parse_tdx_quote(raw_quote).map_err(|_| "parse failed")?;
        let degraded = !collateral.source.is_pccs();
        let validity = collateral.validity(Duration::from_secs(3600), now_unix_us);
        Ok(QuoteVerification {
            valid: true,
            report_data: meta.report_data,
            tcb_status: "UpToDate".into(),
            advisory_ids: vec![],
            qe_status: "UpToDate".into(),
            platform_status: "UpToDate".into(),
            quote_version: meta.quote_version,
            report_kind: meta.report_kind,
            collateral_source: collateral.source,
            collateral_age: Duration::from_secs(60),
            collateral_validity: validity,
            degraded,
            verified_at_unix_us: now_unix_us,
        })
    }

    #[test]
    fn tee_receipt_verifier_accepts_valid_quote_and_rejects_tampering() {
        let (policy, receipt, mr_td, rtmrs) = test_fixture();

        // 1. Valid quote with matching MRTD, RTMR0..2, report_data, fresh PCCS collateral, and UpToDate TCB passes.
        verify_spdx_tee_receipt_with(&receipt, &policy, mock_ok_dcap).unwrap();

        // 2. Tampered report_data (1-bit flip) is rejected.
        let mut bad_rd_receipt = receipt.clone();
        let mut bad_rd = tee_report_data_for_journal(receipt.journal_digest);
        bad_rd[0] ^= 0x01;
        bad_rd_receipt.tdx_quote_hex = hex::encode(build_tdx_v4_quote(mr_td, rtmrs, bad_rd));
        assert_eq!(
            verify_spdx_tee_receipt_with(&bad_rd_receipt, &policy, mock_ok_dcap).unwrap_err(),
            "TDX quote report_data does not match journal digest"
        );

        // 3. Unpinned MRTD is rejected.
        let mut bad_mrtd_receipt = receipt.clone();
        let wrong_mrtd = [0xbbu8; 48];
        let rd = tee_report_data_for_journal(receipt.journal_digest);
        bad_mrtd_receipt.tdx_quote_hex = hex::encode(build_tdx_v4_quote(wrong_mrtd, rtmrs, rd));
        assert!(
            verify_spdx_tee_receipt_with(&bad_mrtd_receipt, &policy, mock_ok_dcap)
                .unwrap_err()
                .contains("MRTD/RTMR")
        );

        // 4. Unpinned RTMR2 is rejected.
        let mut bad_rtmr_receipt = receipt.clone();
        let mut wrong_rtmrs = rtmrs;
        wrong_rtmrs[2][0] ^= 0xff;
        bad_rtmr_receipt.tdx_quote_hex = hex::encode(build_tdx_v4_quote(mr_td, wrong_rtmrs, rd));
        assert!(
            verify_spdx_tee_receipt_with(&bad_rtmr_receipt, &policy, mock_ok_dcap)
                .unwrap_err()
                .contains("MRTD/RTMR")
        );

        // 5. Expired/stale collateral (age > 3600s TTL) is rejected.
        let mut stale_receipt = receipt.clone();
        stale_receipt.verified_at_unix_secs = 1_797_156_900 + 7200;
        assert!(
            verify_spdx_tee_receipt_with(&stale_receipt, &policy, mock_ok_dcap)
                .unwrap_err()
                .contains("TTL")
        );

        // 6. Degraded local-cache collateral (pccs_url: None) is rejected under StrictLivePccs.
        let mut degraded_receipt = receipt.clone();
        degraded_receipt.collateral.as_mut().unwrap().pccs_url = None;
        assert!(
            verify_spdx_tee_receipt_with(&degraded_receipt, &policy, mock_ok_dcap)
                .unwrap_err()
                .contains("degraded")
        );

        // 7. Disallowed TCB status (Revoked) is rejected.
        let err = verify_spdx_tee_receipt_with(&receipt, &policy, |v, q, c, n, p| {
            let mut res = mock_ok_dcap(v, q, c, n, p)?;
            res.tcb_status = "Revoked".into();
            Ok(res)
        })
        .unwrap_err();
        assert!(err.contains("TCB status"));

        // 8. Production verify_spdx_tee_receipt runs real dcap_qvl::verify::verify and rejects
        //    synthetic quotes with invalid DCAP signatures (no dev-simulated-zk bypass).
        let prod_err = verify_spdx_tee_receipt(&receipt, &policy).unwrap_err();
        assert!(prod_err.contains("TDX DCAP quote verification failed"));
    }
}
