//! Integration tests for `arkhe-tee`.
//!
//! Everything asserted here runs without TDX hardware, without a PCCS and
//! without network access. Quotes are synthesised locally with `scale`
//! (`parity-scale-codec`, the codec `dcap-qvl` itself decodes with), so the
//! *parsing* paths are exercised against the real `dcap_qvl` types — but no
//! signature is ever checked, because no real quote exists here.
//!
//! What is deliberately absent: any test of quote generation, RTMR extension
//! against real hardware, or collateral fetched from a real PCCS. See
//! `README.md`.

#![cfg(feature = "tdx")]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dcap_qvl::quote::{
    AuthData, AuthDataV3, AuthDataV4, CertificationData, Data, EnclaveReport, Header,
    QEReportCertificationData, Quote, Report, TDReport10, TDReport15,
};
use dcap_qvl::QuoteCollateralV3;
use scale::Encode;

use arkhe_tee::binding::ProvenanceBinding;
use arkhe_tee::collateral_cache::{self, CachedCollateral, CollateralSource, CollateralValidity};
use arkhe_tee::quote_meta::{parse_tdx_quote, TdReportKind, TEE_TYPE_SGX, TEE_TYPE_TDX};
use arkhe_tee::report_data::{derive_report_data, report_data_matches, REPORT_DATA_DIGEST_LEN};
use arkhe_tee::rtmr::{agent_artifact_digest, extend_digest};
use arkhe_tee::types::{Digest32, Digest48, ReportData64};
use arkhe_tee::verifier::{select_collateral, TdxVerifier};
use arkhe_tee::TeeError;

// ---------------------------------------------------------------------------
// Synthetic quote construction
// ---------------------------------------------------------------------------

/// `BODY_TD_REPORT15_TYPE` from `dcap-qvl`'s private `constants.rs:26`.
const BODY_TD_REPORT15_TYPE: u16 = 3;

fn header(version: u16, tee_type: u32) -> Header {
    Header {
        version,
        attestation_key_type: 2,
        tee_type,
        qe_svn: 0,
        pce_svn: 0,
        qe_vendor_id: [0u8; 16],
        user_data: [0u8; 20],
    }
}

fn td_report10(rtmrs: [[u8; 48]; 4], mr_td: [u8; 48], report_data: [u8; 64]) -> TDReport10 {
    TDReport10 {
        tee_tcb_svn: [0u8; 16],
        mr_seam: [0u8; 48],
        mr_signer_seam: [0u8; 48],
        seam_attributes: [0u8; 8],
        td_attributes: [0u8; 8],
        xfam: [0u8; 8],
        mr_td,
        mr_config_id: [0x10u8; 48],
        mr_owner: [0x11u8; 48],
        mr_owner_config: [0x12u8; 48],
        rt_mr0: rtmrs[0],
        rt_mr1: rtmrs[1],
        rt_mr2: rtmrs[2],
        rt_mr3: rtmrs[3],
        report_data,
    }
}

/// A structurally valid but cryptographically meaningless auth-data body.
fn auth_data_v3() -> AuthData {
    AuthData::V3(AuthDataV3 {
        ecdsa_signature: [0u8; 64],
        ecdsa_attestation_key: [0u8; 64],
        qe_report: [0u8; 384],
        qe_report_signature: [0u8; 64],
        qe_auth_data: Data::new(Vec::new()),
        certification_data: CertificationData {
            cert_type: 5,
            body: Data::new(Vec::new()),
        },
    })
}

/// `AuthData::V4`. `Quote::decode` selects the v4 auth-data format for quote
/// versions 4 *and* 5 (see dcap-qvl `src/quote.rs`, `decode_auth_data`), so every
/// synthetic v4/v5 quote below uses this.
fn auth_data_v4() -> AuthData {
    AuthData::V4(AuthDataV4 {
        ecdsa_signature: [0u8; 64],
        ecdsa_attestation_key: [0u8; 64],
        certification_data: CertificationData {
            cert_type: 5,
            body: Data::new(Vec::new()),
        },
        qe_report_data: QEReportCertificationData {
            qe_report: [0u8; 384],
            qe_report_signature: [0u8; 64],
            qe_auth_data: Data::new(Vec::new()),
            certification_data: CertificationData {
                cert_type: 5,
                body: Data::new(Vec::new()),
            },
        },
    })
}

fn td10_quote(rtmrs: [[u8; 48]; 4], mr_td: [u8; 48], report_data: [u8; 64]) -> Vec<u8> {
    Quote {
        header: header(4, TEE_TYPE_TDX),
        report: Report::TD10(td_report10(rtmrs, mr_td, report_data)),
        auth_data: auth_data_v4(),
    }
    .encode()
}

fn td15_quote(
    rtmrs: [[u8; 48]; 4],
    mr_td: [u8; 48],
    report_data: [u8; 64],
    mr_service_td: [u8; 48],
) -> Vec<u8> {
    Quote {
        header: header(5, TEE_TYPE_TDX),
        report: Report::TD15(TDReport15 {
            base: td_report10(rtmrs, mr_td, report_data),
            tee_tcb_svn2: [0u8; 16],
            mr_service_td,
        }),
        auth_data: auth_data_v4(),
    }
    .encode()
}

/// An SGX quote at quote version 4 (v4 auth data).
fn sgx_quote() -> Vec<u8> {
    Quote {
        header: header(4, TEE_TYPE_SGX),
        report: Report::SgxEnclave(enclave_report()),
        auth_data: auth_data_v4(),
    }
    .encode()
}

/// An SGX quote at quote version 3, the version that decodes `AuthDataV3`.
fn sgx_quote_v3() -> Vec<u8> {
    Quote {
        header: header(3, TEE_TYPE_SGX),
        report: Report::SgxEnclave(enclave_report()),
        auth_data: auth_data_v3(),
    }
    .encode()
}

fn enclave_report() -> EnclaveReport {
    EnclaveReport {
        cpu_svn: [0u8; 16],
        misc_select: 0,
        reserved1: [0u8; 28],
        attributes: [0u8; 16],
        mr_enclave: [0u8; 32],
        reserved2: [0u8; 32],
        mr_signer: [0u8; 32],
        reserved3: [0u8; 96],
        isv_prod_id: 0,
        isv_svn: 0,
        reserved4: [0u8; 60],
        report_data: [0u8; 64],
    }
}

/// The synthetic quote's `BODY_TD_REPORT15_TYPE` marker is what the encoder
/// emits; this guards the constant used above against silent drift.
#[test]
fn synthetic_quote_encoding_uses_the_documented_body_type() {
    let quote = td15_quote([[0u8; 48]; 4], [0u8; 48], [0u8; 64], [0u8; 48]);
    let version = u16::from_le_bytes([quote[0], quote[1]]);
    assert_eq!(version, 5);

    // header (8 + 4 + 2 + 2 + 2 + 16 + 20 bytes) then body_type: u16
    let body_type_offset = 2 + 2 + 4 + 2 + 2 + 16 + 20;
    let body_type = u16::from_le_bytes([quote[body_type_offset], quote[body_type_offset + 1]]);
    assert_eq!(body_type, BODY_TD_REPORT15_TYPE);
}

// ---------------------------------------------------------------------------
// Quote metadata parsing
// ---------------------------------------------------------------------------

#[test]
fn a_td10_quote_round_trips_through_the_real_parser() {
    let rtmrs = [[0x01u8; 48], [0x02u8; 48], [0x03u8; 48], [0x04u8; 48]];
    let mr_td = [0xaau8; 48];
    let report_data = derive_report_data(b"agent-artifact-hash");

    let meta = parse_tdx_quote(&td10_quote(rtmrs, mr_td, report_data)).expect("parses");

    assert_eq!(meta.quote_version, 4);
    assert_eq!(meta.tee_type, TEE_TYPE_TDX);
    assert_eq!(meta.report_kind, TdReportKind::Td10);
    assert!(meta.mr_td == mr_td);
    assert!(meta.mr_config_id == [0x10u8; 48]);
    assert!(meta.mr_owner == [0x11u8; 48]);
    assert!(meta.mr_owner_config == [0x12u8; 48]);
    assert_eq!(meta.report_data.as_bytes(), &report_data);
    assert_eq!(meta.mr_td_hex(), hex::encode(mr_td));
    assert!(!meta.all_rtmrs_zero());

    for (index, expected) in rtmrs.iter().enumerate() {
        assert!(meta.rtmr(index as u32).unwrap() == *expected, "rtmr{index}");
    }
    assert!(meta.rtmr(4).is_none());
    assert!(
        meta.mr_service_td.is_none(),
        "TD10 carries no MR_SERVICE_TD"
    );
}

#[test]
fn a_td15_quote_also_exposes_mr_service_td() {
    let rtmrs = [[0u8; 48]; 4];
    let mr_service_td = [0x5au8; 48];
    let report_data = derive_report_data(b"td15");

    let meta = parse_tdx_quote(&td15_quote(rtmrs, [0xbbu8; 48], report_data, mr_service_td))
        .expect("parses");

    assert_eq!(meta.quote_version, 5);
    assert_eq!(meta.report_kind, TdReportKind::Td15);
    assert!(meta.mr_td == [0xbbu8; 48]);
    assert!(meta.mr_service_td.unwrap() == mr_service_td);
    // `as_td10()` returns the TD15 base report, so the RTMRs are still there.
    assert!(meta.all_rtmrs_zero());
    assert_eq!(meta.report_data.as_bytes(), &report_data);
}

#[test]
fn an_sgx_quote_is_rejected_with_an_explicit_error() {
    // Quote v4 and v3 SGX quotes both decode successfully — the rejection comes
    // from the tee_type check, not from a decode failure.
    for raw in [sgx_quote(), sgx_quote_v3()] {
        match parse_tdx_quote(&raw) {
            Err(TeeError::NotATdxQuote { tee_type }) => assert_eq!(tee_type, TEE_TYPE_SGX),
            other => panic!("expected NotATdxQuote, got {other:?}"),
        }
    }
}

#[test]
fn malformed_input_is_rejected_without_panicking() {
    let good = td10_quote([[0u8; 48]; 4], [0u8; 48], [0u8; 64]);

    let mut cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"totally not a quote".to_vec(),
        vec![0u8; 3],
        vec![0xffu8; 4096],
        good[..good.len() / 2].to_vec(), // truncated
    ];
    // Valid header, corrupted body: version 9 is not a known quote version.
    let mut bad_version = good.clone();
    bad_version[0] = 9;
    cases.push(bad_version);

    for case in cases {
        let result = parse_tdx_quote(&case);
        assert!(result.is_err(), "expected an error for {case:?}");
        assert!(
            matches!(result, Err(TeeError::QuoteParse { .. })),
            "expected QuoteParse, got {result:?}"
        );
    }
}

#[test]
fn report_data_mismatch_is_detected_on_a_parsed_quote() {
    let claimed = b"the-payload-we-claim";
    let other = b"a-different-payload";

    let honest = parse_tdx_quote(&td10_quote(
        [[0u8; 48]; 4],
        [0u8; 48],
        derive_report_data(claimed),
    ))
    .expect("parses");
    assert!(honest.report_data_matches(claimed));
    assert!(!honest.report_data_matches(other));

    // A quote built for some other payload must not match our claim.
    let dishonest = parse_tdx_quote(&td10_quote(
        [[0u8; 48]; 4],
        [0u8; 48],
        derive_report_data(other),
    ))
    .expect("parses");
    assert!(!dishonest.report_data_matches(claimed));

    // Flipping a single bit in the tail of report_data must also be caught:
    // the tail is required to be zero, so this is a real structural check.
    let mut tampered = derive_report_data(claimed);
    tampered[REPORT_DATA_DIGEST_LEN] = 0x01;
    let tampered_meta =
        parse_tdx_quote(&td10_quote([[0u8; 48]; 4], [0u8; 48], tampered)).expect("parses");
    assert!(!tampered_meta.report_data_matches(claimed));
    assert!(!report_data_matches(claimed, &tampered));
}

// ---------------------------------------------------------------------------
// Verification of invalid quotes
// ---------------------------------------------------------------------------

/// A structurally complete collateral set with no valid signature anywhere.
fn unusable_collateral() -> QuoteCollateralV3 {
    QuoteCollateralV3 {
        pck_crl_issuer_chain: "-----BEGIN CERTIFICATE-----\nnot a certificate".into(),
        root_ca_crl: vec![0u8; 8],
        pck_crl: vec![0u8; 8],
        tcb_info_issuer_chain: "-----BEGIN CERTIFICATE-----\nnot a certificate".into(),
        tcb_info: "{}".into(),
        tcb_info_signature: vec![0u8; 8],
        qe_identity_issuer_chain: "-----BEGIN CERTIFICATE-----\nnot a certificate".into(),
        qe_identity: "{}".into(),
        qe_identity_signature: vec![0u8; 8],
        pck_certificate_chain: None,
    }
}

#[test]
fn dcap_qvl_returns_an_error_for_garbage_quotes_instead_of_panicking() {
    let collateral = unusable_collateral();

    for case in [
        &b""[..],
        &b"garbage"[..],
        &[0u8; 128][..],
        &[0xabu8; 1024][..],
    ] {
        let result = dcap_qvl::verify::verify(case, &collateral, 0);
        assert!(
            result.is_err(),
            "dcap_qvl::verify::verify accepted garbage input {case:?}"
        );
    }
}

#[test]
fn dcap_qvl_rejects_a_well_formed_but_unsigned_quote() {
    // The synthetic quote decodes cleanly, so this exercises the verification
    // path itself rather than the decoder: an unsigned quote must be refused.
    let quote = td10_quote([[0u8; 48]; 4], [0xccu8; 48], [0u8; 64]);
    let result = dcap_qvl::verify::verify(&quote, &unusable_collateral(), 1_700_000_000);
    match result {
        Ok(report) => panic!("unsigned quote was accepted: {report:?}"),
        Err(e) => assert!(!format!("{e:#}").is_empty()),
    }
}

// ---------------------------------------------------------------------------
// Collateral cache
// ---------------------------------------------------------------------------

static SEQ: AtomicU64 = AtomicU64::new(0);

/// Scratch directory removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "arkhe-tee-it-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Scratch(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn collateral_with_tcb_info(tcb_info: &str) -> QuoteCollateralV3 {
    let mut collateral = unusable_collateral();
    collateral.tcb_info = tcb_info.to_string();
    collateral
}

const TCB_INFO_JSON: &str = r#"{
    "id": "TDX",
    "version": 3,
    "issueDate": "2024-01-01T00:00:00Z",
    "nextUpdate": "2030-01-01T00:00:00Z",
    "fmspc": "00906EA10000",
    "pceId": "0000",
    "tcbType": 0,
    "tcbEvaluationDataNumber": 17,
    "tcbLevels": []
}"#;

const TTL: Duration = Duration::from_secs(3600);

#[test]
fn cache_survives_a_full_write_read_json_round_trip() {
    let scratch = Scratch::new("roundtrip");
    let now = 1_700_000_000_000_000u64;

    let entry = CachedCollateral::new(
        collateral_with_tcb_info(TCB_INFO_JSON),
        now,
        CollateralSource::Pccs {
            url: "https://pccs.phala.network".into(),
        },
    );
    let written = entry.save(scratch.path()).expect("saves");
    assert!(written.exists());

    let loaded = collateral_cache::load_newest(scratch.path())
        .expect("loads")
        .expect("entry present");

    assert_eq!(loaded.collateral, entry.collateral);
    assert_eq!(loaded.fetched_at_unix_us, now);
    assert_eq!(
        loaded.validity(TTL, now),
        CollateralValidity::LocalCache,
        "a loaded entry is Fresh only if it came from the network"
    );
    assert!(loaded.is_degraded());
    assert_eq!(loaded.age_at(now), Duration::ZERO);
    assert_eq!(loaded.fmspc().as_deref(), Some("00906EA10000"));
}

#[test]
fn a_fresh_cache_entry_is_used_when_the_network_is_unavailable() {
    let scratch = Scratch::new("fresh");
    let now = 1_700_000_000_000_000u64;

    CachedCollateral::new(
        collateral_with_tcb_info(TCB_INFO_JSON),
        now - 60_000_000, // one minute old
        CollateralSource::Pccs {
            url: "https://pccs.phala.network".into(),
        },
    )
    .save(scratch.path())
    .unwrap();

    let cached = collateral_cache::load_newest(scratch.path())
        .unwrap()
        .unwrap();
    let decision = select_collateral(Err("network unreachable".into()), Some(cached), TTL, now)
        .expect("decision");

    assert_eq!(decision.validity, CollateralValidity::LocalCache);
    assert!(decision.degraded);
    assert_eq!(decision.age, Duration::from_secs(60));
    assert!(decision.source().describe().starts_with("local-cache:"));
    assert!(decision.network_error.is_some());
}

#[test]
fn a_stale_cache_entry_is_still_usable_but_reported_as_stale() {
    let scratch = Scratch::new("stale");
    let now = 1_700_000_000_000_000u64;

    CachedCollateral::new(
        collateral_with_tcb_info(TCB_INFO_JSON),
        now - TTL.as_micros() as u64 - 1,
        CollateralSource::Pccs {
            url: "https://pccs.phala.network".into(),
        },
    )
    .save(scratch.path())
    .unwrap();

    let cached = collateral_cache::load_newest(scratch.path())
        .unwrap()
        .unwrap();

    // Fail-closed by default when cached collateral exceeds TTL.
    match select_collateral(Err("timeout".into()), Some(cached.clone()), TTL, now) {
        Err(TeeError::StaleCollateralRejected {
            ttl_secs,
            network_error,
            ..
        }) => {
            assert_eq!(ttl_secs, TTL.as_secs());
            assert_eq!(network_error, "timeout");
        }
        other => panic!("expected StaleCollateralRejected, got {other:?}"),
    }

    // Explicit opt-in returns degraded StaleCache.
    let decision = arkhe_tee::select_collateral_with_policy(
        Err("timeout".into()),
        Some(cached),
        TTL,
        now,
        arkhe_tee::CollateralPolicy::AllowStaleDegraded,
    )
    .unwrap();

    assert_eq!(decision.validity, CollateralValidity::StaleCache);
    assert!(decision.degraded);
    assert!(!decision.source().is_pccs());
}

#[test]
fn an_absent_cache_yields_no_collateral_and_no_decision() {
    let scratch = Scratch::new("absent");

    assert!(collateral_cache::load_newest(scratch.path())
        .unwrap()
        .is_none());

    match select_collateral(Err("offline".into()), None, TTL, 0) {
        Err(TeeError::NoCollateralAvailable { reason }) => assert!(reason.contains("offline")),
        other => panic!("expected NoCollateralAvailable, got {other:?}"),
    }
}

#[test]
fn a_corrupt_cache_is_reported_rather_than_ignored() {
    let scratch = Scratch::new("corrupt");
    std::fs::write(
        scratch.path().join("collateral-fmspc-broken.json"),
        "{ nope",
    )
    .unwrap();

    match collateral_cache::load_newest(scratch.path()) {
        Err(TeeError::CacheCorrupt { reason, .. }) => assert!(!reason.is_empty()),
        other => panic!("expected CacheCorrupt, got {other:?}"),
    }
}

#[test]
fn a_live_fetch_always_beats_the_cache() {
    let now = 1_700_000_000_000_000u64;
    let from_pccs = CachedCollateral::new(
        collateral_with_tcb_info(TCB_INFO_JSON),
        now,
        CollateralSource::Pccs {
            url: "https://pccs.phala.network".into(),
        },
    );
    let from_cache = CachedCollateral::new(
        collateral_with_tcb_info(TCB_INFO_JSON),
        now - 10_000_000,
        CollateralSource::LocalCache {
            path: PathBuf::from("/tmp/whatever.json"),
        },
    );

    let decision = select_collateral(Ok(from_pccs), Some(from_cache), TTL, now).unwrap();
    assert_eq!(decision.validity, CollateralValidity::Fresh);
    assert!(!decision.degraded);
    assert!(decision.source().is_pccs());
    assert!(decision.network_error.is_none());
}

#[test]
fn offline_mode_is_configurable_and_fails_closed_without_a_cache() {
    let verifier = TdxVerifier::new(
        "http://127.0.0.1:1",
        None,
        TTL,
        Duration::ZERO, // network path disabled
    );
    assert!(verifier.is_offline_forced());

    // No cache and no network: the call must fail, not invent a result.
    match verifier.verify(&td10_quote([[0u8; 48]; 4], [0u8; 48], [0u8; 64])) {
        Err(TeeError::NoCollateralAvailable { reason }) => {
            assert!(reason.contains("127.0.0.1:1"), "{reason}");
        }
        other => panic!("expected NoCollateralAvailable, got {other:?}"),
    }
}

#[test]
fn async_offline_acquire_collateral_handles_fallback_and_corrupt_cache() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current_thread runtime");

    rt.block_on(async {
        let quote = td10_quote([[0u8; 48]; 4], [0u8; 48], [0u8; 64]);

        // 1. Offline fallback loads the cached entry and preserves TEE-03 provenance.
        let scratch = Scratch::new("async-offline-fallback");
        let now = arkhe_tee::now_unix_us();
        CachedCollateral::new(
            collateral_with_tcb_info(TCB_INFO_JSON),
            now.saturating_sub(5_000_000),
            CollateralSource::Pccs {
                url: "https://pccs.phala.network".into(),
            },
        )
        .save(scratch.path())
        .unwrap();

        let verifier = TdxVerifier::new(
            "http://127.0.0.1:1",
            Some(scratch.path().to_path_buf()),
            TTL,
            Duration::ZERO,
        );
        let decision = verifier
            .acquire_collateral(&quote)
            .await
            .expect("fallback succeeds");
        assert!(decision.degraded);
        assert_eq!(decision.validity, CollateralValidity::LocalCache);
        assert!(decision.source().describe().starts_with("local-cache:"));
        assert!(decision.network_error.is_some());
        assert!(decision.cache_write_error.is_none());

        // 2. Corrupt cache fails closed with an informative unreadable status.
        let corrupt_scratch = Scratch::new("async-corrupt-cache");
        std::fs::write(
            corrupt_scratch.path().join("collateral-fmspc-corrupt.json"),
            "{ invalid json",
        )
        .unwrap();

        let corrupt_verifier = TdxVerifier::new(
            "http://127.0.0.1:1",
            Some(corrupt_scratch.path().to_path_buf()),
            TTL,
            Duration::ZERO,
        );
        match corrupt_verifier.acquire_collateral(&quote).await {
            Err(TeeError::NoCollateralAvailable { reason }) => {
                assert!(reason.contains("unreadable:"), "{reason}");
                assert!(reason.contains("127.0.0.1:1"), "{reason}");
            }
            other => panic!("expected NoCollateralAvailable, got {other:?}"),
        }
    });
}

#[test]
fn async_acquire_collateral_allows_concurrent_task_progress_on_current_thread_runtime() {
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::sync::Arc;
    use std::time::Instant;

    let scratch = Scratch::new("async-concurrent-scan");
    let now = arkhe_tee::now_unix_us();
    let padding = "x".repeat(16 * 1024);

    for i in 0..200u64 {
        let mut coll = collateral_with_tcb_info(TCB_INFO_JSON);
        coll.pck_crl_issuer_chain = padding.clone();
        let entry = CachedCollateral::new(
            coll,
            now.saturating_sub(200 - i),
            CollateralSource::Pccs {
                url: "https://pccs.phala.network".into(),
            },
        );
        let path = scratch.path().join(format!("collateral-entry-{i:04}.json"));
        let json = serde_json::to_string_pretty(&entry).unwrap();
        std::fs::write(&path, json).unwrap();
    }

    let verifier = TdxVerifier::new(
        "http://127.0.0.1:1",
        Some(scratch.path().to_path_buf()),
        TTL,
        Duration::ZERO,
    );
    let quote = td10_quote([[0u8; 48]; 4], [0u8; 48], [0u8; 64]);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current_thread runtime");

    let (ticks, max_gap, elapsed) = rt.block_on(async {
        let done = Arc::new(AtomicBool::new(false));
        let ticks = Arc::new(AtomicUsize::new(0));
        let done_bg = Arc::clone(&done);
        let ticks_bg = Arc::clone(&ticks);

        let ticker = tokio::spawn(async move {
            let mut last = Instant::now();
            let mut max_gap = Duration::ZERO;
            while !done_bg.load(Ordering::Relaxed) {
                tokio::task::yield_now().await;
                let now = Instant::now();
                let gap = now.saturating_duration_since(last);
                if gap > max_gap {
                    max_gap = gap;
                }
                last = now;
                ticks_bg.fetch_add(1, Ordering::Relaxed);
            }
            max_gap
        });

        // Let the ticker start before acquire_collateral begins.
        tokio::task::yield_now().await;
        let ticks_before = ticks.load(Ordering::Relaxed);
        let start = Instant::now();
        let decision = verifier
            .acquire_collateral(&quote)
            .await
            .expect("fallback succeeds");
        let elapsed = start.elapsed();
        let ticks_after = ticks.load(Ordering::Relaxed);
        done.store(true, Ordering::Relaxed);
        let max_gap = ticker.await.expect("ticker finished");

        assert!(decision.degraded);
        assert_eq!(decision.validity, CollateralValidity::LocalCache);
        (ticks_after - ticks_before, max_gap, elapsed)
    });

    eprintln!(
        "acquire_collateral over 200 cached files: elapsed={elapsed:?}, concurrent_ticks={ticks}, max_worker_stall={max_gap:?}"
    );
    assert!(
        ticks > 0,
        "concurrent task made zero progress while acquire_collateral scanned 200 cache files (elapsed={elapsed:?}, max_stall={max_gap:?})"
    );
}

#[cfg(feature = "pccs")]
#[test]
fn fetch_collateral_reuses_tcp_connection_across_calls() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::sync::Arc;

    // Build a synthetic TDX v4 quote whose inner certification data uses
    // PCK_ID_ENCRYPTED_PPID_2048 (cert_type = 2), so CollateralClient::fetch
    // immediately sends an HTTP GET to /sgx/certification/v4/pckcert.
    let quote = Quote {
        header: header(4, TEE_TYPE_TDX),
        report: Report::TD10(td_report10([[0u8; 48]; 4], [0u8; 48], [0u8; 64])),
        auth_data: AuthData::V4(AuthDataV4 {
            ecdsa_signature: [0u8; 64],
            ecdsa_attestation_key: [0u8; 64],
            certification_data: CertificationData {
                cert_type: 5,
                body: Data::new(Vec::new()),
            },
            qe_report_data: QEReportCertificationData {
                qe_report: [0u8; 384],
                qe_report_signature: [0u8; 64],
                qe_auth_data: Data::new(Vec::new()),
                certification_data: CertificationData {
                    cert_type: 2,
                    // 256-byte encrypted PPID + 16-byte cpusvn + 2-byte pcesvn + 2-byte pceid.
                    body: Data::new(vec![0u8; 276]),
                },
            },
        }),
    }
    .encode();

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener addr");

    let stop = Arc::new(AtomicBool::new(false));
    let accepted_connections = Arc::new(AtomicUsize::new(0));
    let handled_requests = Arc::new(AtomicUsize::new(0));

    let stop_srv = Arc::clone(&stop);
    let accepted_srv = Arc::clone(&accepted_connections);
    let handled_srv = Arc::clone(&handled_requests);

    let server = std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            if stop_srv.load(Ordering::SeqCst) {
                break;
            }
            accepted_srv.fetch_add(1, Ordering::SeqCst);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));

            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let mut found_end = buf.windows(4).position(|w| w == b"\r\n\r\n");
                while found_end.is_none() {
                    match stream.read(&mut chunk) {
                        Ok(0) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            found_end = buf.windows(4).position(|w| w == b"\r\n\r\n");
                        }
                        Err(_) => return,
                    }
                }
                let end = found_end.unwrap() + 4;
                buf.drain(..end);
                handled_srv.fetch_add(1, Ordering::SeqCst);

                let response = b"HTTP/1.1 500 Internal Server Error\r\n\
                                 Content-Length: 0\r\n\
                                 Connection: keep-alive\r\n\r\n";
                if stream.write_all(response).is_err() || stream.flush().is_err() {
                    break;
                }
            }
        }
    });

    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current_thread runtime");

        let verifier =
            TdxVerifier::new(format!("http://{addr}"), None, TTL, Duration::from_secs(5));
        let verifier_clone = verifier.clone();

        rt.block_on(async {
            for v in [&verifier, &verifier_clone] {
                match v.fetch_collateral(&quote, 1_700_000_000_000_000).await {
                    Err(TeeError::CollateralFetch { reason, .. }) => {
                        assert!(reason.contains("HTTP 500"), "{reason}");
                    }
                    other => panic!("expected CollateralFetch with HTTP 500, got {other:?}"),
                }
            }
        });
    }

    stop.store(true, Ordering::SeqCst);
    let _ = TcpStream::connect(addr);
    server.join().expect("server thread exited cleanly");

    assert_eq!(
        handled_requests.load(Ordering::SeqCst),
        2,
        "expected both fetch_collateral calls to reach the local HTTP server"
    );
    assert_eq!(
        accepted_connections.load(Ordering::SeqCst),
        1,
        "expected pooled CollateralClient to reuse a single TCP connection"
    );
}

#[test]
fn async_acquire_collateral_warm_index_scan_over_200_cached_files() {
    use std::time::Instant;

    let scratch = Scratch::new("async-warm-index-scan");
    let now = arkhe_tee::now_unix_us();
    let padding = "x".repeat(16 * 1024);

    for i in 0..200u64 {
        let mut coll = collateral_with_tcb_info(TCB_INFO_JSON);
        coll.pck_crl_issuer_chain = padding.clone();
        let entry = CachedCollateral::new(
            coll,
            now.saturating_sub(200 - i),
            CollateralSource::Pccs {
                url: "https://pccs.phala.network".into(),
            },
        );
        let path = scratch.path().join(format!("collateral-entry-{i:04}.json"));
        let json = serde_json::to_string_pretty(&entry).unwrap();
        std::fs::write(&path, json).unwrap();
    }

    let verifier = TdxVerifier::new(
        "http://127.0.0.1:1",
        Some(scratch.path().to_path_buf()),
        TTL,
        Duration::ZERO,
    );
    let quote = td10_quote([[0u8; 48]; 4], [0u8; 48], [0u8; 64]);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current_thread runtime");

    let (cold_elapsed, warm_elapsed) = rt.block_on(async {
        let cold_start = Instant::now();
        let first = verifier
            .acquire_collateral(&quote)
            .await
            .expect("cold fallback succeeds");
        let cold_elapsed = cold_start.elapsed();
        assert!(first.degraded);
        assert_eq!(first.cached.fetched_at_unix_us, now.saturating_sub(1));

        let warm_start = Instant::now();
        let second = verifier
            .acquire_collateral(&quote)
            .await
            .expect("warm fallback succeeds");
        let warm_elapsed = warm_start.elapsed();
        assert!(second.degraded);
        assert_eq!(second.cached.fetched_at_unix_us, now.saturating_sub(1));
        assert_eq!(second.collateral(), first.collateral());

        (cold_elapsed, warm_elapsed)
    });

    eprintln!(
        "acquire_collateral over 200 cached files: cold={cold_elapsed:?}, warm={warm_elapsed:?}"
    );
    assert!(
        warm_elapsed < cold_elapsed,
        "expected warm indexed scan ({warm_elapsed:?}) to be faster than cold unindexed scan ({cold_elapsed:?})"
    );
}

// ---------------------------------------------------------------------------
// Provenance binding
// ---------------------------------------------------------------------------

#[test]
fn a_binding_round_trips_and_verifies_against_its_own_quote() {
    let rtmrs = [[0x01u8; 48], [0x02u8; 48], [0x03u8; 48], [0x04u8; 48]];
    let report_data = derive_report_data(b"agent-payload");
    let raw = td10_quote(rtmrs, [0xddu8; 48], report_data);
    let meta = parse_tdx_quote(&raw).expect("parses");

    let binding = ProvenanceBinding::from_quote_meta(
        "gdid:arkhe:integration",
        ProvenanceBinding::hash_binary(b"agent-binary"),
        &meta,
        1_700_000_000_000_000,
    )
    .expect("binds");

    let json = binding.to_json().expect("serializes");
    let back = ProvenanceBinding::from_json(&json).expect("deserializes");
    assert_eq!(back, binding);
    assert_eq!(back.digest(), binding.digest());

    assert!(binding.verify_against(&meta).is_ok());
}

#[test]
fn a_binding_rejects_a_quote_whose_rtmrs_moved() {
    let rtmrs = [[0x01u8; 48], [0x02u8; 48], [0x03u8; 48], [0x04u8; 48]];
    let report_data = derive_report_data(b"agent-payload");
    let meta = parse_tdx_quote(&td10_quote(rtmrs, [0xddu8; 48], report_data)).unwrap();

    let binding = ProvenanceBinding::from_quote_meta(
        "gdid:arkhe:integration",
        ProvenanceBinding::hash_binary(b"agent-binary"),
        &meta,
        0,
    )
    .unwrap();

    // Same quote, but RTMR2 was extended by something else.
    let mut moved_rtmrs = rtmrs;
    moved_rtmrs[2] = extend_digest(&rtmrs[2], &agent_artifact_digest(&[0x07u8; 32]));
    let moved_meta = parse_tdx_quote(&td10_quote(moved_rtmrs, [0xddu8; 48], report_data)).unwrap();

    match binding.verify_against(&moved_meta) {
        Err(TeeError::BindingMismatch { field, .. }) => assert_eq!(field, "rtmr2"),
        other => panic!("expected an rtmr2 mismatch, got {other:?}"),
    }

    // And the binding can predict that post-extension value without hardware.
    let predicted = binding
        .rtmr_after_agent_artifact_extension(2, &Digest32::from([0x07u8; 32]))
        .expect("rtmr2 is in range");
    assert!(predicted == moved_meta.rtmrs[2]);
}

#[test]
fn bound_measurement_types_serialize_as_hex() {
    let digest = Digest48::from([0x0au8; 48]);
    let report_data = ReportData64::from(derive_report_data(b"x"));
    let json = serde_json::json!({ "digest": digest, "report_data": report_data }).to_string();

    assert!(json.contains(&"0a".repeat(48)));
    assert!(
        !json.contains("["),
        "byte arrays must not serialize as number lists"
    );
}

// ---------------------------------------------------------------------------
// RTMR driver, off Linux
// ---------------------------------------------------------------------------

#[cfg(not(target_os = "linux"))]
#[test]
fn rtmr_extension_fails_with_a_typed_platform_error_off_linux() {
    use arkhe_tee::rtmr::{
        detect_backend, extend, extend_with_agent_artifact, read_rtmr, RTMR_DIGEST_LEN,
    };

    assert_eq!(detect_backend(), None);

    for result in [
        read_rtmr(0).map(|_| ()),
        extend(0, &[0u8; RTMR_DIGEST_LEN]).map(|_| ()),
        extend_with_agent_artifact(3, &[0u8; 32]).map(|_| ()),
    ] {
        match result {
            Err(TeeError::RtmrUnsupportedPlatform { tried }) => {
                assert!(!tried.is_empty(), "the error should name what was probed");
            }
            other => panic!("expected RtmrUnsupportedPlatform, got {other:?}"),
        }
    }

    // The digest maths is platform independent and still correct here.
    let expected = extend_digest(&[0u8; 48], &agent_artifact_digest(&[0u8; 32]));
    assert_eq!(expected.len(), RTMR_DIGEST_LEN);
}

// ---------------------------------------------------------------------------
// Co-attestation TrustedBaseManifest (fail-closed)
// ---------------------------------------------------------------------------

#[test]
fn rejects_co_attestation_bundle_missing_trusted_base_manifest() {
    use arkhe_tee::co_attestation::{
        build_co_attestation_bundle, derive_co_attestation_report_data,
        derive_co_attestation_report_data_with_manifest,
        derive_co_attestation_report_data_with_workload, verify_co_attestation_binding,
        ProofSchemeId, ProofSchemePolicy, ProofSchemeStatus, SchemeProofEnvelope,
        TeeCoAttestationBundle, TrustedBaseManifest, CO_ATTESTATION_DOMAIN,
        CO_ATTESTATION_MANIFEST_DOMAIN,
    };

    let envelope = SchemeProofEnvelope {
        proof_scheme_id: ProofSchemeId::Bn254Groth16,
        image_id: Digest32::from([0x21u8; 32]),
        proof_bytes: vec![0xcd; 192],
        public_inputs: vec![Digest32::from([0x01u8; 32]), Digest32::from([0x02u8; 32])],
    };
    let action_digest = Digest32::from([0x55u8; 32]);
    let workload_id = Digest32::from([0x33u8; 32]);
    let valid_manifest = TrustedBaseManifest {
        source_hash: "11".repeat(32),
        binary_hash: "22".repeat(32),
        compiler_version: "rustc 1.85.0".to_string(),
        axioms_manifest_hash: "33".repeat(32),
        enclave_measurement_hex: "aa".repeat(48),
    };

    let bundle = build_co_attestation_bundle(
        envelope.clone(),
        action_digest,
        workload_id,
        valid_manifest.clone(),
        1_800_000_000,
    );
    assert!(verify_co_attestation_binding(&bundle));

    // 1. Desserialização JSON sem `trusted_base_manifest` (formato legado com apenas
    //    `enclave_measurement_hex` solto) deve falhar fechado.
    let mut bundle_value = serde_json::to_value(&bundle).expect("serializes bundle");
    bundle_value
        .as_object_mut()
        .expect("bundle JSON object")
        .remove("trusted_base_manifest");
    bundle_value
        .as_object_mut()
        .expect("bundle JSON object")
        .insert(
            "enclave_measurement_hex".to_string(),
            serde_json::Value::String(valid_manifest.enclave_measurement_hex.clone()),
        );
    assert!(
        serde_json::from_value::<TeeCoAttestationBundle>(bundle_value).is_err(),
        "bundle sem TrustedBaseManifest deve falhar fechado na desserialização"
    );

    // 2. Omitir qualquer campo obrigatório dentro de `trusted_base_manifest` no JSON
    //    deve falhar fechado.
    for required_field in [
        "source_hash",
        "binary_hash",
        "compiler_version",
        "axioms_manifest_hash",
        "enclave_measurement_hex",
    ] {
        let mut partial = serde_json::to_value(&bundle).expect("serializes bundle");
        partial["trusted_base_manifest"]
            .as_object_mut()
            .expect("manifest JSON object")
            .remove(required_field);
        assert!(
            serde_json::from_value::<TeeCoAttestationBundle>(partial).is_err(),
            "ausência de `{required_field}` em TrustedBaseManifest deve falhar fechado"
        );
    }

    // 3. Qualquer campo vazio ou apenas espaços em `TrustedBaseManifest` deve falhar
    //    fechado mesmo que `report_data` tenha sido recomputado com o manifesto incompleto.
    for empty_val in ["", "   "] {
        let cases: [(&str, TrustedBaseManifest); 5] = [
            (
                "source_hash",
                TrustedBaseManifest {
                    source_hash: empty_val.to_string(),
                    ..valid_manifest.clone()
                },
            ),
            (
                "binary_hash",
                TrustedBaseManifest {
                    binary_hash: empty_val.to_string(),
                    ..valid_manifest.clone()
                },
            ),
            (
                "compiler_version",
                TrustedBaseManifest {
                    compiler_version: empty_val.to_string(),
                    ..valid_manifest.clone()
                },
            ),
            (
                "axioms_manifest_hash",
                TrustedBaseManifest {
                    axioms_manifest_hash: empty_val.to_string(),
                    ..valid_manifest.clone()
                },
            ),
            (
                "enclave_measurement_hex",
                TrustedBaseManifest {
                    enclave_measurement_hex: empty_val.to_string(),
                    ..valid_manifest.clone()
                },
            ),
        ];

        for (field_name, incomplete_manifest) in cases {
            let incomplete_bundle = build_co_attestation_bundle(
                envelope.clone(),
                action_digest,
                workload_id,
                incomplete_manifest,
                1_800_000_000,
            );
            assert!(
                !verify_co_attestation_binding(&incomplete_bundle),
                "campo `{field_name}` vazio (`{empty_val:?}`) deve ser rejeitado fail-closed"
            );
        }
    }

    // 4. Adulterar qualquer campo de `TrustedBaseManifest` após a emissão deve invalidar
    //    o vínculo com `report_data`.
    let tampered_cases: [(&str, TrustedBaseManifest); 5] = [
        (
            "source_hash",
            TrustedBaseManifest {
                source_hash: "ff".repeat(32),
                ..valid_manifest.clone()
            },
        ),
        (
            "binary_hash",
            TrustedBaseManifest {
                binary_hash: "ee".repeat(32),
                ..valid_manifest.clone()
            },
        ),
        (
            "compiler_version",
            TrustedBaseManifest {
                compiler_version: "rustc 1.86.0-tampered".to_string(),
                ..valid_manifest.clone()
            },
        ),
        (
            "axioms_manifest_hash",
            TrustedBaseManifest {
                axioms_manifest_hash: "dd".repeat(32),
                ..valid_manifest.clone()
            },
        ),
        (
            "enclave_measurement_hex",
            TrustedBaseManifest {
                enclave_measurement_hex: "bb".repeat(48),
                ..valid_manifest.clone()
            },
        ),
    ];

    for (field_name, tampered_manifest) in tampered_cases {
        let mut tampered_bundle = bundle.clone();
        tampered_bundle.trusted_base_manifest = tampered_manifest;
        assert!(
            !verify_co_attestation_binding(&tampered_bundle),
            "adulteração de `{field_name}` em TrustedBaseManifest deve falhar fechado"
        );
    }

    // 5. `report_data` legado (sem digest do manifesto) deve ser rejeitado fail-closed.
    let mut legacy_rd_bundle = bundle.clone();
    legacy_rd_bundle.report_data = ReportData64::from(derive_co_attestation_report_data(
        envelope.proof_scheme_id,
        &action_digest,
        &envelope.proof_digest(),
    ));
    assert!(
        !verify_co_attestation_binding(&legacy_rd_bundle),
        "report_data sem digest do TrustedBaseManifest deve falhar fechado"
    );

    // 6. (a) Não-colisão de domínio entre `derive_co_attestation_report_data_with_workload`
    //    (`ARKHE-TEE-COATTEST-V2`) e `derive_co_attestation_report_data_with_manifest`
    //    (`ARKHE-TEE-COATTEST-MANIFEST-V2`) mesmo para entradas idênticas.
    assert_ne!(CO_ATTESTATION_MANIFEST_DOMAIN, CO_ATTESTATION_DOMAIN);
    let proof_digest = envelope.proof_digest();
    let rd_workload = derive_co_attestation_report_data_with_workload(
        envelope.proof_scheme_id,
        &action_digest,
        &proof_digest,
        &workload_id,
    );
    let rd_manifest_same_inputs = derive_co_attestation_report_data_with_manifest(
        envelope.proof_scheme_id,
        &action_digest,
        &proof_digest,
        &workload_id,
        &workload_id,
    );
    assert_ne!(
        rd_workload, rd_manifest_same_inputs,
        "domínio de manifesto não pode colidir com domínio de workload para entradas idênticas"
    );
    let mut workload_rd_bundle = bundle.clone();
    workload_rd_bundle.report_data = ReportData64::from(rd_workload);
    assert!(
        !verify_co_attestation_binding(&workload_rd_bundle),
        "report_data derivado apenas sob ARKHE-TEE-COATTEST-V2 não pode satisfazer verificação de bundle com manifesto"
    );

    // 7. (b) Rejeição fail-closed de `workload_id == [0u8; 32]`, `action_digest == [0u8; 32]`
    //    e de ausência de `workload_id` no JSON.
    let zero_workload_bundle = build_co_attestation_bundle(
        envelope.clone(),
        action_digest,
        Digest32::from([0u8; 32]),
        valid_manifest.clone(),
        1_800_000_000,
    );
    assert!(
        !verify_co_attestation_binding(&zero_workload_bundle),
        "bundle com workload_id zero deve falhar fechado"
    );

    let zero_action_bundle = build_co_attestation_bundle(
        envelope.clone(),
        Digest32::from([0u8; 32]),
        workload_id,
        valid_manifest.clone(),
        1_800_000_000,
    );
    assert!(
        !verify_co_attestation_binding(&zero_action_bundle),
        "bundle com action_digest zero deve falhar fechado"
    );

    let mut missing_workload_json = serde_json::to_value(&bundle).expect("serializes bundle");
    missing_workload_json
        .as_object_mut()
        .expect("bundle JSON object")
        .remove("workload_id");
    assert!(
        serde_json::from_value::<TeeCoAttestationBundle>(missing_workload_json).is_err(),
        "ausência de `workload_id` em TeeCoAttestationBundle deve falhar fechado"
    );

    // 8. (c) Rejeição de campos desconhecidos via `#[serde(deny_unknown_fields)]` nas 4 structs.
    let mut unknown_bundle_json = serde_json::to_value(&bundle).expect("serializes bundle");
    unknown_bundle_json
        .as_object_mut()
        .expect("bundle JSON object")
        .insert(
            "unexpected_field".to_string(),
            serde_json::Value::String("forged".to_string()),
        );
    assert!(
        serde_json::from_value::<TeeCoAttestationBundle>(unknown_bundle_json).is_err(),
        "TeeCoAttestationBundle deve rejeitar campos desconhecidos"
    );

    let mut unknown_manifest_json =
        serde_json::to_value(&valid_manifest).expect("serializes manifest");
    unknown_manifest_json
        .as_object_mut()
        .expect("manifest JSON object")
        .insert(
            "extra_manifest_key".to_string(),
            serde_json::Value::Bool(true),
        );
    assert!(
        serde_json::from_value::<TrustedBaseManifest>(unknown_manifest_json).is_err(),
        "TrustedBaseManifest deve rejeitar campos desconhecidos"
    );

    let mut unknown_envelope_json = serde_json::to_value(&envelope).expect("serializes envelope");
    unknown_envelope_json
        .as_object_mut()
        .expect("envelope JSON object")
        .insert(
            "shadow_proof".to_string(),
            serde_json::Value::String("deadbeef".to_string()),
        );
    assert!(
        serde_json::from_value::<SchemeProofEnvelope>(unknown_envelope_json).is_err(),
        "SchemeProofEnvelope deve rejeitar campos desconhecidos"
    );

    let policy = ProofSchemePolicy::new(
        ProofSchemeId::Bn254Groth16,
        ProofSchemeStatus::Active,
        1_900_000_000,
        true,
    )
    .expect("política BN254 válida");
    let mut unknown_policy_json = serde_json::to_value(policy).expect("serializes policy");
    unknown_policy_json
        .as_object_mut()
        .expect("policy JSON object")
        .insert("bypass_tee".to_string(), serde_json::Value::Bool(true));
    assert!(
        serde_json::from_value::<ProofSchemePolicy>(unknown_policy_json).is_err(),
        "ProofSchemePolicy deve rejeitar campos desconhecidos"
    );

    // 9. (d) Rejeição de placeholders, hashes all-zero e espaços nas bordas em `TrustedBaseManifest`.
    let zero_hex_32 = "00".repeat(32);
    let prefixed_zero_hex_32 = format!("0x{zero_hex_32}");
    let invalid_values = [
        "TODO",
        "todo",
        "TBD",
        "N/A",
        "n/a",
        "UNKNOWN",
        "PLACEHOLDER",
        zero_hex_32.as_str(),
        prefixed_zero_hex_32.as_str(),
        "0x",
        " rustc 1.85.0",
        "rustc 1.85.0 ",
        "\trustc 1.85.0\n",
    ];
    for bad_val in invalid_values {
        let bad_manifests: [(&str, TrustedBaseManifest); 5] = [
            (
                "source_hash",
                TrustedBaseManifest {
                    source_hash: bad_val.to_string(),
                    ..valid_manifest.clone()
                },
            ),
            (
                "binary_hash",
                TrustedBaseManifest {
                    binary_hash: bad_val.to_string(),
                    ..valid_manifest.clone()
                },
            ),
            (
                "compiler_version",
                TrustedBaseManifest {
                    compiler_version: bad_val.to_string(),
                    ..valid_manifest.clone()
                },
            ),
            (
                "axioms_manifest_hash",
                TrustedBaseManifest {
                    axioms_manifest_hash: bad_val.to_string(),
                    ..valid_manifest.clone()
                },
            ),
            (
                "enclave_measurement_hex",
                TrustedBaseManifest {
                    enclave_measurement_hex: bad_val.to_string(),
                    ..valid_manifest.clone()
                },
            ),
        ];

        for (field_name, bad_manifest) in bad_manifests {
            let bad_bundle = build_co_attestation_bundle(
                envelope.clone(),
                action_digest,
                workload_id,
                bad_manifest,
                1_800_000_000,
            );
            assert!(
                !verify_co_attestation_binding(&bad_bundle),
                "campo `{field_name}` com valor inválido `{bad_val:?}` deve ser rejeitado fail-closed"
            );
        }
    }
}

#[cfg(feature = "model-attestation")]
#[test]
fn tdx_quote_model_attestation_binding_enforces_fail_closed() {
    use arkhe_tee::model_attestation::{
        derive_model_attestation_report_data, verify_model_attestation_quote, ModelAttestation,
        ModelAttestationPolicy, SignedModelAdapter,
    };
    use arkhe_tee::quote_meta::TdxQuoteMetadata;
    use ed25519_dalek::SigningKey;

    let expected_digest = Digest32::from([0x44u8; 32]);
    let signer = SigningKey::from_bytes(&[0x77u8; 32]);
    let adapter = SignedModelAdapter::sign(
        expected_digest,
        "lora-tdx-v1",
        Digest32::from([0x88u8; 32]),
        &signer,
    )
    .expect("assinar adaptador TDX");
    let valid_att = ModelAttestation {
        base_model_sha256: expected_digest,
        active_adapters: vec![adapter],
        memory_patch_guard_enabled: true,
        aaca_binding: None,
    };
    let policy =
        ModelAttestationPolicy::with_expected_model_digest(expected_digest).expect("política");

    let bound_report_data = derive_model_attestation_report_data(&valid_att);
    let meta = TdxQuoteMetadata {
        quote_version: 4,
        tee_type: TEE_TYPE_TDX,
        report_kind: TdReportKind::Td10,
        tee_tcb_svn: [0; 16],
        mr_td: Digest48::from([0xaa; 48]),
        mr_config_id: Digest48::from([0x10; 48]),
        mr_owner: Digest48::from([0x11; 48]),
        mr_owner_config: Digest48::from([0x12; 48]),
        rtmrs: [Digest48::from([0x01; 48]); 4],
        report_data: bound_report_data,
        mr_service_td: None,
    };

    verify_model_attestation_quote(&meta, &valid_att, &policy)
        .expect("quote TDX vinculado à ModelAttestation válida deve passar");

    // 1. report_data divergente no quote TDX -> fail-closed.
    let mut tampered_meta = meta.clone();
    tampered_meta.report_data = ReportData64::from([0xffu8; 64]);
    assert!(matches!(
        verify_model_attestation_quote(&tampered_meta, &valid_att, &policy),
        Err(TeeError::ReportDataMismatch { .. })
    ));

    // 2. base_model_sha256 divergente mesmo se report_data recomputado -> fail-closed.
    let mut wrong_base = valid_att.clone();
    wrong_base.base_model_sha256 = Digest32::from([0x99u8; 32]);
    let mut wrong_base_meta = meta.clone();
    wrong_base_meta.report_data = derive_model_attestation_report_data(&wrong_base);
    assert!(matches!(
        verify_model_attestation_quote(&wrong_base_meta, &wrong_base, &policy),
        Err(TeeError::VerificationFailed { .. })
    ));

    // 3. memory_patch_guard_enabled == false mesmo se report_data recomputado -> fail-closed.
    let mut disabled_guard = valid_att.clone();
    disabled_guard.memory_patch_guard_enabled = false;
    let mut disabled_guard_meta = meta.clone();
    disabled_guard_meta.report_data = derive_model_attestation_report_data(&disabled_guard);
    assert!(matches!(
        verify_model_attestation_quote(&disabled_guard_meta, &disabled_guard, &policy),
        Err(TeeError::VerificationFailed { .. })
    ));

    // 4. aaca_binding FORMALLY_VERIFIED com formal_proof válido vincula-se ao report_data TDX,
    //    enquanto FORMALLY_VERIFIED sem prova falha fechado mesmo com report_data recomputado.
    use arkhe_tee::model_attestation::{AacaEpistemicState, AacaFormalProofRef, AacaModelBinding};

    let mut aaca_valid = valid_att.clone();
    aaca_valid.aaca_binding = Some(AacaModelBinding {
        epistemic_state: AacaEpistemicState::FormallyVerified,
        formal_proof: Some(AacaFormalProofRef {
            property_id: "A22.attention_bounds".into(),
            assumptions_digest: Digest32::from([0x12u8; 32]),
            artifact_hash: expected_digest,
            proof_digest: Digest32::from([0x34u8; 32]),
            contains_sorry: false,
        }),
    });
    let aaca_report_data = derive_model_attestation_report_data(&aaca_valid);
    assert_ne!(
        aaca_report_data, bound_report_data,
        "aaca_binding deve alterar o report_data do quote TDX"
    );
    let mut aaca_meta = meta.clone();
    aaca_meta.report_data = aaca_report_data;
    verify_model_attestation_quote(&aaca_meta, &aaca_valid, &policy)
        .expect("quote TDX com aaca_binding FORMALLY_VERIFIED válido deve passar");

    let mut aaca_missing_proof = valid_att.clone();
    aaca_missing_proof.aaca_binding = Some(AacaModelBinding {
        epistemic_state: AacaEpistemicState::FormallyVerified,
        formal_proof: None,
    });
    let mut aaca_missing_meta = meta.clone();
    aaca_missing_meta.report_data = derive_model_attestation_report_data(&aaca_missing_proof);
    assert!(matches!(
        verify_model_attestation_quote(&aaca_missing_meta, &aaca_missing_proof, &policy),
        Err(TeeError::VerificationFailed { .. })
    ));

    // 5. Hexadecimal não canônico (maiúsculas ou espaços) em trusted_adapter_signers da política
    //    deve falhar fechado mesmo com quote e ModelAttestation válidos.
    let canonical_vk = valid_att.active_adapters[0].signer_pubkey.to_hex();
    let canonical_policy = ModelAttestationPolicy::with_expected_model_digest(expected_digest)
        .expect("política")
        .with_trusted_adapter_signers(vec![canonical_vk.clone()]);
    verify_model_attestation_quote(&meta, &valid_att, &canonical_policy)
        .expect("política com trusted_adapter_signers em hex canônico minúsculo deve passar");

    let upper_policy = ModelAttestationPolicy::with_expected_model_digest(expected_digest)
        .expect("política")
        .with_trusted_adapter_signers(vec![canonical_vk.to_ascii_uppercase()]);
    assert!(matches!(
        verify_model_attestation_quote(&meta, &valid_att, &upper_policy),
        Err(TeeError::VerificationFailed { .. })
    ));

    let spaced_policy = ModelAttestationPolicy::with_expected_model_digest(expected_digest)
        .expect("política")
        .with_trusted_adapter_signers(vec![format!(" {canonical_vk} ")]);
    assert!(matches!(
        verify_model_attestation_quote(&meta, &valid_att, &spaced_policy),
        Err(TeeError::VerificationFailed { .. })
    ));
}

#[cfg(feature = "model-attestation")]
#[test]
fn signed_model_adapter_strict_lowercase_hex_deserialization_and_v2_raw_bytes_digest() {
    use arkhe_tee::model_attestation::{
        ModelAttestation, SignedModelAdapter, MODEL_ATTESTATION_DOMAIN,
        MODEL_ATTESTATION_DOMAIN_V1, MODEL_ATTESTATION_DOMAIN_V2,
    };
    use ed25519_dalek::SigningKey;
    use sha2::{Digest, Sha256};

    assert_eq!(MODEL_ATTESTATION_DOMAIN, MODEL_ATTESTATION_DOMAIN_V2);
    assert_ne!(MODEL_ATTESTATION_DOMAIN_V1, MODEL_ATTESTATION_DOMAIN_V2);

    let base_digest = Digest32::from([0x44u8; 32]);
    let adapter_digest = Digest32::from([0x88u8; 32]);
    let signer = SigningKey::from_bytes(&[0x77u8; 32]);
    let adapter = SignedModelAdapter::sign(base_digest, "lora-strict-v2", adapter_digest, &signer)
        .expect("assinar adaptador");
    let att = ModelAttestation {
        base_model_sha256: base_digest,
        active_adapters: vec![adapter.clone()],
        memory_patch_guard_enabled: true,
        aaca_binding: None,
    };

    // 1. Round-trip JSON canônico em hex minúsculo preserva exatamente os bytes brutos.
    let canonical_json = serde_json::to_value(&att).expect("serializar ModelAttestation");
    let decoded: ModelAttestation =
        serde_json::from_value(canonical_json.clone()).expect("desserializar JSON canônico");
    assert_eq!(decoded, att);
    assert_eq!(
        decoded.active_adapters[0].signer_pubkey.as_bytes(),
        &signer.verifying_key().to_bytes()
    );
    assert_eq!(decoded.active_adapters[0].signature.as_bytes().len(), 64);

    // 2. Desserialização estrita rejeita hex maiúsculo, espaços, prefixo 0x, vazio e truncado.
    let pk_lower = adapter.signer_pubkey.to_hex();
    let sig_lower = adapter.signature.to_hex();
    for bad_pk in [
        pk_lower.to_ascii_uppercase(),
        format!(" {pk_lower}"),
        format!("{pk_lower} "),
        format!("0x{pk_lower}"),
        String::new(),
        pk_lower[..62].to_string(),
    ] {
        let mut mutated = canonical_json.clone();
        mutated["active_adapters"][0]["signer_pubkey_hex"] = serde_json::Value::String(bad_pk);
        assert!(
            serde_json::from_value::<ModelAttestation>(mutated).is_err(),
            "signer_pubkey_hex não canônico deve falhar na desserialização"
        );
    }

    for bad_sig in [
        sig_lower.to_ascii_uppercase(),
        format!(" {sig_lower}"),
        format!("{sig_lower} "),
        format!("0x{sig_lower}"),
        String::new(),
        sig_lower[..126].to_string(),
    ] {
        let mut mutated = canonical_json.clone();
        mutated["active_adapters"][0]["signature_hex"] = serde_json::Value::String(bad_sig);
        assert!(
            serde_json::from_value::<ModelAttestation>(mutated).is_err(),
            "signature_hex não canônico deve falhar na desserialização"
        );
    }

    // 3. ModelAttestation::digest() usa MODEL_ATTESTATION_DOMAIN_V2 e hasheia bytes brutos (32B / 64B).
    let update_len_prefixed = |hasher: &mut Sha256, bytes: &[u8]| {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        hasher.update(len.to_le_bytes());
        hasher.update(bytes);
    };

    let mut expected_v2 = Sha256::new();
    expected_v2.update(MODEL_ATTESTATION_DOMAIN_V2);
    update_len_prefixed(&mut expected_v2, base_digest.as_bytes());
    expected_v2.update([1u8]);
    expected_v2.update(1u64.to_le_bytes());
    update_len_prefixed(&mut expected_v2, b"lora-strict-v2");
    update_len_prefixed(&mut expected_v2, adapter_digest.as_bytes());
    update_len_prefixed(&mut expected_v2, adapter.signer_pubkey.as_bytes());
    update_len_prefixed(&mut expected_v2, adapter.signature.as_bytes());
    expected_v2.update([0u8]);
    let expected_v2_digest = Digest32::from(<[u8; 32]>::from(expected_v2.finalize()));
    assert_eq!(att.digest(), expected_v2_digest);

    // Garante separação de domínio em relação ao formato legado V1 (strings hexadecimais).
    let mut legacy_v1 = Sha256::new();
    legacy_v1.update(MODEL_ATTESTATION_DOMAIN_V1);
    update_len_prefixed(&mut legacy_v1, base_digest.as_bytes());
    legacy_v1.update([1u8]);
    legacy_v1.update(1u64.to_le_bytes());
    update_len_prefixed(&mut legacy_v1, b"lora-strict-v2");
    update_len_prefixed(&mut legacy_v1, adapter_digest.as_bytes());
    update_len_prefixed(&mut legacy_v1, pk_lower.as_bytes());
    update_len_prefixed(&mut legacy_v1, sig_lower.as_bytes());
    legacy_v1.update([0u8]);
    let legacy_v1_digest = Digest32::from(<[u8; 32]>::from(legacy_v1.finalize()));
    assert_ne!(att.digest(), legacy_v1_digest);
}

#[test]
fn test_mtace_rejects_missing_flops_and_proof_of_training() {
    use arkhe_tee::compute_attestation::{
        verify_model_promotion_receipt, AdversarialVulnerabilityLevel, ComputeAttestationError,
        ComputeAttestationPolicy, ComputeMeteringReceipt, FabConcentrationSnapshot,
        ProofOfTrainingRecord, TrlMaturityEntry, EVENT_WINDOW_CLOSING,
    };

    let model_digest = Digest32::from([0x51u8; 32]);
    let valid_pot = ProofOfTrainingRecord {
        model_digest,
        dataset_digest: Digest32::from([0x52u8; 32]),
        hyperparameters_digest: Digest32::from([0x53u8; 32]),
        declared_training_flops: 10_000_000_000_000_000_000u128,
        hardware_cluster_id: "h100-cluster-br-01".to_string(),
        tee_quote_digest: Some(Digest32::from([0x54u8; 32])),
    };
    let valid_trl = vec![TrlMaturityEntry {
        mechanism_id: "on_chip_metering".to_string(),
        trl_level: 5,
        adversarial_vulnerability: AdversarialVulnerabilityLevel::Medium,
        threat_vector_summary: "risco de desabilitação física de contadores sem selo de enclave"
            .to_string(),
        critical_rd_lag_months: 14,
    }];
    let mut valid_receipt = ComputeMeteringReceipt {
        receipt_id: "mtace-rcpt-0001".to_string(),
        mtace_targets: ("H4".to_string(), "FS".to_string()),
        model_digest,
        flops_consumed: Some(2_500_000_000_000_000u128),
        chip_counter_attestation_digest: Digest32::from([0x55u8; 32]),
        metering_window_start_epoch: 1_800_000_000,
        metering_window_end_epoch: 1_800_003_600,
        proof_of_training: Some(valid_pot.clone()),
        governance_mechanisms: valid_trl,
        report_data: None,
    };
    valid_receipt.report_data = Some(valid_receipt.derive_report_data());

    let policy = ComputeAttestationPolicy::default();

    // 1. Controle positivo: recibo MTACE completo com flops_consumed, proof-of-training e TRL passa.
    let alert_none = verify_model_promotion_receipt(&valid_receipt, &policy, None)
        .expect("recibo MTACE completo deve ser aceito");
    assert!(alert_none.is_none());

    // 2. COMP-G1: recibo MTACE sem flops_consumed (None) deve falhar fechado.
    let mut missing_flops = valid_receipt.clone();
    missing_flops.flops_consumed = None;
    missing_flops.report_data = Some(missing_flops.derive_report_data());
    assert!(
        matches!(
            verify_model_promotion_receipt(&missing_flops, &policy, None),
            Err(ComputeAttestationError::MissingFlopsConsumed)
        ),
        "recibo MTACE sem flops_consumed deve ser rejeitado fail-closed"
    );

    // 3. COMP-G1: recibo MTACE com flops_consumed == 0 deve falhar fechado.
    let mut zero_flops = valid_receipt.clone();
    zero_flops.flops_consumed = Some(0);
    zero_flops.report_data = Some(zero_flops.derive_report_data());
    assert!(
        matches!(
            verify_model_promotion_receipt(&zero_flops, &policy, None),
            Err(ComputeAttestationError::ZeroFlopsConsumed)
        ),
        "recibo MTACE com flops_consumed == 0 deve ser rejeitado fail-closed"
    );

    // 4. COMP-G2: promoção de modelo sem proof-of-training deve falhar fechado.
    let mut missing_pot = valid_receipt.clone();
    missing_pot.proof_of_training = None;
    missing_pot.report_data = Some(missing_pot.derive_report_data());
    assert!(
        matches!(
            verify_model_promotion_receipt(&missing_pot, &policy, None),
            Err(ComputeAttestationError::MissingProofOfTraining)
        ),
        "modelo promovido sem proof-of-training deve ser rejeitado fail-closed"
    );

    // 5. COMP-G2: proof-of-training com dataset_digest nulo ou model_digest divergente falha fechado.
    let mut zero_dataset_pot = valid_receipt.clone();
    zero_dataset_pot
        .proof_of_training
        .as_mut()
        .unwrap()
        .dataset_digest = Digest32::ZERO;
    zero_dataset_pot.report_data = Some(zero_dataset_pot.derive_report_data());
    assert!(matches!(
        verify_model_promotion_receipt(&zero_dataset_pot, &policy, None),
        Err(ComputeAttestationError::ZeroProofOfTrainingDigest {
            field: "dataset_digest"
        })
    ));

    let mut mismatched_pot = valid_receipt.clone();
    mismatched_pot
        .proof_of_training
        .as_mut()
        .unwrap()
        .model_digest = Digest32::from([0x99u8; 32]);
    mismatched_pot.report_data = Some(mismatched_pot.derive_report_data());
    assert!(matches!(
        verify_model_promotion_receipt(&mismatched_pot, &policy, None),
        Err(ComputeAttestationError::ProofOfTrainingModelMismatch { .. })
    ));

    // 6. COMP-G3: taxonomia TRL vazia ou nível fora de 1..=9 falha fechado.
    let mut missing_trl = valid_receipt.clone();
    missing_trl.governance_mechanisms.clear();
    missing_trl.report_data = Some(missing_trl.derive_report_data());
    assert!(matches!(
        verify_model_promotion_receipt(&missing_trl, &policy, None),
        Err(ComputeAttestationError::MissingTrlTaxonomy)
    ));

    let mut invalid_trl = valid_receipt.clone();
    invalid_trl.governance_mechanisms[0].trl_level = 10;
    invalid_trl.report_data = Some(invalid_trl.derive_report_data());
    assert!(matches!(
        verify_model_promotion_receipt(&invalid_trl, &policy, None),
        Err(ComputeAttestationError::InvalidTrlLevel { trl_level: 10, .. })
    ));

    // 7. COMP-G4: P&D crítico atrasado frente à concentração de fabricação dispara WINDOW_CLOSING.
    let lagged_snapshot = FabConcentrationSnapshot {
        top_fab_share_bps: 8_500,
        concentration_threshold_bps: 7_000,
        critical_rd_lag_months: 18,
        max_acceptable_rd_lag_months: 12,
    };
    let alert = verify_model_promotion_receipt(&valid_receipt, &policy, Some(&lagged_snapshot))
        .expect("avaliação válida com snapshot")
        .expect("deve emitir alerta WINDOW_CLOSING quando P&D crítico está atrasado");
    assert_eq!(alert.event_type, EVENT_WINDOW_CLOSING);
    assert_eq!(alert.receipt_id, "mtace-rcpt-0001");
    assert_eq!(alert.top_fab_share_bps, 8_500);
    assert_eq!(alert.max_rd_lag_months, 18);
    assert!(alert
        .lagged_mechanisms
        .contains(&"on_chip_metering".to_string()));

    // 8. COMP-G4: sem atraso acima do limiar não emite alerta.
    let healthy_snapshot = FabConcentrationSnapshot {
        top_fab_share_bps: 8_500,
        concentration_threshold_bps: 7_000,
        critical_rd_lag_months: 6,
        max_acceptable_rd_lag_months: 18,
    };
    let no_alert = verify_model_promotion_receipt(&valid_receipt, &policy, Some(&healthy_snapshot))
        .expect("avaliação saudável");
    assert!(no_alert.is_none());

    // 9. COMP-G4: política com block_on_window_closing == true bloqueia fail-closed
    //    tanto para snapshot atrasado quanto para omissão de fab_snapshot (None).
    let blocking_policy = ComputeAttestationPolicy {
        block_on_window_closing: true,
        ..policy
    };
    assert!(matches!(
        verify_model_promotion_receipt(&valid_receipt, &blocking_policy, Some(&lagged_snapshot)),
        Err(ComputeAttestationError::WindowClosingBlocked { .. })
    ));
    assert!(
        matches!(
            verify_model_promotion_receipt(&valid_receipt, &blocking_policy, None),
            Err(ComputeAttestationError::MissingFabConcentrationSnapshot)
        ),
        "block_on_window_closing=true deve rejeitar fab_snapshot=None fail-closed (COMP-G4)"
    );
    let blocking_healthy =
        verify_model_promotion_receipt(&valid_receipt, &blocking_policy, Some(&healthy_snapshot))
            .expect("block_on_window_closing=true com snapshot saudável explícito deve passar");
    assert!(blocking_healthy.is_none());

    // 10. Sensibilidade do digest: alterar flops_consumed altera o digest canônico.
    let mut different_flops = valid_receipt.clone();
    different_flops.flops_consumed = Some(9_999_999_999_999_999u128);
    assert_ne!(valid_receipt.digest(), different_flops.digest());

    // 11. Rejeição de campos desconhecidos via #[serde(deny_unknown_fields)].
    let mut unknown_json = serde_json::to_value(&valid_receipt).expect("serializa recibo");
    unknown_json
        .as_object_mut()
        .expect("objeto JSON")
        .insert("bypass_metering".to_string(), serde_json::Value::Bool(true));
    assert!(
        serde_json::from_value::<ComputeMeteringReceipt>(unknown_json).is_err(),
        "ComputeMeteringReceipt deve rejeitar campos desconhecidos"
    );
}

#[test]
fn test_mtace_rejects_untrimmed_cluster_and_threat_summary() {
    use arkhe_tee::compute_attestation::{
        verify_model_promotion_receipt, AdversarialVulnerabilityLevel, ComputeAttestationError,
        ComputeAttestationPolicy, ComputeMeteringReceipt, ProofOfTrainingRecord, TrlMaturityEntry,
    };

    let model_digest = Digest32::from([0x61u8; 32]);
    let mut base_receipt = ComputeMeteringReceipt {
        receipt_id: "mtace-trim-0001".to_string(),
        mtace_targets: ("H4".to_string(), "FS".to_string()),
        model_digest,
        flops_consumed: Some(1_000_000_000_000u128),
        chip_counter_attestation_digest: Digest32::from([0x62u8; 32]),
        metering_window_start_epoch: 1_800_000_000,
        metering_window_end_epoch: 1_800_000_600,
        proof_of_training: Some(ProofOfTrainingRecord {
            model_digest,
            dataset_digest: Digest32::from([0x63u8; 32]),
            hyperparameters_digest: Digest32::from([0x64u8; 32]),
            declared_training_flops: 5_000_000_000_000u128,
            hardware_cluster_id: "h100-cluster-br-01".to_string(),
            tee_quote_digest: Some(Digest32::from([0x65u8; 32])),
        }),
        governance_mechanisms: vec![TrlMaturityEntry {
            mechanism_id: "on_chip_metering".to_string(),
            trl_level: 6,
            adversarial_vulnerability: AdversarialVulnerabilityLevel::Medium,
            threat_vector_summary: "risco de adulteração de firmware fora do enclave".to_string(),
            critical_rd_lag_months: 6,
        }],
        report_data: None,
    };
    base_receipt.report_data = Some(base_receipt.derive_report_data());

    let policy = ComputeAttestationPolicy::default();
    verify_model_promotion_receipt(&base_receipt, &policy, None)
        .expect("recibo MTACE com strings sem espaços nas bordas deve ser aceito");

    // 1. Espaços nas bordas em hardware_cluster_id devem falhar fechado (EmptyHardwareClusterId)
    //    e alterar o digest canônico (sem normalização silenciosa por .trim()).
    for untrimmed_cluster in [
        " h100-cluster-br-01",
        "h100-cluster-br-01 ",
        "\th100-cluster-br-01\n",
    ] {
        let mut bad_cluster = base_receipt.clone();
        bad_cluster
            .proof_of_training
            .as_mut()
            .unwrap()
            .hardware_cluster_id = untrimmed_cluster.to_string();
        assert_ne!(
            bad_cluster.digest(),
            base_receipt.digest(),
            "digest não pode normalizar silenciosamente espaços nas bordas de hardware_cluster_id"
        );
        bad_cluster.report_data = Some(bad_cluster.derive_report_data());
        assert!(
            matches!(
                verify_model_promotion_receipt(&bad_cluster, &policy, None),
                Err(ComputeAttestationError::EmptyHardwareClusterId)
            ),
            "hardware_cluster_id com espaços nas bordas ({untrimmed_cluster:?}) deve falhar fechado"
        );
    }

    // 2. Espaços nas bordas em threat_vector_summary devem falhar fechado (EmptyThreatVectorSummary)
    //    e alterar o digest canônico (sem normalização silenciosa por .trim()).
    for untrimmed_summary in [
        " risco de adulteração de firmware fora do enclave",
        "risco de adulteração de firmware fora do enclave ",
        "\trisco de adulteração de firmware fora do enclave\n",
    ] {
        let mut bad_summary = base_receipt.clone();
        bad_summary.governance_mechanisms[0].threat_vector_summary = untrimmed_summary.to_string();
        assert_ne!(
            bad_summary.digest(),
            base_receipt.digest(),
            "digest não pode normalizar silenciosamente espaços nas bordas de threat_vector_summary"
        );
        bad_summary.report_data = Some(bad_summary.derive_report_data());
        assert!(
            matches!(
                verify_model_promotion_receipt(&bad_summary, &policy, None),
                Err(ComputeAttestationError::EmptyThreatVectorSummary { .. })
            ),
            "threat_vector_summary com espaços nas bordas ({untrimmed_summary:?}) deve falhar fechado"
        );
    }
}

#[test]
fn test_collateral_cache_rejects_path_traversal_and_oversized_file() {
    let scratch = Scratch::new("harden-traversal-oversized");
    let cache_dir = scratch.path().join("cache");
    std::fs::create_dir_all(&cache_dir).unwrap();

    // Cria um arquivo fora do diretório de cache que seria alcançável por path traversal.
    let outside = scratch.path().join("collateral-escape.json");
    let valid_entry = CachedCollateral::new(
        collateral_with_tcb_info(TCB_INFO_JSON),
        1_700_000_000_000_000,
        CollateralSource::Pccs {
            url: "https://pccs.phala.network".into(),
        },
    );
    std::fs::write(
        &outside,
        serde_json::to_string_pretty(&valid_entry).unwrap(),
    )
    .unwrap();

    // 1. validate_cache_key e load_by_key devem rejeitar path traversal e chaves inválidas.
    let too_long = "a".repeat(65);
    for invalid_key in [
        "",
        "../collateral-escape",
        "../escape",
        "sub/key",
        "sub\\key",
        "..",
        ".",
        "FMSPC-00906EA10000",
        "key with space",
        too_long.as_str(),
    ] {
        assert!(
            matches!(
                collateral_cache::validate_cache_key(invalid_key),
                Err(TeeError::CacheCorrupt { .. })
            ),
            "validate_cache_key deveria rejeitar {invalid_key:?}"
        );
        assert!(
            matches!(
                collateral_cache::load_by_key(&cache_dir, invalid_key),
                Err(TeeError::CacheCorrupt { .. })
            ),
            "load_by_key deveria rejeitar {invalid_key:?} com CacheCorrupt"
        );
    }

    // 2. fmspc malicioso ou inválido em tcb_info deve cair no fallback determinístico tcbinfo-<blake3[..16]>.
    for bad_fmspc in ["../../escape", "00906EA1", "ZZZZZZZZZZZZ", "00906ea10000/x"] {
        let bad_tcb = format!(
            r#"{{
                "id": "TDX",
                "version": 3,
                "issueDate": "2024-01-01T00:00:00Z",
                "nextUpdate": "2030-01-01T00:00:00Z",
                "fmspc": "{bad_fmspc}",
                "pceId": "0000",
                "tcbType": 0,
                "tcbEvaluationDataNumber": 17,
                "tcbLevels": []
            }}"#
        );
        let entry = CachedCollateral::new(
            collateral_with_tcb_info(&bad_tcb),
            1_700_000_000_000_000,
            CollateralSource::Pccs {
                url: "https://pccs.phala.network".into(),
            },
        );
        let key = entry.cache_key();
        assert!(
            key.starts_with("tcbinfo-") && key.len() == "tcbinfo-".len() + 16,
            "fmspc inválido {bad_fmspc:?} deveria usar fallback tcbinfo-<blake3[..16]>, obtido {key:?}"
        );
        assert!(
            collateral_cache::validate_cache_key(&key).is_ok(),
            "chave de fallback {key:?} deve ser válida"
        );
        let saved = entry.save(&cache_dir).expect("save com fallback seguro");
        assert_eq!(saved.parent(), Some(cache_dir.as_path()));
    }

    // Garante que a escrita atômica não deixou arquivos temporários órfãos.
    for entry in std::fs::read_dir(&cache_dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.contains(".tmp."),
            "arquivo temporário residual encontrado no diretório de cache: {name}"
        );
    }

    // 3. Arquivo excedendo MAX_COLLATERAL_FILE_BYTES deve falhar fechado com CacheCorrupt.
    let oversized_dir = scratch.path().join("oversized");
    std::fs::create_dir_all(&oversized_dir).unwrap();
    let oversized_path = oversized_dir.join("collateral-oversized-entry.json");
    let oversized_payload = vec![b' '; collateral_cache::MAX_COLLATERAL_FILE_BYTES + 1];
    std::fs::write(&oversized_path, oversized_payload).unwrap();

    match collateral_cache::load_by_key(&oversized_dir, "oversized-entry") {
        Err(TeeError::CacheCorrupt { reason, .. }) => {
            assert!(
                reason.contains("exceeds")
                    || reason.contains("maximum")
                    || reason.contains("limite"),
                "motivo inesperado para arquivo acima do limite: {reason}"
            );
        }
        other => {
            panic!("esperava CacheCorrupt para arquivo oversized em load_by_key, obtido {other:?}")
        }
    }

    match collateral_cache::load_newest(&oversized_dir) {
        Err(TeeError::CacheCorrupt { reason, .. }) => {
            assert!(
                reason.contains("exceeds")
                    || reason.contains("maximum")
                    || reason.contains("limite"),
                "motivo inesperado para arquivo acima do limite em load_newest: {reason}"
            );
        }
        other => {
            panic!("esperava CacheCorrupt para arquivo oversized em load_newest, obtido {other:?}")
        }
    }
}

#[test]
fn test_cached_collateral_and_provenance_binding_reject_unknown_fields() {
    // 1. CachedCollateral deve rejeitar campos desconhecidos via #[serde(deny_unknown_fields)].
    let entry = CachedCollateral::new(
        collateral_with_tcb_info(TCB_INFO_JSON),
        1_700_000_000_123_456,
        CollateralSource::Pccs {
            url: "https://pccs.phala.network".into(),
        },
    );
    let mut entry_json = serde_json::to_value(&entry).expect("serializa CachedCollateral");
    assert!(
        serde_json::from_value::<CachedCollateral>(entry_json.clone()).is_ok(),
        "CachedCollateral válido deve desserializar normalmente"
    );
    entry_json
        .as_object_mut()
        .expect("objeto JSON")
        .insert("injected_field".to_string(), serde_json::Value::Bool(true));
    assert!(
        serde_json::from_value::<CachedCollateral>(entry_json).is_err(),
        "CachedCollateral deve rejeitar campos desconhecidos"
    );

    // 2. ProvenanceBinding deve rejeitar campos desconhecidos via #[serde(deny_unknown_fields)].
    let binding = ProvenanceBinding::new(
        "gdid:arkhe:f01-strict-schema",
        ProvenanceBinding::hash_binary(b"agent-binary-v1"),
        4,
        Digest48::from([0xaa; 48]),
        [
            Digest48::from([0x01; 48]),
            Digest48::from([0x02; 48]),
            Digest48::from([0x03; 48]),
            Digest48::from([0x04; 48]),
        ],
        ReportData64::from([0x55; 64]),
        1_700_000_000_000_000,
    )
    .expect("constroi ProvenanceBinding");
    let mut binding_json = serde_json::to_value(&binding).expect("serializa ProvenanceBinding");
    assert!(
        serde_json::from_value::<ProvenanceBinding>(binding_json.clone()).is_ok(),
        "ProvenanceBinding válido deve desserializar normalmente"
    );
    binding_json
        .as_object_mut()
        .expect("objeto JSON")
        .insert("bypass_binding".to_string(), serde_json::Value::Bool(true));
    let injected_str = serde_json::to_string(&binding_json).expect("serializa JSON adulterado");
    assert!(
        ProvenanceBinding::from_json(&injected_str).is_err(),
        "ProvenanceBinding::from_json deve rejeitar campos desconhecidos"
    );
}

#[test]
fn tdx_metadata_rtmr_and_verification_types_reject_unknown_fields() {
    use arkhe_tee::quote_meta::TdxQuoteMetadata;
    use arkhe_tee::rtmr::{RtmrBackend, RtmrExtension};
    use arkhe_tee::verifier::{CollateralDecision, QuoteVerification};

    // 1. TdxQuoteMetadata deve aceitar JSON válido e rejeitar campos desconhecidos.
    let quote_meta = parse_tdx_quote(&td10_quote(
        [[0x01u8; 48], [0x02u8; 48], [0x03u8; 48], [0x04u8; 48]],
        [0xaau8; 48],
        derive_report_data(b"strict-serde-meta"),
    ))
    .expect("parse_tdx_quote");
    let mut meta_json = serde_json::to_value(&quote_meta).expect("serializa TdxQuoteMetadata");
    assert!(
        serde_json::from_value::<TdxQuoteMetadata>(meta_json.clone()).is_ok(),
        "TdxQuoteMetadata válido deve desserializar normalmente"
    );
    meta_json
        .as_object_mut()
        .expect("objeto JSON")
        .insert("injected_field".to_string(), serde_json::Value::Bool(true));
    assert!(
        serde_json::from_value::<TdxQuoteMetadata>(meta_json).is_err(),
        "TdxQuoteMetadata deve rejeitar campos desconhecidos"
    );

    // 2. RtmrExtension deve aceitar JSON válido e rejeitar campos desconhecidos.
    let rtmr_ext = RtmrExtension {
        index: 2,
        backend: RtmrBackend::SysfsTsm,
        submitted: Digest48::from([0x11u8; 48]),
        expected: Some(Digest48::from([0x22u8; 48])),
        observed: Some(Digest48::from([0x22u8; 48])),
        matches_expected: Some(true),
    };
    let mut rtmr_json = serde_json::to_value(&rtmr_ext).expect("serializa RtmrExtension");
    assert!(
        serde_json::from_value::<RtmrExtension>(rtmr_json.clone()).is_ok(),
        "RtmrExtension válido deve desserializar normalmente"
    );
    rtmr_json
        .as_object_mut()
        .expect("objeto JSON")
        .insert("injected_field".to_string(), serde_json::Value::Bool(true));
    assert!(
        serde_json::from_value::<RtmrExtension>(rtmr_json).is_err(),
        "RtmrExtension deve rejeitar campos desconhecidos"
    );

    // 3. CollateralDecision deve aceitar JSON válido e rejeitar campos desconhecidos.
    let now = 1_700_000_000_000_000u64;
    let cached = CachedCollateral::new(
        collateral_with_tcb_info(TCB_INFO_JSON),
        now,
        CollateralSource::Pccs {
            url: "https://pccs.phala.network".into(),
        },
    );
    let decision = select_collateral(Ok(cached), None, TTL, now).expect("select_collateral");
    let mut decision_json = serde_json::to_value(&decision).expect("serializa CollateralDecision");
    assert!(
        serde_json::from_value::<CollateralDecision>(decision_json.clone()).is_ok(),
        "CollateralDecision válido deve desserializar normalmente"
    );
    decision_json
        .as_object_mut()
        .expect("objeto JSON")
        .insert("injected_field".to_string(), serde_json::Value::Bool(true));
    assert!(
        serde_json::from_value::<CollateralDecision>(decision_json).is_err(),
        "CollateralDecision deve rejeitar campos desconhecidos"
    );

    // 4. QuoteVerification deve aceitar JSON válido e rejeitar campos desconhecidos.
    let verification = QuoteVerification {
        valid: true,
        report_data: ReportData64::from(derive_report_data(b"strict-serde-verify")),
        tcb_status: "UpToDate".to_string(),
        advisory_ids: vec!["INTEL-SA-00001".to_string()],
        qe_status: "UpToDate".to_string(),
        platform_status: "UpToDate".to_string(),
        quote_version: 4,
        report_kind: TdReportKind::Td10,
        collateral_source: CollateralSource::Pccs {
            url: "https://pccs.phala.network".into(),
        },
        collateral_age: Duration::from_secs(5),
        collateral_validity: CollateralValidity::Fresh,
        degraded: false,
        verified_at_unix_us: now,
    };
    let mut verification_json =
        serde_json::to_value(&verification).expect("serializa QuoteVerification");
    assert!(
        serde_json::from_value::<QuoteVerification>(verification_json.clone()).is_ok(),
        "QuoteVerification válido deve desserializar normalmente"
    );
    verification_json
        .as_object_mut()
        .expect("objeto JSON")
        .insert("injected_field".to_string(), serde_json::Value::Bool(true));
    assert!(
        serde_json::from_value::<QuoteVerification>(verification_json).is_err(),
        "QuoteVerification deve rejeitar campos desconhecidos"
    );
}
