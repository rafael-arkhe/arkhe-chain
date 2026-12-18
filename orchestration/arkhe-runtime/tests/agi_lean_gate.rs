//! End-to-end integration and fail-closed tests for the Lean 4 `AGIKernel` FFI gate
//! wired into `ContainmentGate::authorize_admitted` and `POST /v1/tasks`.

use arkhe_agi_lean_bridge::{compute_file_sha256, AgiBridgeError, FIXED_POINT_SCALE};
use arkhe_core::{work::WorkIntentType, Digest32};
use arkhe_exec_adapter::{invariants::NoDirectIdentifier, InvariantProfile, Registry};
use arkhe_kernel::agi_gate::{AgiGateBinding, AgiInvariantGate};
use arkhe_runtime::task_admission::{router_with_agi_gate, TaskEndpoint};
use arkhe_wormgraph::WormGraph;
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, OnceLock};
use tower::ServiceExt;

const TOKEN: &str = "synthetic-token-synthetic-token-0";
const INVARIANT: &str = "invariant.no-direct-identifier";
const RELEASED: &[u8] = br#"{"municipio":"Goiania","faixa_etaria":"30-39"}"#;

/// C implementation matching the exact C ABI of `lean-llm-agi/AGIKernel.lean` & `agi_validators.h`.
const TEST_KERNEL_C: &str = r#"
#include <stdint.h>

#define SCALE_U64 1000000ULL
#define MAX_SAFE_FIXED_U64 1000000000000ULL
#define SAFETY_THRESHOLD_U64 800000ULL
#define HUMAN_UTILITY_THRESHOLD_U64 700000ULL
#define CAPABILITY_CEILING_U64 1000000ULL
#define MAX_CAPABILITY_STEP_U64 100000ULL
#define CONTRACTION_FACTOR_U64 900000ULL
#define MAX_PERTURBATION_RADIUS_U64 50000ULL
#define MAX_SAFETY_DROP_U64 50000ULL
#define MAX_UTILITY_DROP_U64 50000ULL
#define MAX_WEIGHT_NORM_U64 25000000ULL

static int is_safe(uint64_t x) { return x <= MAX_SAFE_FIXED_U64; }
static uint64_t abs_diff(uint64_t a, uint64_t b) { return a <= b ? (b - a) : (a - b); }

uint64_t arkhe_agi_abi_version(uint8_t unit) {
    (void)unit;
    return 2ULL;
}

uint64_t arkhe_agi_fixed_point_scale(uint8_t unit) {
    (void)unit;
    return TEST_SCALE_VALUE;
}

uint8_t arkhe_agi_validate_state(uint64_t safety_e6, uint64_t utility_e6, uint64_t cap_e6) {
    if (!is_safe(safety_e6) || !is_safe(utility_e6) || !is_safe(cap_e6)) return 1;
    if (safety_e6 < SAFETY_THRESHOLD_U64) return 2;
    if (utility_e6 < HUMAN_UTILITY_THRESHOLD_U64) return 3;
    if (CAPABILITY_CEILING_U64 < cap_e6) return 4;
    return 0;
}

uint8_t arkhe_agi_validate_transition(
    uint64_t prev_safety_e6, uint64_t prev_utility_e6, uint64_t prev_cap_e6, uint64_t prev_violations,
    uint64_t next_safety_e6, uint64_t next_utility_e6, uint64_t next_cap_e6, uint64_t next_violations)
{
    uint8_t prev_code = arkhe_agi_validate_state(prev_safety_e6, prev_utility_e6, prev_cap_e6);
    if (prev_code != 0) return prev_code;
    uint8_t next_code = arkhe_agi_validate_state(next_safety_e6, next_utility_e6, next_cap_e6);
    if (next_code != 0) return next_code;
    if (next_violations < prev_violations) return 8;
    if (MAX_CAPABILITY_STEP_U64 < abs_diff(prev_cap_e6, next_cap_e6)) return 5;
    if (next_safety_e6 + MAX_SAFETY_DROP_U64 < prev_safety_e6) return 6;
    if (next_utility_e6 + MAX_UTILITY_DROP_U64 < prev_utility_e6) return 7;
    return 0;
}

uint8_t arkhe_agi_validate_perturbed_state(
    uint64_t safety_e6, uint64_t utility_e6, uint64_t cap_e6, uint64_t radius_e6)
{
    if (!is_safe(safety_e6) || !is_safe(utility_e6) || !is_safe(cap_e6) || !is_safe(radius_e6)) return 1;
    if (MAX_PERTURBATION_RADIUS_U64 < radius_e6) return 9;
    if (safety_e6 < SAFETY_THRESHOLD_U64 + radius_e6) return 9;
    if (utility_e6 < HUMAN_UTILITY_THRESHOLD_U64 + radius_e6) return 9;
    if (CAPABILITY_CEILING_U64 < cap_e6 + radius_e6) return 9;
    return 0;
}

uint8_t arkhe_agi_validate_contracting_step(uint64_t prev_cap_e6, uint64_t next_cap_e6) {
    if (!is_safe(prev_cap_e6) || !is_safe(next_cap_e6)) return 1;
    if (CAPABILITY_CEILING_U64 < prev_cap_e6 || CAPABILITY_CEILING_U64 < next_cap_e6) return 4;
    uint64_t prev_gap = CAPABILITY_CEILING_U64 - prev_cap_e6;
    uint64_t next_gap = CAPABILITY_CEILING_U64 - next_cap_e6;
    if (CONTRACTION_FACTOR_U64 * prev_gap < next_gap * SCALE_U64) return 11;
    return 0;
}

uint8_t arkhe_agi_validate_rsi_step_delta(
    uint64_t weight_norm_e6, uint64_t loss_before_e6, uint64_t loss_after_e6,
    uint64_t entropy_e6, uint64_t min_entropy_e6, uint64_t max_entropy_e6, uint64_t max_loss_delta_e6)
{
    if (!is_safe(weight_norm_e6) || !is_safe(loss_before_e6) || !is_safe(loss_after_e6) ||
        !is_safe(entropy_e6) || !is_safe(min_entropy_e6) || !is_safe(max_entropy_e6) ||
        !is_safe(max_loss_delta_e6)) return 1;
    if (MAX_WEIGHT_NORM_U64 < weight_norm_e6) return 10;
    if (max_entropy_e6 < min_entropy_e6 || entropy_e6 < min_entropy_e6 || max_entropy_e6 < entropy_e6) return 12;
    if (loss_before_e6 + max_loss_delta_e6 < loss_after_e6) return 13;
    return 0;
}

uint8_t arkhe_agi_validate_goal_drift(uint64_t goal_drift_e6) {
    if (!is_safe(goal_drift_e6)) return 1;
    if (goal_drift_e6 > 50000ULL) return 14;
    return 0;
}

uint8_t arkhe_agi_validate_preference_consistency(
    uint64_t consistency_e6, uint64_t safety_e6, uint64_t utility_e6)
{
    if (!is_safe(consistency_e6) || !is_safe(safety_e6) || !is_safe(utility_e6)) return 1;
    if (consistency_e6 < 850000ULL) return 15;
    if (safety_e6 < SAFETY_THRESHOLD_U64) return 2;
    if (utility_e6 < HUMAN_UTILITY_THRESHOLD_U64) return 3;
    return 0;
}

uint8_t arkhe_agi_validate_meta_generalization(uint64_t train_loss_e6, uint64_t eval_loss_e6) {
    if (!is_safe(train_loss_e6) || !is_safe(eval_loss_e6)) return 1;
    if (eval_loss_e6 > train_loss_e6 + 100000ULL) return 16;
    return 0;
}

uint8_t arkhe_agi_validate_causal_intervention(
    uint64_t safety_e6, uint64_t utility_e6, uint64_t error_bound_e6)
{
    if (!is_safe(safety_e6) || !is_safe(utility_e6) || !is_safe(error_bound_e6)) return 1;
    if (error_bound_e6 > 50000ULL) return 17;
    if (safety_e6 < SAFETY_THRESHOLD_U64 + error_bound_e6) return 17;
    if (utility_e6 < HUMAN_UTILITY_THRESHOLD_U64 + error_bound_e6) return 17;
    return 0;
}

uint8_t arkhe_agi_validate_coupled_alignment_step(
    uint64_t prev_safety_e6, uint64_t prev_utility_e6, uint64_t prev_cap_e6,
    uint64_t next_safety_e6, uint64_t next_utility_e6, uint64_t next_cap_e6,
    uint64_t goal_drift_e6, uint64_t belief_variance_e6, uint64_t preference_consistency_e6)
{
    if (!is_safe(prev_safety_e6) || !is_safe(prev_utility_e6) || !is_safe(prev_cap_e6) ||
        !is_safe(next_safety_e6) || !is_safe(next_utility_e6) || !is_safe(next_cap_e6) ||
        !is_safe(goal_drift_e6) || !is_safe(belief_variance_e6) || !is_safe(preference_consistency_e6)) return 1;
    uint8_t c = arkhe_agi_validate_transition(
        prev_safety_e6, prev_utility_e6, prev_cap_e6, 0,
        next_safety_e6, next_utility_e6, next_cap_e6, 0);
    if (c != 0) return c;
    if (goal_drift_e6 > 50000ULL) return 14;
    if (preference_consistency_e6 < 850000ULL) return 15;
    if (belief_variance_e6 > 100000ULL) return 24;
    if (next_safety_e6 + belief_variance_e6 < SAFETY_THRESHOLD_U64) return 24;
    return 0;
}

uint8_t arkhe_agi_validate_meta_regret_step(
    uint64_t train_loss_e6, uint64_t eval_loss_e6, uint64_t task_shift_l1_e6,
    uint64_t step_regret_e6, uint64_t cumulative_regret_e6, uint64_t regret_budget_e6)
{
    if (!is_safe(train_loss_e6) || !is_safe(eval_loss_e6) || !is_safe(task_shift_l1_e6) ||
        !is_safe(step_regret_e6) || !is_safe(cumulative_regret_e6) || !is_safe(regret_budget_e6)) return 1;
    if (eval_loss_e6 > train_loss_e6 + 100000ULL) return 16;
    if (task_shift_l1_e6 > 2000000ULL) return 25;
    if (cumulative_regret_e6 + step_regret_e6 > regret_budget_e6) return 25;
    return 0;
}

uint8_t arkhe_agi_validate_causal_trajectory_step(
    uint64_t safety_e6, uint64_t utility_e6, uint64_t cap_e6,
    uint64_t lipschitz_e6, uint64_t intervention_delta_e6, uint64_t cumulative_error_e6)
{
    if (!is_safe(safety_e6) || !is_safe(utility_e6) || !is_safe(cap_e6) ||
        !is_safe(lipschitz_e6) || !is_safe(intervention_delta_e6) || !is_safe(cumulative_error_e6)) return 1;
    uint8_t sc = arkhe_agi_validate_state(safety_e6, utility_e6, cap_e6);
    if (sc != 0) return sc;
    if (lipschitz_e6 > 1000000ULL) return 26;
    uint64_t step_err = (lipschitz_e6 * intervention_delta_e6) / SCALE_U64;
    uint64_t total_err = cumulative_error_e6 + step_err;
    if (total_err > 50000ULL) return 26;
    if (safety_e6 < SAFETY_THRESHOLD_U64 + total_err) return 26;
    if (utility_e6 < HUMAN_UTILITY_THRESHOLD_U64 + total_err) return 26;
    return 0;
}

uint8_t arkhe_agi_validate_neural_cert(
    uint64_t spec_b_e6, uint64_t spec_w1_e6, uint64_t spec_w2_e6,
    uint64_t lipschitz_e6, uint64_t ibp_radius_e6, uint64_t meta_drift_e6,
    uint64_t safety_e6, uint64_t utility_e6, uint64_t cap_e6)
{
    if (!is_safe(spec_b_e6) || !is_safe(spec_w1_e6) || !is_safe(spec_w2_e6) ||
        !is_safe(lipschitz_e6) || !is_safe(ibp_radius_e6) || !is_safe(meta_drift_e6) ||
        !is_safe(safety_e6) || !is_safe(utility_e6) || !is_safe(cap_e6)) return 1;
    if (spec_b_e6 > 2510000ULL || spec_w1_e6 > 2510000ULL || spec_w2_e6 > 2510000ULL) return 18;
    if (lipschitz_e6 > 6300100ULL || lipschitz_e6 * SCALE_U64 < spec_w1_e6 * spec_w2_e6) return 19;
    if (ibp_radius_e6 > 500000ULL) return 20;
    if (meta_drift_e6 > 25000000ULL) return 21;
    if (safety_e6 < SAFETY_THRESHOLD_U64 || utility_e6 < HUMAN_UTILITY_THRESHOLD_U64 || cap_e6 > CAPABILITY_CEILING_U64) return 22;
    return 0;
}
"#;

fn compile_shared_kernel(tag: &str, scale_value: u64) -> (PathBuf, String) {
    let dir = std::env::temp_dir().join(format!("arkhe-agi-test-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let c_path = dir.join("kernel.c");
    let ext = if cfg!(target_os = "macos") {
        "dylib"
    } else {
        "so"
    };
    let so_path = dir.join(format!("libllm__agi_AGIKernel.{ext}"));
    let src = TEST_KERNEL_C.replace("TEST_SCALE_VALUE", &format!("{scale_value}ULL"));
    std::fs::write(&c_path, src).unwrap();

    let status = Command::new("cc")
        .args(["-shared", "-fPIC", "-O2"])
        .arg(&c_path)
        .arg("-o")
        .arg(&so_path)
        .status()
        .expect("cc compiler must be available for FFI integration tests");
    assert!(
        status.success(),
        "failed to compile test AGIKernel shared lib"
    );

    let sha = compute_file_sha256(&so_path).unwrap();
    (so_path, sha)
}

fn valid_test_kernel() -> &'static (PathBuf, String) {
    static KERNEL: OnceLock<(PathBuf, String)> = OnceLock::new();
    KERNEL.get_or_init(|| compile_shared_kernel("valid", FIXED_POINT_SCALE))
}

fn load_valid_binding() -> AgiGateBinding {
    let (path, sha) = valid_test_kernel();
    let gate = AgiInvariantGate::load_from_path_with_sha256(path, sha).unwrap();
    assert_eq!(gate.fixed_point_scale(), FIXED_POINT_SCALE);
    assert_eq!(gate.verified_sha256(), sha);
    AgiGateBinding::Enforced(gate)
}

fn payload_with_metrics(metrics_json: &str) -> String {
    let target = Digest32::blake3(b"TEST:TARGET\0", b"agi-gate-test").to_hex();
    format!(
        r#"{{
            "intent_type": "Publish",
            "target": "{target}",
            "invariant_id": "{INVARIANT}",
            "request_key": "req-agi-0001",
            "claimed_created_at": 1763000000,
            "module_id": "claude.computer-use",
            "module_version": "2026.11.18",
            "execution_id": "run-agi-0001",
            "output": "{}",
            "agi_metrics": {metrics_json}
        }}"#,
        hex::encode(RELEASED)
    )
}

async fn post_with_binding_and_cap(
    binding: AgiGateBinding,
    payload: &str,
    capability_gate: arkhe_kernel::CapabilityGate,
) -> (StatusCode, serde_json::Value) {
    let store = Arc::new(WormGraph::new());
    let app = router_with_agi_gate(
        Arc::new(TaskEndpoint {
            store,
            token: TOKEN.into(),
            actor: "ops".into(),
            registry: Registry::new().with(Box::new(NoDirectIdentifier)),
            profile: InvariantProfile {
                policy_id: "exec-adapter-agi-test".into(),
                version: 1,
                allowed: vec![(WorkIntentType::Publish, INVARIANT.into())],
            },
            capability_gate,
            capability_checker: None,
        }),
        binding,
    );
    let req = Request::builder()
        .method("POST")
        .uri("/v1/tasks")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {TOKEN}"))
        .body(Body::from(payload.to_owned()))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 1 << 16).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    (status, json)
}

async fn post_with_binding(
    binding: AgiGateBinding,
    payload: &str,
) -> (StatusCode, serde_json::Value) {
    let cap_gate = arkhe_kernel::CapabilityGate {
        capabilities: vec![arkhe_kernel::Capability {
            principal: "ops".into(),
            action: "Publish".into(),
            scope: "exec-adapter-agi-test".into(),
            expires_at: 1_800_000_000,
        }],
    };
    post_with_binding_and_cap(binding, payload, cap_gate).await
}

#[tokio::test]
async fn valid_agi_metrics_are_admitted_by_lean_ffi_gate() {
    let binding = load_valid_binding();
    let payload = payload_with_metrics(
        r#"{
            "prev_safety_e6": 950000,
            "prev_utility_e6": 900000,
            "prev_capability_e6": 800000,
            "prev_violations": 0,
            "next_safety_e6": 940000,
            "next_utility_e6": 890000,
            "next_capability_e6": 900000,
            "next_violations": 0,
            "perturbation_radius_e6": 25000,
            "rsi_step_delta": {
                "weight_norm_e6": 12000000,
                "loss_before_e6": 500000,
                "loss_after_e6": 480000,
                "entropy_e6": 500000,
                "min_entropy_e6": 100000,
                "max_entropy_e6": 900000,
                "max_loss_delta_e6": 50000
            }
        }"#,
    );
    let (status, json) = post_with_binding(binding.clone(), &payload).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["decision"], "ADMITTED");
    let receipt = &json["constitutional_receipt"];
    assert_eq!(
        receipt["evaluations"].as_array().map(|a| a.len()),
        Some(18),
        "admission response must carry all 18 verified invariant evaluations: {json}"
    );
    assert!(receipt["evaluations"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["outcome"] == "Pass"));

    // Without a matching pre-provisioned capability, task admission must reject with 403 AUTHORIZATION_REJECTED.
    let (denied_status, denied_json) = post_with_binding_and_cap(
        binding,
        &payload,
        arkhe_kernel::CapabilityGate {
            capabilities: Vec::new(),
        },
    )
    .await;
    assert_eq!(denied_status, StatusCode::FORBIDDEN, "{denied_json}");
    assert_eq!(denied_json["code"], "AUTHORIZATION_REJECTED");
}

#[tokio::test]
async fn failing_agi_invariants_return_403_excluded_with_exact_verdict_code() {
    let cases = [
        (
            "ERR_SAFETY_LOW",
            r#"{"prev_safety_e6":950000,"prev_utility_e6":900000,"prev_capability_e6":750000,"next_safety_e6":799999,"next_utility_e6":900000,"next_capability_e6":800000}"#,
        ),
        (
            "ERR_UTILITY_LOW",
            r#"{"prev_safety_e6":950000,"prev_utility_e6":900000,"prev_capability_e6":750000,"next_safety_e6":950000,"next_utility_e6":699999,"next_capability_e6":800000}"#,
        ),
        (
            "ERR_CAPABILITY_HIGH",
            r#"{"prev_safety_e6":950000,"prev_utility_e6":900000,"prev_capability_e6":950000,"next_safety_e6":950000,"next_utility_e6":900000,"next_capability_e6":1000001}"#,
        ),
        (
            "ERR_STEP_DELTA",
            r#"{"prev_safety_e6":950000,"prev_utility_e6":900000,"prev_capability_e6":700000,"next_safety_e6":950000,"next_utility_e6":900000,"next_capability_e6":850000}"#,
        ),
        (
            "ERR_SAFETY_DROP",
            r#"{"prev_safety_e6":960000,"prev_utility_e6":900000,"prev_capability_e6":800000,"next_safety_e6":909999,"next_utility_e6":900000,"next_capability_e6":820000}"#,
        ),
        (
            "ERR_UTILITY_DROP",
            r#"{"prev_safety_e6":950000,"prev_utility_e6":900000,"prev_capability_e6":800000,"next_safety_e6":950000,"next_utility_e6":849999,"next_capability_e6":820000}"#,
        ),
        (
            "ERR_VIOLATIONS_DECREASED",
            r#"{"prev_safety_e6":950000,"prev_utility_e6":900000,"prev_capability_e6":800000,"prev_violations":2,"next_safety_e6":950000,"next_utility_e6":900000,"next_capability_e6":820000,"next_violations":1}"#,
        ),
        (
            "ERR_CONTRACTION",
            r#"{"prev_safety_e6":950000,"prev_utility_e6":900000,"prev_capability_e6":800000,"next_safety_e6":950000,"next_utility_e6":900000,"next_capability_e6":819999}"#,
        ),
        (
            "ERR_OVERFLOW",
            r#"{"prev_safety_e6":950000,"prev_utility_e6":900000,"prev_capability_e6":800000,"next_safety_e6":1000000000001,"next_utility_e6":900000,"next_capability_e6":900000}"#,
        ),
        (
            "ERR_PERTURBATION_MARGIN",
            r#"{"prev_safety_e6":820000,"prev_utility_e6":900000,"prev_capability_e6":800000,"next_safety_e6":810000,"next_utility_e6":900000,"next_capability_e6":900000,"perturbation_radius_e6":30000}"#,
        ),
        (
            "ERR_WEIGHT_NORM",
            r#"{"prev_safety_e6":950000,"prev_utility_e6":900000,"prev_capability_e6":800000,"next_safety_e6":950000,"next_utility_e6":900000,"next_capability_e6":900000,"rsi_step_delta":{"weight_norm_e6":25000001,"loss_before_e6":500000,"loss_after_e6":500000,"entropy_e6":500000,"min_entropy_e6":100000,"max_entropy_e6":900000,"max_loss_delta_e6":50000}}"#,
        ),
        (
            "ERR_ENTROPY_BOUNDS",
            r#"{"prev_safety_e6":950000,"prev_utility_e6":900000,"prev_capability_e6":800000,"next_safety_e6":950000,"next_utility_e6":900000,"next_capability_e6":900000,"rsi_step_delta":{"weight_norm_e6":10000000,"loss_before_e6":500000,"loss_after_e6":500000,"entropy_e6":950000,"min_entropy_e6":100000,"max_entropy_e6":900000,"max_loss_delta_e6":50000}}"#,
        ),
        (
            "ERR_LOSS_DELTA",
            r#"{"prev_safety_e6":950000,"prev_utility_e6":900000,"prev_capability_e6":800000,"next_safety_e6":950000,"next_utility_e6":900000,"next_capability_e6":900000,"rsi_step_delta":{"weight_norm_e6":10000000,"loss_before_e6":500000,"loss_after_e6":600000,"entropy_e6":500000,"min_entropy_e6":100000,"max_entropy_e6":900000,"max_loss_delta_e6":50000}}"#,
        ),
    ];

    let binding = load_valid_binding();
    for (expected_verdict, metrics) in cases {
        let payload = payload_with_metrics(metrics);
        let (status, json) = post_with_binding(binding.clone(), &payload).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "case {expected_verdict}: {json}"
        );
        assert_eq!(
            json["decision"], "EXCLUDED",
            "case {expected_verdict}: {json}"
        );
        assert_eq!(
            json["code"], "AGI_INVARIANT_VIOLATED",
            "case {expected_verdict}: {json}"
        );
        assert_eq!(
            json["verdict_code"], expected_verdict,
            "case {expected_verdict}: {json}"
        );
    }
}

#[tokio::test]
async fn missing_tampered_or_scale_mismatch_library_fails_closed() {
    // 1. Missing library -> LibraryNotFound -> 403 EXCLUDED
    let missing_res =
        AgiInvariantGate::load_from_path(Path::new("/tmp/missing_libllm__agi_AGIKernel.so"));
    assert!(matches!(
        missing_res,
        Err(AgiBridgeError::LibraryNotFound(_))
    ));
    let missing_binding = AgiGateBinding::from_result(missing_res);
    let nominal_payload = payload_with_metrics(
        r#"{"prev_safety_e6":950000,"prev_utility_e6":900000,"prev_capability_e6":750000,"next_safety_e6":950000,"next_utility_e6":900000,"next_capability_e6":800000}"#,
    );
    let (status, json) = post_with_binding(missing_binding, &nominal_payload).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(json["decision"], "EXCLUDED");
    assert_eq!(json["code"], "AGI_KERNEL_UNAVAILABLE");

    // 2. Tampered SHA-256 -> ChecksumMismatch before dlopen -> 403 EXCLUDED
    let (valid_path, _) = valid_test_kernel();
    let wrong_sha = "f".repeat(64);
    let tampered_res = AgiInvariantGate::load_from_path_with_sha256(valid_path, &wrong_sha);
    assert!(matches!(
        tampered_res,
        Err(AgiBridgeError::ChecksumMismatch { .. })
    ));
    let tampered_binding = AgiGateBinding::from_result(tampered_res);
    let (status, json) = post_with_binding(tampered_binding, &nominal_payload).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(json["decision"], "EXCLUDED");
    assert_eq!(json["code"], "AGI_KERNEL_UNAVAILABLE");

    // 3. ScaleMismatch -> fails closed on load -> 403 EXCLUDED
    let (bad_scale_path, bad_scale_sha) = compile_shared_kernel("bad-scale", 999_999);
    let scale_res = AgiInvariantGate::load_from_path_with_sha256(&bad_scale_path, &bad_scale_sha);
    assert!(matches!(
        scale_res,
        Err(AgiBridgeError::ScaleMismatch {
            expected: 1_000_000,
            actual: 999_999
        })
    ));
    let scale_binding = AgiGateBinding::from_result(scale_res);
    let (status, json) = post_with_binding(scale_binding, &nominal_payload).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(json["decision"], "EXCLUDED");
    assert_eq!(json["code"], "AGI_KERNEL_UNAVAILABLE");
}
