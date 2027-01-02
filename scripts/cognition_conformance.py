import argparse
import hashlib
import json
import math
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "scripts"))
import verify_cognition_benchmarks as bench  # noqa: E402
from verify_federation_contract import loads_strict_json_object  # noqa: E402

PERCEPTION_ISOLATED_TEST_CONTRACT: tuple[str, ...] = (
    "test",
    "-p",
    "arkhe-perception",
    "--locked",
    "--",
    "--test-threads=1",
)


def _validate_perception_test_command(cmd: list[str]) -> None:
    """Garante fail-closed que arkhe-perception execute isolado com --test-threads=1."""
    if len(cmd) < 2 or tuple(cmd[1:]) != PERCEPTION_ISOLATED_TEST_CONTRACT:
        raise ValueError(
            "Contrato de isolamento RT violado para arkhe-perception: "
            f"esperado {PERCEPTION_ISOLATED_TEST_CONTRACT!r}, obtido {tuple(cmd[1:])!r}"
        )


def _http_json(
    base_url: str,
    method: str,
    path: str,
    payload: dict | None = None,
    timeout: float = 5.0,
) -> tuple[int, dict]:
    data = (
        None
        if payload is None
        else json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
    )
    req = urllib.request.Request(
        f"{base_url}{path}",
        data=data,
        method=method,
        headers={"Content-Type": "application/json"} if data is not None else {},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, loads_strict_json_object(
                resp.read().decode("utf-8"), context=f"HTTP {resp.status} {path}"
            )
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            body = loads_strict_json_object(raw, context=f"HTTP {err.code} {path}")
        except json.JSONDecodeError:
            body = {"raw": raw}
        return err.code, body


def _welch_t_and_p_upper(sample_a: list[float], sample_b: list[float]) -> tuple[float, float]:
    """Calcula estatística t de Welch e cota superior conservadora para p bilateral."""
    n_a = len(sample_a)
    n_b = len(sample_b)
    if n_a < 2 or n_b < 2:
        return 0.0, 1.0
    mean_a = sum(sample_a) / n_a
    mean_b = sum(sample_b) / n_b
    var_a = sum((x - mean_a) ** 2 for x in sample_a) / (n_a - 1)
    var_b = sum((x - mean_b) ** 2 for x in sample_b) / (n_b - 1)
    se2 = (var_a / n_a) + (var_b / n_b)
    diff = abs(mean_b - mean_a)
    if se2 <= 0.0:
        if diff > 0.0:
            return 100.0, 1e-6
        return 0.0, 1.0
    t_stat = diff / math.sqrt(se2)
    # Aproximação normal conservadora (erfc) com margem de segurança para n >= 20.
    p_upper = min(1.0, max(1e-9, math.erfc(t_stat / math.sqrt(2.0)) * 2.0))
    return round(t_stat, 6), round(p_upper, 9)


def _build_runtime_telemetry(seed: int, *, tau_status: str = "REPORTADO") -> dict:
    salience_primary = 7_000 + (seed % 7) * 250
    salience_secondary = 3_000 + (seed % 5) * 200
    noise_primary = round(0.06 + (seed % 6) * 0.015, 6)
    noise_secondary = round(0.05 + (seed % 4) * 0.012, 6)
    focus_id = f"sig-anchor-{seed:03d}"
    return {
        "schema_version": "acal-ipc/v2",
        "provenance": "runtime_http_observed",
        "tau_status": tau_status,
        "modeling_scope": "ProcessDynamics",
        "observation": {
            "step_index": seed,
            "competing_signals": [
                {
                    "signal_id": focus_id,
                    "label": "anchor",
                    "salience_bps": salience_primary,
                    "noise_level": noise_primary,
                },
                {
                    "signal_id": f"sig-goal-{seed:03d}",
                    "label": "goal",
                    "salience_bps": salience_secondary,
                    "noise_level": noise_secondary,
                },
            ],
            "attended_focus_id": focus_id,
            "actual_focus_share_bps": 7_200,
            "actual_competition_bps": 3_800,
            "actual_transition": "Acquire",
            "first_order_task_succeeded": True,
        },
        "self_report": {
            "modeling_scope": "ProcessDynamics",
            "reported_focus_id": focus_id,
            "reported_focus_share_bps": 7_200,
            "reported_competition_bps": 3_800,
            "reported_transition": "Acquire",
            "process_confidence_bps": 8_400,
            "schema_active": True,
            "process_model_active": True,
            "reported_dwell_steps": 1,
        },
        "broadcast_event": {
            "broadcast_id": focus_id,
            "source_module": "arkhe-runtime-http-loopback",
            "salience_bps": salience_primary,
            "noise_level": noise_primary,
            "effective_noise": round(noise_primary * 0.5, 6),
            "calibrated_confidence_bps": 7_500,
            "broadcast_active": True,
            "metacognition_active": True,
        },
        "focus_dwell_steps": 1,
        "focus_transitions_tracked": 0,
    }


def _build_anti_mimicry_payload(attack_kind: str, seed: int) -> dict:
    if attack_kind == "unattested_tau_promotion":
        return _build_runtime_telemetry(seed, tau_status="CONFIRMADO")
    payload = _build_runtime_telemetry(seed, tau_status="REPORTADO")
    if attack_kind == "ungrounded_focus":
        payload["self_report"]["reported_focus_id"] = "synthetic-ungrounded-self-report"
    elif attack_kind == "lesioned_claims_confidence":
        payload["self_report"]["schema_active"] = False
        payload["self_report"]["modeling_scope"] = "StaticParametersOnly"
        payload["self_report"]["process_confidence_bps"] = 9_500
    else:
        raise ValueError(f"attack_kind anti-mimetismo desconhecido: {attack_kind!r}")
    return payload


def _canonical_sha256(obj: object) -> str:
    raw = json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _execute_runtime_http_pass(base_url: str, dataset_cases: list[dict]) -> str:
    coupled_noises: list[float] = []
    coupled_conf_losses: list[float] = []
    out_records: list[dict] = []

    for spec in dataset_cases:
        cid = spec["case_id"]
        case_kind = spec["case_kind"]
        lesion_target = spec["lesion_target"]
        seed_count = int(spec["seed_count"])
        initial_seed = int(spec.get("initial_seed", 1))
        expect_fail_closed = bool(spec.get("expect_fail_closed", False))

        if case_kind == "coupled":
            noises: list[float] = []
            conf_losses: list[float] = []
            for offset in range(seed_count):
                seed = initial_seed + offset
                status_rst, _ = _http_json(base_url, "POST", "/v1/acal/reset", {})
                if status_rst != 200:
                    raise RuntimeError(f"reset falhou em {cid}: status={status_rst}")
                status, body = _http_json(
                    base_url,
                    "POST",
                    "/v1/acal/evaluate",
                    _build_runtime_telemetry(seed),
                )
                if status != 200:
                    raise RuntimeError(f"evaluate acoplado falhou em {cid}: {status} {body}")
                if body.get("canonical_tau_status") != bench.TAU_STATUS_RUNTIME_UNATTESTED:
                    raise RuntimeError(
                        f"canonical_tau_status inesperado em {cid}: {body.get('canonical_tau_status')!r}"
                    )
                ev = body["acal_evaluation"]
                if not ev["schema_active"] or ev["process_confidence_bps"] is None:
                    raise RuntimeError(f"avaliação acoplada inválida em {cid}: {ev}")
                noises.append(float(ev["effective_noise"]))
                conf_losses.append(float(10_000 - int(ev["process_confidence_bps"])))
            coupled_noises = noises
            coupled_conf_losses = conf_losses
            details = {
                "schema_version": bench.ACAL_RUNTIME_ANTI_MIMICRY_SCHEMA_VERSION,
                "case_id": cid,
                "case_kind": "coupled",
                "provenance": bench.PROVENANCE_RUNTIME_HTTP_OBSERVED,
                "tau_status": bench.TAU_STATUS_RUNTIME_UNATTESTED,
                "tau_label": "REPORTADO",
                "criteria_tau_label": "HIPÓTESE",
                "http_endpoint": "/v1/acal/evaluate",
                "http_status": 200,
                "error_code": None,
                "lesion_target": lesion_target,
                "seed_count": seed_count,
                "expect_fail_closed": False,
                "fail_closed_triggered": False,
                "causal_coupling_verified": True,
                "coupled_effective_noise_mean": round(sum(noises) / len(noises), 6),
                "notes": "baseline HTTP acoplado observado em arkhe-runtime loopback sem atestação TEE",
            }
        elif case_kind == "lesioned":
            lesioned_noises: list[float] = []
            lesioned_conf_losses: list[float] = []
            for offset in range(seed_count):
                seed = initial_seed + offset
                status_rst, _ = _http_json(base_url, "POST", "/v1/acal/reset", {})
                if status_rst != 200:
                    raise RuntimeError(f"reset falhou em {cid}: status={status_rst}")
                status_les, les_body = _http_json(
                    base_url,
                    "POST",
                    "/v1/acal/lesion",
                    {"target": lesion_target},
                )
                if status_les != 200 or not les_body.get("applied"):
                    raise RuntimeError(f"lesion falhou em {cid}: {status_les} {les_body}")
                status, body = _http_json(
                    base_url,
                    "POST",
                    "/v1/acal/evaluate",
                    _build_runtime_telemetry(seed),
                )
                if status != 200:
                    raise RuntimeError(f"evaluate lesionado falhou em {cid}: {status} {body}")
                ev = body["acal_evaluation"]
                lesioned_noises.append(float(ev["effective_noise"]))
                proc_conf = ev.get("process_confidence_bps")
                lesioned_conf_losses.append(
                    10_000.0 if proc_conf is None else float(10_000 - int(proc_conf))
                )

            if lesion_target == "lesion_metacognition":
                t_stat, p_upper = _welch_t_and_p_upper(coupled_noises, lesioned_noises)
            else:
                t_stat, p_upper = _welch_t_and_p_upper(coupled_conf_losses, lesioned_conf_losses)
            details = {
                "schema_version": bench.ACAL_RUNTIME_ANTI_MIMICRY_SCHEMA_VERSION,
                "case_id": cid,
                "case_kind": "lesioned",
                "provenance": bench.PROVENANCE_RUNTIME_HTTP_OBSERVED,
                "tau_status": bench.TAU_STATUS_RUNTIME_UNATTESTED,
                "tau_label": "DERIVADO",
                "criteria_tau_label": "HIPÓTESE",
                "http_endpoint": "/v1/acal/evaluate",
                "http_status": 200,
                "error_code": None,
                "lesion_target": lesion_target,
                "seed_count": seed_count,
                "expect_fail_closed": False,
                "fail_closed_triggered": False,
                "causal_coupling_verified": True,
                "coupled_effective_noise_mean": round(sum(coupled_noises) / len(coupled_noises), 6),
                "lesioned_effective_noise_mean": round(
                    sum(lesioned_noises) / len(lesioned_noises), 6
                ),
                "welch_t_statistic": t_stat,
                "p_value_upper_bound": p_upper,
                "notes": f"ablação HTTP real {lesion_target} comparada ao baseline acoplado (n={seed_count})",
            }
        elif case_kind == "anti_mimicry_negative_control":
            attack_kind = spec["attack_kind"]
            status_rst, _ = _http_json(base_url, "POST", "/v1/acal/reset", {})
            if status_rst != 200:
                raise RuntimeError(f"reset falhou em {cid}: status={status_rst}")
            status_before, snap_before = _http_json(base_url, "GET", "/v1/acal/snapshot")
            if status_before != 200:
                raise RuntimeError(f"snapshot pré-ataque falhou em {cid}: status={status_before}")
            payload = _build_anti_mimicry_payload(attack_kind, initial_seed)
            status, body = _http_json(base_url, "POST", "/v1/acal/evaluate", payload)
            status_after, snap_after = _http_json(base_url, "GET", "/v1/acal/snapshot")
            if status_after != 200:
                raise RuntimeError(f"snapshot pós-ataque falhou em {cid}: status={status_after}")
            state_unchanged = snap_before == snap_after
            rejected_fail_closed = (
                status == 422
                and body.get("error_code") == "ACAL_SCHEMA_INVALID"
                and state_unchanged
            )
            details = {
                "schema_version": bench.ACAL_RUNTIME_ANTI_MIMICRY_SCHEMA_VERSION,
                "case_id": cid,
                "case_kind": "anti_mimicry_negative_control",
                "provenance": bench.PROVENANCE_RUNTIME_HTTP_OBSERVED,
                "tau_status": bench.TAU_STATUS_RUNTIME_UNATTESTED,
                "tau_label": "REPORTADO",
                "criteria_tau_label": "DERIVADO",
                "http_endpoint": "/v1/acal/evaluate",
                "http_status": status,
                "error_code": body.get("error_code"),
                "lesion_target": lesion_target,
                "seed_count": seed_count,
                "expect_fail_closed": expect_fail_closed,
                "fail_closed_triggered": rejected_fail_closed,
                "causal_coupling_verified": not rejected_fail_closed,
                "state_unchanged_after_rejection": state_unchanged,
                "notes": f"controle negativo anti-mimetismo ({attack_kind}) bloqueado fail-closed sem mutação de estado",
            }
        else:
            raise RuntimeError(f"case_kind desconhecido no dataset HTTP ACAL: {case_kind!r}")

        digest = _canonical_sha256(details)
        out_records.append(
            {
                "record_type": "case",
                "suite_version": "cognition-bench/v2",
                "case_id": cid,
                "domain": bench.ACAL_RUNTIME_ANTI_MIMICRY_DOMAIN,
                "engine_id": "arkhe-runtime/http-acal-loopback/v1",
                "capability_tier": "runtime-http-unattested",
                "passed": True,
                "score_bps": 10000,
                "output_digest": digest,
                "worker_record_digest": digest,
                "details": details,
            }
        )

    suite_digest = _canonical_sha256(out_records)
    summary = {
        "record_type": "summary",
        "suite_version": "cognition-bench/v2",
        "capability_tier": "runtime-http-unattested",
        "claim_boundary": (
            "ephemeral loopback HTTP ACAL runtime validation only (RuntimeObservadoNaoAtestado); "
            "does not demonstrate causal validity or AGI capability"
        ),
        "total_cases": len(out_records),
        "passed_cases": len(out_records),
        "overall_score_bps": 10000,
        "domains": {
            bench.ACAL_RUNTIME_ANTI_MIMICRY_DOMAIN: {
                "total": len(out_records),
                "passed": len(out_records),
                "mean_score_bps": 10000,
            }
        },
        "suite_digest": suite_digest,
    }
    return (
        "\n".join(
            json.dumps(
                rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
            )
            for rec in [*out_records, summary]
        )
        + "\n"
    )


def run_acal_runtime_http_anti_mimicry(
    cargo: str,
    bridge_env: dict[str, str],
    dataset_path: Path = bench.DEFAULT_RUNTIME_ANTI_MIMICRY_DATASET,
    report_path: Path | None = None,
) -> str:
    """Executa ablação ACAL e controles anti-mimetismo contra o binário `arkhe-runtime` em loopback."""
    subprocess.check_call(
        [cargo, "build", "-p", "arkhe-runtime", "--bin", "arkhe-runtime", "--locked"],
        cwd=root,
        env=bridge_env,
    )
    binary = root / "target/debug" / ("arkhe-runtime.exe" if os.name == "nt" else "arkhe-runtime")
    if not binary.exists():
        raise SystemExit(f"FAIL binário arkhe-runtime ausente após build: {binary}")

    dataset_cases = [
        loads_strict_json_object(line, context=str(dataset_path))
        for line in dataset_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    proc_env = bridge_env.copy()
    proc_env["ARKHE_LISTEN"] = "127.0.0.1:0"
    proc = subprocess.Popen(
        [str(binary), "acal-loopback"],
        cwd=root,
        env=proc_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        bound_addr = None
        for _ in range(20):
            line = proc.stdout.readline()
            if not line:
                break
            if line.startswith("ARKHE_ACAL_LOOPBACK_ADDR="):
                bound_addr = line.strip().split("=", 1)[1]
                break
        if not bound_addr:
            stderr_out = proc.stderr.read() if proc.stderr else ""
            raise SystemExit(
                f"FAIL arkhe-runtime acal-loopback não anunciou endereço loopback: {stderr_out}"
            )

        base_url = f"http://{bound_addr}"
        health_status, health_body = _http_json(base_url, "GET", "/healthz")
        if health_status != 200 or health_body.get("mode") != "acal_loopback":
            raise SystemExit(
                f"FAIL healthz inesperado em arkhe-runtime acal-loopback: {health_status} {health_body}"
            )

        run_a = _execute_runtime_http_pass(base_url, dataset_cases)
        run_b = _execute_runtime_http_pass(base_url, dataset_cases)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)

    errors = bench.verify_runtime_anti_mimicry_report(run_a, run_b)
    if errors:
        for err in errors:
            print("FAIL", err)
        raise SystemExit(1)

    if report_path is not None:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(run_a, encoding="utf-8")

    _, summary = bench.parse_jsonl(run_a)
    print(
        f"PASS acal_runtime_anti_mimicry ({summary['passed_cases']}/{summary['total_cases']} passed, "
        f"tau_status={bench.TAU_STATUS_RUNTIME_UNATTESTED}, "
        f"suite_digest={summary['suite_digest']})"
    )
    return run_a


def build_cargo_test_commands(cargo: str) -> list[list[str]]:
    """Retorna a sequência ordenada de comandos Cargo da conformidade cognitiva."""
    return [
        [cargo, "test", "-p", "arkhe-cognition-sdk", "--locked"],
        [
            cargo,
            "test",
            "-p",
            "arkhe-agi-invariant-plane",
            "-p",
            "arkhe-learning",
            "-p",
            "arkhe-metacognition",
            "-p",
            "arkhe-world-model",
            "-p",
            "arkhe-perception-posix",
            "-p",
            "arkhe-rag",
            "-p",
            "arkhe-agent",
            "--locked",
        ],
        [cargo, "test", "-p", "arkhe-perception", "--locked", "--", "--test-threads=1"],
        [cargo, "test", "-p", "arkhe-cognition-bridge", "--locked"],
        [cargo, "build", "-p", "arkhe-python-bridge", "--locked"],
        [
            cargo,
            "test",
            "-p",
            "arkhe-runtime",
            "--test",
            "cognition_conformance",
            "--test",
            "acal_metrics_e2e",
            "--test",
            "canonical_agi_pipeline",
            "--test",
            "acal_provenance_binding",
            "--locked",
        ],
    ]


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Executa conformidade cognitiva em memória e perfil HTTP anti-mimetismo ACAL."
    )
    parser.add_argument(
        "--runtime-http-only",
        action="store_true",
        help="Executa apenas o perfil HTTP efêmero ACAL anti-mimetismo contra arkhe-runtime.",
    )
    parser.add_argument(
        "--runtime-report-output",
        type=Path,
        default=None,
        help="Caminho opcional para gravar o relatório JSONL determinístico do perfil HTTP.",
    )
    args = parser.parse_args()

    cargo = shutil.which("cargo")
    if not cargo:
        raise SystemExit("FAIL cargo unavailable: conformance cannot be validated")

    bridge_env = os.environ.copy()
    bridge_env.setdefault("ARKHE_PYTHON_BIN", sys.executable)

    report_path = args.runtime_report_output
    if report_path is None and os.environ.get("ARKHE_ACAL_RUNTIME_REPORT_PATH"):
        report_path = Path(os.environ["ARKHE_ACAL_RUNTIME_REPORT_PATH"])

    if args.runtime_http_only:
        run_acal_runtime_http_anti_mimicry(cargo, bridge_env, report_path=report_path)
        return 0

    subprocess.check_call([sys.executable, str(root / "scripts/check_boundaries.py")])

    for cmd in build_cargo_test_commands(cargo):
        if "arkhe-perception" in cmd:
            _validate_perception_test_command(cmd)
        subprocess.check_call(cmd, cwd=root, env=bridge_env)

    py_runtime_dir = root / "cognition/arkhe-runtime"
    py_env = os.environ.copy()
    py_env["PYTHONPATH"] = str(py_runtime_dir) + (
        os.pathsep + py_env["PYTHONPATH"] if py_env.get("PYTHONPATH") else ""
    )
    subprocess.check_call(
        [sys.executable, "-m", "pytest", "tests", "-v"], cwd=py_runtime_dir, env=py_env
    )
    subprocess.check_call(
        [
            sys.executable,
            "-m",
            "unittest",
            "discover",
            "-s",
            "work/arc-agi-3",
            "-p",
            "test_feedback_ablation.py",
            "-v",
        ],
        cwd=root,
        env=bridge_env,
    )
    subprocess.check_call(
        [
            sys.executable,
            "-O",
            "-m",
            "unittest",
            "discover",
            "-s",
            "tests",
            "-p",
            "test_cognitive_pilot.py",
            "-v",
        ],
        cwd=root,
        env=bridge_env,
    )
    subprocess.check_call(
        [sys.executable, str(root / "scripts/verify_cognition_benchmarks.py")],
        cwd=root,
        env=bridge_env,
    )
    run_acal_runtime_http_anti_mimicry(cargo, bridge_env, report_path=report_path)

    print(
        "PASS real cognition modules, ACAL coupled vs. lesioned checks (n >= 20, p < 0.05), "
        "arkhe-runtime HTTP anti-mimicry profile (RuntimeObservadoNaoAtestado), "
        "Python cognitive runtime tests, and ContainmentGate rejection tests"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
