"""Harness reproduzível de benchmarks/anti-DoS ``K1–K24`` e coletor CLI ``J1–J12``.

Implementa sem mocks de autoridade, trava ou persistência e sem ``assert`` em código
de produção (100% compatível com ``python -O``):
  1. Bateria ``K1–K24``:
     - ``K1–K8``: complexidade amortizada sob ``rotate_segment()`` e teto de segmento.
     - ``K9–K16``: rejeição fail-closed de ``DEFAULT_MAX_JSON_BYTES`` /
       ``DEFAULT_MAX_JSON_DEPTH`` e invariantes JSON estrito F0.1.
     - ``K17–K24``: escalabilidade linear ``O(G + E)`` de ``evaluate_homologation_matrix()``
       e detecção de regressão quadrática.
  2. Coletor nativo ``J1–J12`` (``collect_native_platform_j_evidence``):
     - Detecta o filesystem montado (``ext4``, ``xfs``, ``apfs``, ``ntfs`` vs
       ``overlay``, ``tmpfs``, ``nfs``, ``smb``/``cifs``).
     - Executa sondas reais de trava de kernel e durabilidade em disco.
     - Emite ``PlatformDurabilityEvidence`` + ``SignedPlatformAttestation`` com recusa
       fail-closed (``BLOCKED`` / ``NOT_ESTABLISHED``) fora dos 4 filesystems suportados.
"""

from __future__ import annotations

import argparse
import ctypes
import math
import os
import platform
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from typing import Any, Literal

from .contracts import (
    DEFAULT_MAX_JSON_BYTES,
    DEFAULT_MAX_JSON_DEPTH,
    G9_CLI_FS_OVERRIDE_FORBIDDEN_FOR_PROMOTION,
    JSON_DOS_LIMIT_EXCEEDED,
    NETWORK_FILESYSTEM_UNSUPPORTED_FAIL_CLOSED,
    SEGMENT_EVENT_LIMIT_EXCEEDED,
    AuthorityTrustStoreProtocol,
    FsTypeDetector,
    IntegrityError,
    PrincipalSignerProtocol,
)
from .crypto_and_locks_v0616 import (
    AuthorityTrustStore,
    KernelFileLock,
    MultiKernelFileLock,
    PrincipalSigner,
    _detect_filesystem_type,
    assert_local_durable_filesystem,
    assert_safe_path_no_symlinks,
    canonical_bytes,
    sha256_bytes,
    sha256_file,
    sha256_json,
    strict_json_loads,
    unlink_and_sync,
    write_append_fsync,
    write_atomic_exclusive_link,
    write_atomic_replace,
)
from .homologation import (
    BENCHMARK_K1_K24_IDS,
    GATE_CATALOG,
    PLATFORM_J1_J12_IDS,
    PREREQUISITE_GATE_IDS,
    REQUIRED_G9_PLATFORMS,
    BenchmarkCaseMetric,
    BenchmarkK1K24Report,
    ChecklistItemState,
    EvidenceRecord,
    GateId,
    PlatformCheckJResult,
    PlatformDurabilityEvidence,
    PlatformNativeProbeResult,
    classify_g9_filesystem,
    evaluate_homologation_matrix,
)
from .ledger_v0616 import AnchorAuthorityService, LedgerV0616, register_new_ledger
from .nca001_adapter import (
    verify_platform_attestation,
    write_v0617_sha256_manifest,
)

PLATFORM_J_TRUST_STORE_ENTRY_FILENAME: str = "platform_j_trust_store_entry.json"
EMIT_TRUST_STORE_ENTRY_REQUIRES_SIGN_EPHEMERAL: str = (
    "EMIT_TRUST_STORE_ENTRY_REQUIRES_SIGN_EPHEMERAL"
)

# ---------------------------------------------------------------------------
# Detector determinístico de regressão quadrática O(N²) vs O(N)
# ---------------------------------------------------------------------------


def detect_quadratic_regression(
    sizes: Sequence[int],
    measurements: Sequence[float],
    *,
    max_per_item_growth_ratio: float = 2.8,
) -> tuple[bool, float]:
    """Detecta regressão superlinear/quadrática a partir de tamanhos e medições.

    Compara o custo unitário ``measurement / size`` entre a menor e a maior escala.
    Em algoritmos ``O(N)``, a razão ``per_item_max / per_item_min`` permanece próxima de
    ``1.0``; em algoritmos ``O(N²)`` sob fator de escala ``4x``, a razão converge para
    ``~4.0`` (acima do limiar ``max_per_item_growth_ratio``).

    Retorna ``(quadratic_regression_detected, per_item_growth_ratio)``.
    """
    if len(sizes) < 2 or len(sizes) != len(measurements):
        raise IntegrityError("QUADRATIC_DETECTOR_REQUIRES_AT_LEAST_TWO_PAIRED_SAMPLES")
    if (
        isinstance(max_per_item_growth_ratio, bool)
        or not isinstance(max_per_item_growth_ratio, (int, float))
        or not math.isfinite(float(max_per_item_growth_ratio))
        or float(max_per_item_growth_ratio) <= 1.0
    ):
        raise IntegrityError("INVALID_MAX_PER_ITEM_GROWTH_RATIO")

    prev_size = 0
    per_item_costs: list[float] = []
    for size, meas in zip(sizes, measurements, strict=True):
        if isinstance(size, bool) or not isinstance(size, int) or size <= prev_size:
            raise IntegrityError(f"QUADRATIC_DETECTOR_SIZES_MUST_BE_STRICTLY_INCREASING ({size!r})")
        if (
            isinstance(meas, bool)
            or not isinstance(meas, (int, float))
            or not math.isfinite(float(meas))
            or float(meas) < 0.0
        ):
            raise IntegrityError(f"QUADRATIC_DETECTOR_INVALID_MEASUREMENT ({meas!r})")
        prev_size = size
        per_item_costs.append(max(float(meas), 1e-12) / float(size))

    baseline_cost = per_item_costs[0]
    worst_growth_ratio = max(cost / baseline_cost for cost in per_item_costs[1:])
    scale_span = float(sizes[-1]) / float(sizes[0])
    total_ratio = max(float(measurements[-1]), 1e-12) / max(float(measurements[0]), 1e-12)
    empirical_exponent = math.log(total_ratio) / math.log(scale_span) if scale_span > 1.0 else 1.0

    detected = worst_growth_ratio >= float(max_per_item_growth_ratio) or empirical_exponent >= 1.78
    return detected, worst_growth_ratio


# ---------------------------------------------------------------------------
# Helpers internos de setup real (sem mocks) para K1–K24
# ---------------------------------------------------------------------------


def _make_benchmark_pki() -> tuple[dict[str, PrincipalSigner], AuthorityTrustStore]:
    signers = {
        "anchor": PrincipalSigner.generate("bench-anchor-k1-k24", "anchor_authority"),
        "orchestrator": PrincipalSigner.generate("bench-orch-k1-k24", "orchestrator"),
        "observer": PrincipalSigner.generate("bench-obs-k1-k24", "observer"),
    }
    ts = AuthorityTrustStore()
    for signer in signers.values():
        ts.register_principal(
            principal_id=signer.principal_id,
            public_key_hex=signer.public_key_hex(),
            roles=[signer.role],
            active=True,
        )
    return signers, ts


def _make_synthetic_evidence_batch(
    count: int,
    *,
    commit_sha: str,
    single_gate: GateId | None = None,
    duplicate_shas: bool = False,
) -> list[EvidenceRecord]:
    records: list[EvidenceRecord] = []
    fixed_sha = sha256_json({"batch": "dedup-probe"})
    for idx in range(count):
        gid = (
            single_gate
            if single_gate is not None
            else PREREQUISITE_GATE_IDS[idx % len(PREREQUISITE_GATE_IDS)]
        )
        desc = GATE_CATALOG[gid]
        art_sha = fixed_sha if duplicate_shas else f"{idx:064x}"
        records.append(
            EvidenceRecord(
                evidence_id=f"bench-ev-{idx}",
                gate_id=gid,
                claimed_state=ChecklistItemState.TESTED_PASS,
                artifact_sha256=art_sha,
                artifact_path=f"artifacts/bench_{gid.value.lower()}_{idx}.json",
                commit_sha=commit_sha,
                verifier_id="benchmark-k1-k24",
                command="run_benchmarks_k1_k24",
                summary="Registro sintético para benchmark de escalabilidade O(G + E).",
                checklist_id=desc.checklist_id,
                manifest_ids=desc.manifest_ids,
            )
        )
    return records


def _build_exact_byte_json_payload(target_bytes: int) -> bytes:
    prefix = b'{"payload":"'
    suffix = b'"}'
    overhead = len(prefix) + len(suffix)
    if target_bytes < overhead:
        raise IntegrityError("TARGET_JSON_BYTES_BELOW_MIN_OVERHEAD")
    return prefix + (b"a" * (target_bytes - overhead)) + suffix


def _build_nested_object_json(depth: int) -> str:
    return ('{"a":' * depth) + "1" + ("}" * depth)


def _build_nested_array_json(depth: int) -> str:
    return ("[" * depth) + "1" + ("]" * depth)


def _measure_min_elapsed_sec(fn: Any, *, repeats: int = 3) -> float:
    best = float("inf")
    for _ in range(max(1, repeats)):
        t0 = time.perf_counter()
        fn()
        dt = time.perf_counter() - t0
        if dt < best:
            best = dt
    return max(best, 1e-9)


# ---------------------------------------------------------------------------
# Bateria reproduzível K1–K24 (Benchmarks & Anti-DoS)
# ---------------------------------------------------------------------------


def run_benchmarks_k1_k24(
    work_dir: str,
    *,
    commit_sha: str,
    verifier_id: str = "ledger-v0617-benchmarks-k1-k24",
    segment_cap: int = 8,
    homologation_base_e: int = 160,
    max_per_item_growth_ratio: float = 2.8,
) -> BenchmarkK1K24Report:
    """Executa a bateria reproduzível ``K1–K24`` em disco real (sem mocks).

    Mede:
      - ``K1–K8``: complexidade amortizada sob ``rotate_segment()`` e teto de segmento.
      - ``K9–K16``: limites anti-DoS ``DEFAULT_MAX_JSON_BYTES`` / ``DEFAULT_MAX_JSON_DEPTH``
        e invariantes JSON estrito F0.1.
      - ``K17–K24``: escalabilidade ``O(G + E)`` de ``evaluate_homologation_matrix()`` e
        oráculo fail-closed de regressão quadrática.
    """
    if isinstance(segment_cap, bool) or not isinstance(segment_cap, int) or segment_cap < 4:
        raise IntegrityError(f"INVALID_BENCHMARK_SEGMENT_CAP ({segment_cap!r})")
    if (
        isinstance(homologation_base_e, bool)
        or not isinstance(homologation_base_e, int)
        or homologation_base_e < 40
    ):
        raise IntegrityError(f"INVALID_BENCHMARK_HOMOLOGATION_BASE_E ({homologation_base_e!r})")

    abs_work = os.path.abspath(work_dir)
    os.makedirs(abs_work, exist_ok=True)

    cases: list[BenchmarkCaseMetric] = []
    any_quadratic = False

    # ------------------------------------------------------------------
    # Grupo 1: K1–K8 — Complexidade amortizada sob rotate_segment()
    # ------------------------------------------------------------------
    signers, ts = _make_benchmark_pki()
    anc_path = os.path.join(abs_work, "k1_k8_anchor.json")
    anc = AnchorAuthorityService(
        anc_path, ts, authority_signer=signers["anchor"], allowed_root=abs_work
    )
    anc.initialize_empty_registry()

    # K2: teto fail-closed sem auto-rotação
    k2_path = os.path.join(abs_work, "k2_no_autorotate.jsonl")
    register_new_ledger(k2_path, anc, ledger_id="led-k2-cap")
    led_k2 = LedgerV0616(
        k2_path, anc, max_events_per_segment=segment_cap, auto_rotate_segments=False
    )
    for idx in range(segment_cap):
        led_k2.transition(
            f"k2-ev-{idx}", f"H-K2-{idx}", "CREATE", "INIT", signer=signers["orchestrator"]
        )
    k2_rejected = False
    try:
        led_k2.transition(
            "k2-overflow", "H-K2-OVERFLOW", "CREATE", "INIT", signer=signers["orchestrator"]
        )
    except IntegrityError as exc:
        k2_rejected = SEGMENT_EVENT_LIMIT_EXCEEDED in str(exc)

    # K1, K3, K4, K5, K6, K7: rotação ativa + latência amortizada
    k1_path = os.path.join(abs_work, "k1_rotated.jsonl")
    register_new_ledger(k1_path, anc, ledger_id="led-k1-rot")
    led_k1 = LedgerV0616(
        k1_path, anc, max_events_per_segment=segment_cap, auto_rotate_segments=True
    )
    total_k1_events = segment_cap * 4
    per_event_latencies: list[float] = []
    segment_sizes: list[int] = []
    for idx in range(total_k1_events):
        t0 = time.perf_counter()
        led_k1.transition(
            f"k1-ev-{idx}", f"H-K1-{idx}", "CREATE", "INIT", signer=signers["orchestrator"]
        )
        per_event_latencies.append(time.perf_counter() - t0)
        if (idx + 1) % segment_cap == 0:
            segment_sizes.append(os.path.getsize(k1_path))

    early_mean = sum(per_event_latencies[:segment_cap]) / segment_cap
    late_mean = sum(per_event_latencies[-segment_cap:]) / segment_cap
    amortized_ratio = late_mean / max(early_mean, 1e-9)
    k1_pass = amortized_ratio <= 3.5

    chain_before_explicit = led_k1.verify_chain()
    k3_active_count = int(chain_before_explicit["active_segment_event_count"])
    k3_pass = k3_active_count <= segment_cap

    # K4: rotate_segment() explícito emitindo SegmentCheckpoint monotônico
    cp_explicit = led_k1.rotate_segment()
    k4_pass = (
        cp_explicit.segment_id >= 4
        and cp_explicit.base_sequence == total_k1_events
        and bool(cp_explicit.signature_ed25519)
    )

    # K5: verify_chain() integral pós-rotações
    chain_res = led_k1.verify_chain()
    k5_pass = (
        chain_res.get("verified") is True
        and chain_res.get("total_event_count") == total_k1_events
        and int(chain_res.get("segment_count", 0)) >= 5
    )

    # K6: tamanho de arquivo do segmento ativo permanece limitado O(segment_cap)
    max_seg_bytes = max(segment_sizes) if segment_sizes else 0
    first_seg_bytes = max(segment_sizes[0], 1) if segment_sizes else 1
    seg_size_ratio = float(max_seg_bytes) / float(first_seg_bytes)
    k6_pass = seg_size_ratio <= 2.5

    # K7: tempo de verify_writable_state() pós-rotação permanece O(1) frente ao histórico arquivado
    t_wr_early = _measure_min_elapsed_sec(led_k2.verify_writable_state, repeats=3)
    t_wr_rotated = _measure_min_elapsed_sec(led_k1.verify_writable_state, repeats=3)
    k7_ratio = t_wr_rotated / max(t_wr_early, 1e-9)
    k7_pass = k7_ratio <= 4.0

    # K8: escalabilidade linear de escritas N vs 4N sob auto-rotação
    k8_sizes = (segment_cap, segment_cap * 2, segment_cap * 4)
    k8_timings: list[float] = []
    for n_writes in k8_sizes:
        lp = os.path.join(abs_work, f"k8_scale_{n_writes}.jsonl")
        register_new_ledger(lp, anc, ledger_id=f"led-k8-{n_writes}")
        led_s = LedgerV0616(lp, anc, max_events_per_segment=segment_cap, auto_rotate_segments=True)
        t0 = time.perf_counter()
        for idx in range(n_writes):
            led_s.transition(
                f"k8-{n_writes}-{idx}",
                f"H-K8-{idx}",
                "CREATE",
                "INIT",
                signer=signers["orchestrator"],
            )
        k8_timings.append(max(time.perf_counter() - t0, 1e-9))

    k8_quad, k8_growth = detect_quadratic_regression(
        k8_sizes, k8_timings, max_per_item_growth_ratio=max_per_item_growth_ratio
    )
    if k8_quad:
        any_quadratic = True

    cases.extend(
        [
            BenchmarkCaseMetric(
                case_id="K1",
                category="SEGMENT_ROTATION",
                passed=k1_pass,
                measured_value=amortized_ratio,
                threshold_value=3.5,
                unit="ratio",
                detail="Razão de latência média por evento entre o último e o primeiro segmento.",
            ),
            BenchmarkCaseMetric(
                case_id="K2",
                category="SEGMENT_ROTATION",
                passed=k2_rejected,
                measured_value=1.0 if k2_rejected else 0.0,
                threshold_value=1.0,
                unit="bool",
                detail="Rejeição fail-closed SEGMENT_EVENT_LIMIT_EXCEEDED sem auto-rotação.",
            ),
            BenchmarkCaseMetric(
                case_id="K3",
                category="SEGMENT_ROTATION",
                passed=k3_pass,
                measured_value=float(k3_active_count),
                threshold_value=float(segment_cap),
                unit="events",
                detail="Segmento ativo mantido <= max_events_per_segment sob auto-rotação.",
            ),
            BenchmarkCaseMetric(
                case_id="K4",
                category="SEGMENT_ROTATION",
                passed=k4_pass,
                measured_value=float(cp_explicit.segment_id),
                threshold_value=4.0,
                unit="segments",
                detail="rotate_segment() explícito emitiu SegmentCheckpoint assinado monotônico.",
            ),
            BenchmarkCaseMetric(
                case_id="K5",
                category="SEGMENT_ROTATION",
                passed=k5_pass,
                measured_value=float(chain_res.get("total_event_count", 0)),
                threshold_value=float(total_k1_events),
                unit="events",
                detail="verify_chain() validou integralmente todos os segmentos arquivados e ativo.",
            ),
            BenchmarkCaseMetric(
                case_id="K6",
                category="SEGMENT_ROTATION",
                passed=k6_pass,
                measured_value=seg_size_ratio,
                threshold_value=2.5,
                unit="ratio",
                detail="Tamanho em bytes do segmento ativo permanece limitado O(max_events_per_segment).",
            ),
            BenchmarkCaseMetric(
                case_id="K7",
                category="SEGMENT_ROTATION",
                passed=k7_pass,
                measured_value=k7_ratio,
                threshold_value=4.0,
                unit="ratio",
                detail="Custo de verify_writable_state() pós-rotação permanece O(1) vs histórico.",
            ),
            BenchmarkCaseMetric(
                case_id="K8",
                category="SEGMENT_ROTATION",
                passed=not k8_quad,
                measured_value=k8_growth,
                threshold_value=max_per_item_growth_ratio,
                unit="ratio",
                detail="Escalabilidade amortizada linear de escritas sob rotate_segment().",
            ),
        ]
    )

    # ------------------------------------------------------------------
    # Grupo 2: K9–K16 — Rejeição anti-DoS JSON (BYTES / DEPTH / F0.1)
    # ------------------------------------------------------------------
    exact_bytes_payload = _build_exact_byte_json_payload(DEFAULT_MAX_JSON_BYTES)
    k9_ok = isinstance(strict_json_loads(exact_bytes_payload), dict)

    over_bytes_payload = _build_exact_byte_json_payload(DEFAULT_MAX_JSON_BYTES + 1)
    k10_rejected = False
    try:
        strict_json_loads(over_bytes_payload)
    except IntegrityError as exc:
        k10_rejected = JSON_DOS_LIMIT_EXCEEDED in str(exc)

    # K11: string UTF-8 multi-byte com len(str) <= limite mas len(utf8) > limite
    utf8_char = "é"  # 2 bytes em UTF-8
    utf8_count = (DEFAULT_MAX_JSON_BYTES // 2) + 8
    utf8_payload = '{"u":"' + (utf8_char * utf8_count) + '"}'
    k11_rejected = False
    try:
        strict_json_loads(utf8_payload)
    except IntegrityError as exc:
        k11_rejected = JSON_DOS_LIMIT_EXCEEDED in str(exc)

    # K12: profundidade exata DEFAULT_MAX_JSON_DEPTH aceita
    k12_ok = isinstance(strict_json_loads(_build_nested_object_json(DEFAULT_MAX_JSON_DEPTH)), dict)

    # K13: profundidade objeto DEFAULT_MAX_JSON_DEPTH + 1 rejeitada
    k13_rejected = False
    try:
        strict_json_loads(_build_nested_object_json(DEFAULT_MAX_JSON_DEPTH + 1))
    except IntegrityError as exc:
        k13_rejected = JSON_DOS_LIMIT_EXCEEDED in str(exc)

    # K14: profundidade array DEFAULT_MAX_JSON_DEPTH + 1 rejeitada
    k14_rejected = False
    try:
        strict_json_loads(_build_nested_array_json(DEFAULT_MAX_JSON_DEPTH + 1))
    except IntegrityError as exc:
        k14_rejected = JSON_DOS_LIMIT_EXCEEDED in str(exc)

    # K15: chave duplicada e constantes NaN/Infinity rejeitadas fail-closed
    k15_dup_rejected = False
    try:
        strict_json_loads('{"k":1,"k":2}')
    except IntegrityError as exc:
        k15_dup_rejected = "DUPLICATE_JSON_KEY_REJECTED" in str(exc)
    k15_nan_rejected = False
    try:
        strict_json_loads('{"v":NaN}')
    except IntegrityError as exc:
        k15_nan_rejected = "NON_JSON_CONSTANT_REJECTED" in str(exc)
    k15_pass = k15_dup_rejected and k15_nan_rejected

    # K16: pré-varredura linear O(n) de strict_json_loads (sem ReDoS/quadrático)
    k16_sizes = (16_384, 65_536, 262_144)
    k16_payloads = [_build_exact_byte_json_payload(sz) for sz in k16_sizes]
    k16_timings = [
        _measure_min_elapsed_sec(lambda p=pl: strict_json_loads(p), repeats=3)
        for pl in k16_payloads
    ]
    k16_quad, k16_growth = detect_quadratic_regression(
        k16_sizes, k16_timings, max_per_item_growth_ratio=max_per_item_growth_ratio
    )
    if k16_quad:
        any_quadratic = True

    cases.extend(
        [
            BenchmarkCaseMetric(
                case_id="K9",
                category="JSON_DOS_LIMITS",
                passed=k9_ok,
                measured_value=float(len(exact_bytes_payload)),
                threshold_value=float(DEFAULT_MAX_JSON_BYTES),
                unit="bytes",
                detail="Payload JSON no limite exato DEFAULT_MAX_JSON_BYTES aceito.",
            ),
            BenchmarkCaseMetric(
                case_id="K10",
                category="JSON_DOS_LIMITS",
                passed=k10_rejected,
                measured_value=1.0 if k10_rejected else 0.0,
                threshold_value=1.0,
                unit="bool",
                detail="Payload acima de DEFAULT_MAX_JSON_BYTES rejeitado com JSON_DOS_LIMIT_EXCEEDED.",
            ),
            BenchmarkCaseMetric(
                case_id="K11",
                category="JSON_DOS_LIMITS",
                passed=k11_rejected,
                measured_value=1.0 if k11_rejected else 0.0,
                threshold_value=1.0,
                unit="bool",
                detail="String UTF-8 multi-byte acima de DEFAULT_MAX_JSON_BYTES rejeitada fail-closed.",
            ),
            BenchmarkCaseMetric(
                case_id="K12",
                category="JSON_DOS_LIMITS",
                passed=k12_ok,
                measured_value=float(DEFAULT_MAX_JSON_DEPTH),
                threshold_value=float(DEFAULT_MAX_JSON_DEPTH),
                unit="depth",
                detail="Objeto JSON na profundidade exata DEFAULT_MAX_JSON_DEPTH aceito.",
            ),
            BenchmarkCaseMetric(
                case_id="K13",
                category="JSON_DOS_LIMITS",
                passed=k13_rejected,
                measured_value=1.0 if k13_rejected else 0.0,
                threshold_value=1.0,
                unit="bool",
                detail="Objeto JSON em DEFAULT_MAX_JSON_DEPTH + 1 rejeitado fail-closed.",
            ),
            BenchmarkCaseMetric(
                case_id="K14",
                category="JSON_DOS_LIMITS",
                passed=k14_rejected,
                measured_value=1.0 if k14_rejected else 0.0,
                threshold_value=1.0,
                unit="bool",
                detail="Array JSON em DEFAULT_MAX_JSON_DEPTH + 1 rejeitado fail-closed.",
            ),
            BenchmarkCaseMetric(
                case_id="K15",
                category="JSON_DOS_LIMITS",
                passed=k15_pass,
                measured_value=1.0 if k15_pass else 0.0,
                threshold_value=1.0,
                unit="bool",
                detail="Chaves duplicadas e constantes NaN/Infinity rejeitadas (F0.1).",
            ),
            BenchmarkCaseMetric(
                case_id="K16",
                category="JSON_DOS_LIMITS",
                passed=not k16_quad,
                measured_value=k16_growth,
                threshold_value=max_per_item_growth_ratio,
                unit="ratio",
                detail="Varredura anti-DoS de strict_json_loads() escala em O(n).",
            ),
        ]
    )

    # ------------------------------------------------------------------
    # Grupo 3: K17–K24 — Escalabilidade O(G + E) de evaluate_homologation_matrix()
    # ------------------------------------------------------------------
    e_sizes = (homologation_base_e, homologation_base_e * 2, homologation_base_e * 4)
    batches = [_make_synthetic_evidence_batch(sz, commit_sha=commit_sha) for sz in e_sizes]
    g9_four = tuple(
        PlatformDurabilityEvidence(
            platform_id=plat,
            state=ChecklistItemState.TESTED_PASS,
            artifact_sha256=sha256_json({"g9_bench": plat}),
            commit_sha=commit_sha,
            verifier_id=verifier_id,
        )
        for plat in REQUIRED_G9_PLATFORMS
    )

    hom_timings: list[float] = []
    hom_reports = []
    for batch in batches:
        holder: list[Any] = []

        def _eval(b: list[EvidenceRecord] = batch, h: list[Any] = holder) -> None:
            rep = evaluate_homologation_matrix(b, g9_platforms=g9_four)
            if not h:
                h.append(rep)

        hom_timings.append(_measure_min_elapsed_sec(_eval, repeats=3))
        hom_reports.append(holder[0])

    k17_pass = hom_reports[0].gates[GateId.G11].state is ChecklistItemState.TESTED_PASS
    k18_per_item_2x = (hom_timings[1] / e_sizes[1]) / (hom_timings[0] / e_sizes[0])
    k18_pass = k18_per_item_2x <= max_per_item_growth_ratio

    k19_quad, k19_growth = detect_quadratic_regression(
        e_sizes, hom_timings, max_per_item_growth_ratio=max_per_item_growth_ratio
    )
    if k19_quad:
        any_quadratic = True

    # K20: distribuição concentrada em um único gate (G11) ainda O(G + E)
    skew_small = _make_synthetic_evidence_batch(
        e_sizes[0], commit_sha=commit_sha, single_gate=GateId.G11
    )
    skew_large = _make_synthetic_evidence_batch(
        e_sizes[2], commit_sha=commit_sha, single_gate=GateId.G11
    )
    t_skew_small = _measure_min_elapsed_sec(
        lambda: evaluate_homologation_matrix(skew_small, g9_platforms=g9_four), repeats=3
    )
    t_skew_large = _measure_min_elapsed_sec(
        lambda: evaluate_homologation_matrix(skew_large, g9_platforms=g9_four), repeats=3
    )
    k20_quad, k20_growth = detect_quadratic_regression(
        (e_sizes[0], e_sizes[2]),
        (t_skew_small, t_skew_large),
        max_per_item_growth_ratio=max_per_item_growth_ratio,
    )
    if k20_quad:
        any_quadratic = True

    # K21: deduplicação de SHAs repetidos em O(E)
    dup_small = _make_synthetic_evidence_batch(
        e_sizes[0], commit_sha=commit_sha, duplicate_shas=True
    )
    dup_large = _make_synthetic_evidence_batch(
        e_sizes[2], commit_sha=commit_sha, duplicate_shas=True
    )
    t_dup_small = _measure_min_elapsed_sec(
        lambda: evaluate_homologation_matrix(dup_small, g9_platforms=g9_four), repeats=3
    )
    t_dup_large = _measure_min_elapsed_sec(
        lambda: evaluate_homologation_matrix(dup_large, g9_platforms=g9_four), repeats=3
    )
    k21_quad, k21_growth = detect_quadratic_regression(
        (e_sizes[0], e_sizes[2]),
        (t_dup_small, t_dup_large),
        max_per_item_growth_ratio=max_per_item_growth_ratio,
    )
    if k21_quad:
        any_quadratic = True

    # K22: escalabilidade linear de g9_platforms O(P + E_G9)
    p_sizes = (e_sizes[0], e_sizes[2])
    p_batches = [
        [
            PlatformDurabilityEvidence(
                platform_id=REQUIRED_G9_PLATFORMS[i % 4],
                state=ChecklistItemState.TESTED_PASS,
                artifact_sha256=f"{i:064x}",
                commit_sha=commit_sha,
                verifier_id=verifier_id,
            )
            for i in range(psz)
        ]
        for psz in p_sizes
    ]
    t_p_small = _measure_min_elapsed_sec(
        lambda: evaluate_homologation_matrix(batches[0][:12], g9_platforms=p_batches[0]), repeats=3
    )
    t_p_large = _measure_min_elapsed_sec(
        lambda: evaluate_homologation_matrix(batches[0][:12], g9_platforms=p_batches[1]), repeats=3
    )
    k22_quad, k22_growth = detect_quadratic_regression(
        p_sizes, (t_p_small, t_p_large), max_per_item_growth_ratio=max_per_item_growth_ratio
    )
    if k22_quad:
        any_quadratic = True

    # K23: determinismo de digest entre execuções repetidas
    rep_det_1 = evaluate_homologation_matrix(batches[0], g9_platforms=g9_four)
    rep_det_2 = evaluate_homologation_matrix(batches[0], g9_platforms=g9_four)
    k23_pass = sha256_json(rep_det_1.to_dict()) == sha256_json(rep_det_2.to_dict())

    # K24: auto-verificação do oráculo de regressão quadrática (O(N²) sintético deve disparar)
    synth_quad_detected, synth_quad_ratio = detect_quadratic_regression(
        (100, 200, 400),
        (0.001, 0.004, 0.016),
        max_per_item_growth_ratio=max_per_item_growth_ratio,
    )
    k24_pass = synth_quad_detected and not any_quadratic

    cases.extend(
        [
            BenchmarkCaseMetric(
                case_id="K17",
                category="HOMOLOGATION_SCALABILITY",
                passed=k17_pass,
                measured_value=hom_timings[0] * 1000.0,
                threshold_value=5000.0,
                unit="ms",
                detail="Baseline evaluate_homologation_matrix() em E_small determinístico.",
            ),
            BenchmarkCaseMetric(
                case_id="K18",
                category="HOMOLOGATION_SCALABILITY",
                passed=k18_pass,
                measured_value=k18_per_item_2x,
                threshold_value=max_per_item_growth_ratio,
                unit="ratio",
                detail="Escalabilidade linear de evaluate_homologation_matrix() em 2*E.",
            ),
            BenchmarkCaseMetric(
                case_id="K19",
                category="HOMOLOGATION_SCALABILITY",
                passed=not k19_quad,
                measured_value=k19_growth,
                threshold_value=max_per_item_growth_ratio,
                unit="ratio",
                detail="Escalabilidade O(G + E) de evaluate_homologation_matrix() em 4*E.",
            ),
            BenchmarkCaseMetric(
                case_id="K20",
                category="HOMOLOGATION_SCALABILITY",
                passed=not k20_quad,
                measured_value=k20_growth,
                threshold_value=max_per_item_growth_ratio,
                unit="ratio",
                detail="Pior caso concentrado em gate único G11 mantém complexidade linear O(G + E).",
            ),
            BenchmarkCaseMetric(
                case_id="K21",
                category="HOMOLOGATION_SCALABILITY",
                passed=not k21_quad,
                measured_value=k21_growth,
                threshold_value=max_per_item_growth_ratio,
                unit="ratio",
                detail="Deduplicação de digests e motivos de bloqueio mantém complexidade O(E).",
            ),
            BenchmarkCaseMetric(
                case_id="K22",
                category="HOMOLOGATION_SCALABILITY",
                passed=not k22_quad,
                measured_value=k22_growth,
                threshold_value=max_per_item_growth_ratio,
                unit="ratio",
                detail="Avaliação de g9_platforms escala linearmente em O(P + E_G9).",
            ),
            BenchmarkCaseMetric(
                case_id="K23",
                category="HOMOLOGATION_SCALABILITY",
                passed=k23_pass,
                measured_value=1.0 if k23_pass else 0.0,
                threshold_value=1.0,
                unit="bool",
                detail="Digest SHA-256 idêntico em avaliações repetidas da matriz de homologação.",
            ),
            BenchmarkCaseMetric(
                case_id="K24",
                category="HOMOLOGATION_SCALABILITY",
                passed=k24_pass,
                measured_value=synth_quad_ratio,
                threshold_value=max_per_item_growth_ratio,
                unit="ratio",
                detail="Oráculo detecta regressão quadrática O(N²) sintética e aprova execução linear.",
            ),
        ]
    )

    return BenchmarkK1K24Report.build(
        cases=cases,
        quadratic_regression_detected=any_quadratic,
        commit_sha=commit_sha,
        verifier_id=verifier_id,
    )


# ---------------------------------------------------------------------------
# Detecção nativa de filesystem montado e coletor CLI J1–J12
# ---------------------------------------------------------------------------


def _is_ascii_digits(token: str) -> bool:
    """Retorna ``True`` se ``token`` for não vazio e contiver apenas dígitos ASCII ``0-9``."""
    return bool(token) and token.isascii() and token.isdigit()


def _is_df_capacity_token(token: str) -> bool:
    """Retorna ``True`` para coluna de capacidade POSIX ``df -P`` (``<int>%`` ou ``-``)."""
    if token == "-":
        return True
    return len(token) >= 2 and token.endswith("%") and _is_ascii_digits(token[:-1])


def _parse_df_posix_line(line: str) -> tuple[str, str] | None:
    """Extrai ``(device, mount_point)`` de uma linha ``df -P`` sem regex.

    Rejeita fail-closed linhas contendo ``\\n``/``\\r`` ou truncadas e localiza a
    quádrupla canônica ``(<int>, <int>, <int>, <int>%|'-')`` preservando espaços
    internos em ``device`` e ``mount_point``.
    """
    if "\n" in line or "\r" in line:
        return None

    tokens: list[tuple[int, int, str]] = []
    n = len(line)
    i = 0
    while i < n:
        while i < n and line[i].isspace():
            i += 1
        if i >= n:
            break
        start = i
        while i < n and not line[i].isspace():
            i += 1
        tokens.append((start, i, line[start:i]))

    if len(tokens) < 6:
        return None

    for idx in range(1, len(tokens) - 4):
        if (
            _is_ascii_digits(tokens[idx][2])
            and _is_ascii_digits(tokens[idx + 1][2])
            and _is_ascii_digits(tokens[idx + 2][2])
            and _is_df_capacity_token(tokens[idx + 3][2])
        ):
            device = line[tokens[0][0] : tokens[idx - 1][1]]
            mount_point = line[tokens[idx + 4][0] : tokens[-1][1]]
            if device and mount_point:
                return (device, mount_point)
            return None

    return None


def _parse_darwin_mount_table(mount_stdout: str) -> list[tuple[str, str, str]]:
    """Extrai ``(device, mount_point, fs_type)`` da saída canônica de ``mount`` no macOS."""
    entries: list[tuple[str, str, str]] = []
    for raw_line in mount_stdout.splitlines():
        line = raw_line.strip()
        if not line or not line.endswith(")"):
            continue
        lparen = line.rfind(" (")
        if lparen <= 0:
            continue
        opts = line[lparen + 2 : -1]
        fs_type = opts.split(",", 1)[0].strip().lower()
        if not fs_type:
            continue
        left = line[:lparen]
        on_idx = left.find(" on ")
        if on_idx <= 0:
            continue
        device = left[:on_idx].strip()
        mount_point = left[on_idx + 4 :].strip()
        if mount_point:
            entries.append((device, mount_point, fs_type))
    return entries


def _detect_darwin_filesystem_type(abs_path: str) -> str | None:
    """Detecta o tipo de filesystem montado no macOS via ``df -P`` + ``mount``.

    No BSD/macOS, ``df -T <type>`` filtra por tipo de filesystem (não imprime coluna de
    tipo como no GNU coreutils); por isso usamos ``df -P`` (POSIX) combinado com a tabela
    de montagens retornada por ``mount``.
    """
    probe = abs_path
    while not os.path.exists(probe):
        parent = os.path.dirname(probe)
        if parent == probe:
            break
        probe = parent

    df_device: str | None = None
    df_mount: str | None = None
    try:
        df_proc = subprocess.run(
            ["df", "-P", probe],
            check=False,
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        df_lines = [ln.strip() for ln in df_proc.stdout.splitlines() if ln.strip()]
        if df_proc.returncode == 0 and len(df_lines) >= 2:
            parsed = _parse_df_posix_line(df_lines[-1])
            if parsed is not None:
                df_device, df_mount = parsed
    except (OSError, subprocess.SubprocessError):
        pass

    try:
        mnt_proc = subprocess.run(
            ["mount"],
            check=False,
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        if mnt_proc.returncode != 0:
            return None
        entries = _parse_darwin_mount_table(mnt_proc.stdout)
    except (OSError, subprocess.SubprocessError):
        return None

    if df_mount is not None:
        if df_device is not None:
            for dev, mnt, fs_type in entries:
                if dev == df_device and mnt == df_mount:
                    return fs_type
        for _dev, mnt, fs_type in entries:
            if mnt == df_mount:
                return fs_type

    real_probe = os.path.realpath(probe)
    best_mount = ""
    best_fs: str | None = None
    for _dev, mnt, fs_type in entries:
        if (
            real_probe == mnt or mnt == "/" or real_probe.startswith(mnt.rstrip("/") + "/")
        ) and len(mnt) >= len(best_mount):
            best_mount = mnt
            best_fs = fs_type
    return best_fs


def _detect_native_os_name() -> Literal["posix", "nt"]:
    """Retorna o identificador canônico de SO (``posix`` ou ``nt``) para atestação G9."""
    return "nt" if os.name == "nt" else "posix"


def detect_native_filesystem_type(path: str) -> str | None:
    """Detecta o tipo de filesystem montado para ``path`` em Linux, macOS e Windows."""
    abs_path = os.path.abspath(path)
    if sys.platform.startswith("linux"):
        return _detect_filesystem_type(abs_path)

    if sys.platform == "darwin":
        return _detect_darwin_filesystem_type(abs_path)

    if os.name == "nt":
        try:
            drive = os.path.splitdrive(abs_path)[0]
            root_path = (drive + "\\") if drive else "\\"
            fs_buf = ctypes.create_unicode_buffer(256)
            ok = ctypes.windll.kernel32.GetVolumeInformationW(  # type: ignore[attr-defined]
                ctypes.c_wchar_p(root_path),
                None,
                0,
                None,
                None,
                None,
                fs_buf,
                len(fs_buf),
            )
            if ok and fs_buf.value:
                return fs_buf.value.strip().lower()
        except (AttributeError, OSError):
            return None

    return _detect_filesystem_type(abs_path)


def collect_native_platform_j_evidence(
    work_dir: str,
    *,
    commit_sha: str,
    verifier_id: str = "ledger-v0617-platform-j-collector",
    signer: PrincipalSignerProtocol | None = None,
    trust_store: AuthorityTrustStoreProtocol | None = None,
    fs_type_detector: FsTypeDetector | None = None,
    fs_override_used: bool = False,
) -> PlatformNativeProbeResult:
    """Coleta evidências nativas ``J1–J12`` em disco real e emite ``PlatformDurabilityEvidence``.

    Detecta o filesystem montado (via ``fs_type_detector`` ou detecção nativa do SO),
    executa travas de kernel e sondas de durabilidade reais e emite
    ``PlatformDurabilityEvidence`` + ``SignedPlatformAttestation`` (quando ``signer`` é
    fornecido). Recusa fail-closed (``BLOCKED`` / ``NOT_ESTABLISHED``) sempre que o
    filesystem não for um dos 4 suportados (``ext4``, ``xfs``, ``apfs``, ``ntfs``) ou
    quando ``fs_override_used=True``.
    """
    if not isinstance(fs_override_used, bool):
        raise IntegrityError("PLATFORM_PROBE_FS_OVERRIDE_USED_MUST_BE_BOOL")
    abs_work = os.path.abspath(work_dir)
    os.makedirs(abs_work, exist_ok=True)
    probe_dir = os.path.join(abs_work, "platform_j_probe")
    os.makedirs(probe_dir, exist_ok=True)

    detector = fs_type_detector if fs_type_detector is not None else detect_native_filesystem_type
    raw_fs = detector(probe_dir)
    fs_norm = raw_fs.strip().lower() if isinstance(raw_fs, str) and raw_fs.strip() else "unknown"
    target_platform_id, fs_supported, fs_reason = classify_g9_filesystem(fs_norm)

    blocking_reasons: list[str] = []
    checks: list[PlatformCheckJResult] = []

    # J1: detecção e classificação fail-closed do filesystem montado
    if fs_override_used:
        j1_state = ChecklistItemState.BLOCKED
        j1_detail = (
            f"Sobrescrita CLI --fs-type-override={fs_norm!r} proibida para promoção G9 "
            f"({G9_CLI_FS_OVERRIDE_FORBIDDEN_FOR_PROMOTION})."
        )
        blocking_reasons.append(G9_CLI_FS_OVERRIDE_FORBIDDEN_FOR_PROMOTION)
        if not fs_supported:
            blocking_reasons.append(fs_reason)
    elif fs_supported:
        j1_state = ChecklistItemState.TESTED_PASS
        j1_detail = f"Filesystem real suportado detectado: {fs_norm} -> {target_platform_id}."
    else:
        j1_state = (
            ChecklistItemState.BLOCKED
            if "BLOCKED_FAIL_CLOSED" in fs_reason
            else ChecklistItemState.NOT_ESTABLISHED
        )
        j1_detail = f"Filesystem {fs_norm!r} recusado para promoção G9 ({fs_reason})."
        blocking_reasons.append(fs_reason)
    checks.append(
        PlatformCheckJResult(
            check_id="J1",
            title="Detecção e elegibilidade G9 do filesystem montado",
            state=j1_state,
            detail=j1_detail,
        )
    )

    # J2: proveniência de caminho e recusa de symlink
    j2_pass = False
    j2_detail = ""
    try:
        safe_probe = os.path.join(probe_dir, "j2_safe.dat")
        assert_safe_path_no_symlinks(safe_probe, allowed_root=probe_dir, label="j2_safe")
        sym_target = os.path.join(probe_dir, "j2_target.dat")
        write_atomic_replace(sym_target, b"j2-target")
        sym_link = os.path.join(probe_dir, "j2_symlink.dat")
        if os.path.lexists(sym_link):
            os.unlink(sym_link)
        os.symlink(sym_target, sym_link)
        try:
            assert_safe_path_no_symlinks(sym_link, allowed_root=probe_dir, label="j2_symlink")
            j2_pass = False
            j2_detail = "Symlink não foi rejeitado."
        except IntegrityError as exc:
            j2_pass = "SYMLINK_COMPONENT_REJECTED" in str(exc)
            j2_detail = "Symlink rejeitado fail-closed por assert_safe_path_no_symlinks()."
        finally:
            if os.path.lexists(sym_link):
                os.unlink(sym_link)
    except OSError as exc:
        j2_pass = False
        j2_detail = f"Erro de SO na sonda J2: {exc}"
    if not j2_pass:
        blocking_reasons.append("J2_SYMLINK_REJECTION_FAILED")
    checks.append(
        PlatformCheckJResult(
            check_id="J2",
            title="Proveniência de caminho e rejeição de symlink",
            state=ChecklistItemState.TESTED_PASS if j2_pass else ChecklistItemState.TESTED_FAIL,
            detail=j2_detail,
        )
    )

    # J3, J4, J5: KernelFileLock real, contenção LOCK_BUSY e estabilidade (st_dev, st_ino)
    lock_file = os.path.join(probe_dir, "j3_j5_probe.lock")
    j3_state = ChecklistItemState.TESTED_FAIL
    j3_detail = ""
    j4_state = ChecklistItemState.TESTED_FAIL
    j4_detail = ""
    j5_state = ChecklistItemState.TESTED_FAIL
    j5_detail = ""

    try:
        with KernelFileLock(lock_file, timeout_sec=1.0, fs_type_detector=detector) as lk:
            if lk.token:
                j3_state = ChecklistItemState.TESTED_PASS
                j3_detail = "KernelFileLock adquirido com emissão de token."
            else:
                j3_detail = "Token de KernelFileLock ausente."
                blocking_reasons.append("J3_KERNEL_LOCK_TOKEN_MISSING")

            # J4: contenção real no mesmo lockfile
            try:
                with KernelFileLock(lock_file, timeout_sec=0.05, fs_type_detector=detector):
                    j4_state = ChecklistItemState.TESTED_FAIL
                    j4_detail = "Segundo KernelFileLock adquiriu trava concorrente indevidamente."
                    blocking_reasons.append("J4_LOCK_CONTENTION_NOT_ENFORCED")
            except IntegrityError as exc:
                if "LOCK_BUSY" in str(exc):
                    j4_state = ChecklistItemState.TESTED_PASS
                    j4_detail = "Contenção LOCK_BUSY confirmada em trava de kernel."
                else:
                    j4_state = ChecklistItemState.TESTED_FAIL
                    j4_detail = f"Erro inesperado na contenção J4: {exc}"
                    blocking_reasons.append("J4_UNEXPECTED_LOCK_ERROR")

            # J5: estabilidade de identidade (st_dev, st_ino)
            st_before = os.lstat(lock_file)
            st_after = os.lstat(lock_file)
            if (st_before.st_dev, st_before.st_ino) == (st_after.st_dev, st_after.st_ino):
                j5_state = ChecklistItemState.TESTED_PASS
                j5_detail = "Identidade (st_dev, st_ino) estável durante retenção da trava."
            else:
                j5_state = ChecklistItemState.TESTED_FAIL
                j5_detail = "Identidade (st_dev, st_ino) divergiu durante retenção."
                blocking_reasons.append("J5_INODE_IDENTITY_MISMATCH")
    except IntegrityError as exc:
        if NETWORK_FILESYSTEM_UNSUPPORTED_FAIL_CLOSED in str(exc):
            j3_state = ChecklistItemState.BLOCKED
            j3_detail = f"KernelFileLock bloqueou filesystem de rede fail-closed: {fs_norm}."
            j4_state = ChecklistItemState.BLOCKED
            j4_detail = "Sonda de contenção bloqueada em filesystem de rede não suportado."
            j5_state = ChecklistItemState.BLOCKED
            j5_detail = "Sonda de estabilidade de inode bloqueada em filesystem de rede."
            blocking_reasons.append(f"J3_J5_BLOCKED_NETWORK_FS:{fs_norm}")
        else:
            j3_detail = f"Falha ao adquirir KernelFileLock: {exc}"
            j4_detail = "Contenção não executada devido à falha em J3."
            j5_detail = "Estabilidade de inode não executada devido à falha em J3."
            blocking_reasons.append("J3_KERNEL_LOCK_FAILED")

    checks.extend(
        [
            PlatformCheckJResult("J3", "Aquisição de trava de kernel real", j3_state, j3_detail),
            PlatformCheckJResult("J4", "Contenção exclusiva LOCK_BUSY", j4_state, j4_detail),
            PlatformCheckJResult(
                "J5", "Estabilidade de inode (st_dev, st_ino)", j5_state, j5_detail
            ),
        ]
    )

    # J6: MultiKernelFileLock sem deadlock em ordem canônica
    j6_pass = False
    j6_detail = ""
    try:
        lk_b = os.path.join(probe_dir, "j6_b.lock")
        lk_a = os.path.join(probe_dir, "j6_a.lock")
        with MultiKernelFileLock([lk_b, lk_a], timeout_sec=1.0):
            j6_pass = True
            j6_detail = "MultiKernelFileLock adquiriu e liberou travas em ordem canônica."
    except IntegrityError as exc:
        j6_pass = False
        j6_detail = f"Falha em MultiKernelFileLock: {exc}"
        blocking_reasons.append("J6_MULTILOCK_FAILED")
    checks.append(
        PlatformCheckJResult(
            "J6",
            "Ordenação determinística MultiKernelFileLock",
            ChecklistItemState.TESTED_PASS if j6_pass else ChecklistItemState.TESTED_FAIL,
            j6_detail,
        )
    )

    # J7: publicação atômica exclusiva write_atomic_exclusive_link + bloqueio de colisão
    j7_pass = False
    j7_detail = ""
    excl_path = os.path.join(probe_dir, "j7_exclusive.bin")
    if os.path.lexists(excl_path):
        os.unlink(excl_path)
    try:
        payload_j7 = b"arkhe-j7-exclusive-durability"
        write_atomic_exclusive_link(excl_path, payload_j7)
        dup_blocked = False
        try:
            write_atomic_exclusive_link(excl_path, b"overwrite-attempt")
        except (FileExistsError, IntegrityError):
            dup_blocked = True
        j7_pass = dup_blocked and sha256_file(excl_path) == sha256_bytes(payload_j7)
        j7_detail = (
            "Publicação exclusiva atômica e recusa de colisão verificadas."
            if j7_pass
            else "Falha na verificação de exclusividade/digest em J7."
        )
    except Exception as exc:
        j7_pass = False
        j7_detail = f"Erro em write_atomic_exclusive_link: {exc}"
    if not j7_pass:
        blocking_reasons.append("J7_ATOMIC_EXCLUSIVE_LINK_FAILED")
    checks.append(
        PlatformCheckJResult(
            "J7",
            "Publicação atômica exclusiva (os.link + fsync)",
            ChecklistItemState.TESTED_PASS if j7_pass else ChecklistItemState.TESTED_FAIL,
            j7_detail,
        )
    )

    # J8: substituição atômica write_atomic_replace + fsync + leitura SHA-256
    j8_pass = False
    j8_detail = ""
    rep_path = os.path.join(probe_dir, "j8_replace.bin")
    try:
        write_atomic_replace(rep_path, b"v1-initial")
        payload_v2 = b"v2-durable-replaced-payload"
        write_atomic_replace(rep_path, payload_v2)
        j8_pass = sha256_file(rep_path) == sha256_bytes(payload_v2)
        j8_detail = (
            "Substituição atômica com fsync e integridade SHA-256 verificada."
            if j8_pass
            else "Digest divergiu após write_atomic_replace."
        )
    except Exception as exc:
        j8_pass = False
        j8_detail = f"Erro em write_atomic_replace: {exc}"
    if not j8_pass:
        blocking_reasons.append("J8_ATOMIC_REPLACE_FAILED")
    checks.append(
        PlatformCheckJResult(
            "J8",
            "Substituição atômica (os.replace + fsync)",
            ChecklistItemState.TESTED_PASS if j8_pass else ChecklistItemState.TESTED_FAIL,
            j8_detail,
        )
    )

    # J9: append durável write_append_fsync + verificação byte a byte
    j9_pass = False
    j9_detail = ""
    app_path = os.path.join(probe_dir, "j9_append.jsonl")
    if os.path.lexists(app_path):
        os.unlink(app_path)
    try:
        chunk_1 = b'{"seq":1}\n'
        chunk_2 = b'{"seq":2}\n'
        write_append_fsync(app_path, chunk_1)
        write_append_fsync(app_path, chunk_2)
        with open(app_path, "rb") as fh:
            j9_pass = fh.read() == (chunk_1 + chunk_2)
        j9_detail = (
            "Append durável com fsync preservou integridade sequencial."
            if j9_pass
            else "Conteúdo divergiu após write_append_fsync."
        )
    except Exception as exc:
        j9_pass = False
        j9_detail = f"Erro em write_append_fsync: {exc}"
    if not j9_pass:
        blocking_reasons.append("J9_APPEND_FSYNC_FAILED")
    checks.append(
        PlatformCheckJResult(
            "J9",
            "Anexo durável (append + fsync)",
            ChecklistItemState.TESTED_PASS if j9_pass else ChecklistItemState.TESTED_FAIL,
            j9_detail,
        )
    )

    # J10: unlink_and_sync com sincronização de diretório pai
    j10_pass = False
    j10_detail = ""
    try:
        unlink_and_sync(app_path)
        j10_pass = not os.path.lexists(app_path)
        j10_detail = (
            "Remoção durável unlink_and_sync() concluída."
            if j10_pass
            else "Arquivo persistiu após unlink_and_sync()."
        )
    except Exception as exc:
        j10_pass = False
        j10_detail = f"Erro em unlink_and_sync: {exc}"
    if not j10_pass:
        blocking_reasons.append("J10_UNLINK_AND_SYNC_FAILED")
    checks.append(
        PlatformCheckJResult(
            "J10",
            "Remoção durável (unlink + sync diretório pai)",
            ChecklistItemState.TESTED_PASS if j10_pass else ChecklistItemState.TESTED_FAIL,
            j10_detail,
        )
    )

    # J11: sonda negativa fail-closed contra NFS/SMB/CIFS
    j11_pass = True
    for net_fs in ("nfs", "nfs4", "smb", "cifs"):

        def _net_fs_detector(_p: str, _fs: str = net_fs) -> str:
            return _fs

        try:
            assert_local_durable_filesystem(probe_dir, fs_type_detector=_net_fs_detector)
            j11_pass = False
        except IntegrityError as exc:
            if NETWORK_FILESYSTEM_UNSUPPORTED_FAIL_CLOSED not in str(exc):
                j11_pass = False
    if not j11_pass:
        blocking_reasons.append("J11_NETWORK_FS_NEGATIVE_PROBE_FAILED")
    checks.append(
        PlatformCheckJResult(
            "J11",
            "Sonda negativa fail-closed para NFS/SMB/CIFS",
            ChecklistItemState.TESTED_PASS if j11_pass else ChecklistItemState.TESTED_FAIL,
            "NFS/NFS4/SMB/CIFS rejeitados fail-closed."
            if j11_pass
            else "Falha na rejeição fail-closed de filesystem de rede.",
        )
    )

    # J12: sonda negativa fail-closed contra filesystems efêmeros/union (overlay/tmpfs)
    j12_pass = True
    for eph_fs in ("overlay", "overlayfs", "tmpfs"):
        plat_id, promotable, _ = classify_g9_filesystem(eph_fs)
        if plat_id is not None or promotable:
            j12_pass = False
    if not j12_pass:
        blocking_reasons.append("J12_EPHEMERAL_FS_NEGATIVE_PROBE_FAILED")
    checks.append(
        PlatformCheckJResult(
            "J12",
            "Sonda negativa fail-closed para overlay/tmpfs em G9",
            ChecklistItemState.TESTED_PASS if j12_pass else ChecklistItemState.TESTED_FAIL,
            "overlay/overlayfs/tmpfs bloqueados fail-closed para promoção G9."
            if j12_pass
            else "Falha no bloqueio fail-closed de overlay/tmpfs.",
        )
    )

    os_name: Literal["posix", "nt"] = _detect_native_os_name()
    result = PlatformNativeProbeResult.build(
        os_name=os_name,
        platform_info=platform.platform(),
        detected_filesystem=fs_norm,
        j1_j12_results=checks,
        commit_sha=commit_sha,
        verifier_id=verifier_id,
        blocking_reasons=blocking_reasons,
        signer=signer,
        fs_override_used=fs_override_used,
    )

    if result.signed_attestation is not None and trust_store is not None:
        verify_platform_attestation(
            result.signed_attestation,
            trust_store,
            expected_os_name=os_name,
            expected_commit_sha=commit_sha,
        )

    return result


# ---------------------------------------------------------------------------
# Ponto de entrada CLI reproduzível (K1–K24 e J1–J12)
# ---------------------------------------------------------------------------


def main(argv: Sequence[str] | None = None) -> int:
    """CLI reproduzível para benchmarks ``K1–K24`` e coleta nativa ``J1–J12``."""
    parser = argparse.ArgumentParser(
        description=(
            "Harness reproduzível de benchmarks/anti-DoS K1–K24 e coletor nativo "
            "de plataforma J1–J12 (LedgerV0616 / G9 / G11)."
        )
    )
    parser.add_argument(
        "--mode",
        choices=("benchmarks", "platform-j", "all"),
        default="all",
        help="Modo de execução: benchmarks (K1–K24), platform-j (J1–J12) ou all.",
    )
    parser.add_argument(
        "--work-dir",
        default=None,
        help="Diretório de trabalho em disco real para execução das sondas.",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        help="Diretório de saída para gravação dos artefatos JSON e MANIFEST.sha256.",
    )
    parser.add_argument(
        "--commit-sha",
        required=True,
        help="Hash SHA do commit git alvo (7–64 caracteres hexadecimais).",
    )
    parser.add_argument(
        "--verifier-id",
        default="arkhe-cli-k1-k24-j1-j12",
        help="Identificador do verificador responsável pela execução.",
    )
    parser.add_argument(
        "--sign-ephemeral",
        action="store_true",
        help="Gera chave Ed25519 efêmera local para assinar SignedPlatformAttestation.",
    )
    parser.add_argument(
        "--emit-trust-store-entry",
        action="store_true",
        help=(
            "Exporta entrada pública Ed25519 (somente chave pública, escopo G9/m4_gate) "
            f"em {PLATFORM_J_TRUST_STORE_ENTRY_FILENAME} para consumo via homologation --trust-store."
        ),
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    out_dir = os.path.abspath(args.output_dir)
    os.makedirs(out_dir, exist_ok=True)
    work_dir = (
        os.path.abspath(args.work_dir)
        if args.work_dir is not None
        else tempfile.mkdtemp(prefix="arkhe_k_j_")
    )

    if args.emit_trust_store_entry and (not args.sign_ephemeral or args.mode == "benchmarks"):
        raise IntegrityError(
            f"{EMIT_TRUST_STORE_ENTRY_REQUIRES_SIGN_EPHEMERAL} "
            f"(mode={args.mode!r}, sign_ephemeral={args.sign_ephemeral!r})"
        )

    exit_code = 0
    if args.mode in ("benchmarks", "all"):
        bench_report = run_benchmarks_k1_k24(
            os.path.join(work_dir, "benchmarks_k1_k24"),
            commit_sha=args.commit_sha,
            verifier_id=args.verifier_id,
        )
        write_atomic_replace(
            os.path.join(out_dir, "benchmarks_k1_k24_report.json"),
            canonical_bytes(bench_report.to_dict()),
        )
        if not bench_report.all_passed:
            exit_code = 1

    if args.mode in ("platform-j", "all"):
        signer: PrincipalSigner | None = None
        ts: AuthorityTrustStore | None = None
        if args.sign_ephemeral:
            safe_verifier = re.sub(r"[^A-Za-z0-9._:-]+", "-", args.verifier_id.strip()).strip("-")[
                :64
            ]
            ephemeral_principal_id = (
                f"cli-platform-j-m4-gate:{safe_verifier}"
                if safe_verifier
                else "cli-platform-j-m4-gate"
            )
            signer = PrincipalSigner.generate(ephemeral_principal_id, "m4_gate")
            ts = AuthorityTrustStore()
            ts.register_principal(
                principal_id=signer.principal_id,
                public_key_hex=signer.public_key_hex(),
                roles=[signer.role],
                active=True,
            )
        probe_result = collect_native_platform_j_evidence(
            os.path.join(work_dir, "platform_j1_j12"),
            commit_sha=args.commit_sha,
            verifier_id=args.verifier_id,
            signer=signer,
            trust_store=ts,
        )
        write_atomic_replace(
            os.path.join(out_dir, "platform_j1_j12_probe.json"),
            canonical_bytes(probe_result.to_dict()),
        )
        if args.emit_trust_store_entry and ts is not None:
            write_atomic_replace(
                os.path.join(out_dir, PLATFORM_J_TRUST_STORE_ENTRY_FILENAME),
                canonical_bytes(ts.to_dict()),
            )
        if not probe_result.g9_promotable:
            exit_code = 1

    write_v0617_sha256_manifest(out_dir)
    return exit_code


__all__ = [
    "BENCHMARK_K1_K24_IDS",
    "EMIT_TRUST_STORE_ENTRY_REQUIRES_SIGN_EPHEMERAL",
    "PLATFORM_J1_J12_IDS",
    "PLATFORM_J_TRUST_STORE_ENTRY_FILENAME",
    "collect_native_platform_j_evidence",
    "detect_native_filesystem_type",
    "detect_quadratic_regression",
    "main",
    "run_benchmarks_k1_k24",
]

if __name__ == "__main__":
    raise SystemExit(main())
