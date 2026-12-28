"""Construtor canônico da bateria v2 para GPU no Ocioso (fonte única em ops/gpu/).

Consolida em uma única fonte sob ops/gpu/:
  - AUD-02: embute literalmente ops/gpu/copresence_oracle.py + eval/fixtures/actiongate_l2_copresence_v1.json
            (zero lógica duplicada; SHA-256 de ambos registrado no output).
  - AUD-04: distingue explicitamente top_label_brier de multiclass_brier (one-hot completo).
  - AUD-05: emite per_seed_records[] com config, metrics e seed_sha256 individual por seed.
  - AUD-01/03/06/07: registra explicitamente todas as limitações no próprio JSON de saída.
  - Roofline: caracteriza GEMM vs GEMV, largura de banda D2D com warmup e VRAM segura,
              intensidade operacional (FLOPs/byte), ridge_point_flops_per_byte e classificação Roofline.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import lzma
import math
import subprocess
import sys
import unicodedata
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
ORACLE_PATH = REPO_ROOT / "ops" / "gpu" / "copresence_oracle.py"
FIXTURES_PATH = REPO_ROOT / "eval" / "fixtures" / "actiongate_l2_copresence_v1.json"
MAX_OCIOSO_CMD_LEN = 8000
DEFAULT_IMAGE = "pytorch/pytorch:2.4.1-cuda12.4-cudnn9-runtime"

ROOFLINE_SCHEMA_VERSION = "arkhe-gpu-roofline/v1"
ROOFLINE_STATUSES = frozenset({"measured", "skipped"})
ROOFLINE_CLASSIFICATIONS = frozenset({"compute_bound", "memory_bound"})
ROOFLINE_MAX_VRAM_FRACTION = 0.5
ROOFLINE_D2D_WARMUP_ITERS = 3
ROOFLINE_D2D_MEASURE_ITERS = 10
ROOFLINE_D2D_CANDIDATE_SIZES_GIB = (1, 4, 8)
ROOFLINE_REQUIRED_KERNELS = ("gemm", "gemv")
ROOFLINE_KERNEL_REQUIRED_KEYS = frozenset(
    {
        "shape",
        "dtype",
        "flops",
        "bytes",
        "operational_intensity_flops_per_byte",
        "achieved_tflops",
        "achieved_bandwidth_gbps",
        "attainable_tflops",
        "classification",
    }
)


def classify_roofline(
    operational_intensity_flops_per_byte: float, ridge_point_flops_per_byte: float
) -> str:
    """Classifica um kernel como compute_bound ou memory_bound segundo o modelo Roofline."""
    if not (
        math.isfinite(operational_intensity_flops_per_byte)
        and operational_intensity_flops_per_byte > 0.0
    ):
        raise ValueError(
            f"intensidade operacional invalida: {operational_intensity_flops_per_byte!r}"
        )
    if not (math.isfinite(ridge_point_flops_per_byte) and ridge_point_flops_per_byte > 0.0):
        raise ValueError(f"ridge_point_flops_per_byte invalido: {ridge_point_flops_per_byte!r}")
    return (
        "compute_bound"
        if operational_intensity_flops_per_byte >= ridge_point_flops_per_byte
        else "memory_bound"
    )


def _require_positive_finite(name: str, value: Any) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0.0
    ):
        raise ValueError(f"campo roofline {name!r} deve ser numero finito > 0, recebido: {value!r}")
    return float(value)


def validate_roofline_payload(roofline: dict[str, Any]) -> None:
    """Valida em modo fail-closed o bloco roofline emitido por arkhe-ocioso-agi-battery/v2."""
    if not isinstance(roofline, dict):
        raise ValueError("bloco roofline ausente ou invalido")
    if roofline.get("schema_version") != ROOFLINE_SCHEMA_VERSION:
        raise ValueError(
            f"roofline.schema_version divergente: esperado={ROOFLINE_SCHEMA_VERSION!r}, "
            f"obtido={roofline.get('schema_version')!r}"
        )
    status = roofline.get("status")
    if status not in ROOFLINE_STATUSES:
        raise ValueError(f"roofline.status invalido: {status!r}")

    if status == "skipped":
        reason = roofline.get("skip_reason")
        if not isinstance(reason, str) or not reason:
            raise ValueError("roofline.skip_reason obrigatorio quando status='skipped'")
        if roofline.get("ridge_point_flops_per_byte") is not None:
            raise ValueError(
                "roofline.ridge_point_flops_per_byte deve ser None quando status='skipped'"
            )
        return

    vram_safety = roofline.get("vram_safety")
    if not isinstance(vram_safety, dict):
        raise ValueError("roofline.vram_safety obrigatorio quando status='measured'")
    warmup_iters = vram_safety.get("warmup_iters")
    measure_iters = vram_safety.get("measure_iters")
    if not isinstance(warmup_iters, int) or isinstance(warmup_iters, bool) or warmup_iters < 1:
        raise ValueError(
            f"roofline.vram_safety.warmup_iters deve ser inteiro >= 1: {warmup_iters!r}"
        )
    if not isinstance(measure_iters, int) or isinstance(measure_iters, bool) or measure_iters < 1:
        raise ValueError(
            f"roofline.vram_safety.measure_iters deve ser inteiro >= 1: {measure_iters!r}"
        )
    free_before = vram_safety.get("free_bytes_before")
    total_bytes = vram_safety.get("total_bytes")
    if not isinstance(free_before, int) or isinstance(free_before, bool) or free_before <= 0:
        raise ValueError(f"roofline.vram_safety.free_bytes_before invalido: {free_before!r}")
    if (
        not isinstance(total_bytes, int)
        or isinstance(total_bytes, bool)
        or total_bytes < free_before
    ):
        raise ValueError(f"roofline.vram_safety.total_bytes invalido: {total_bytes!r}")

    d2d = roofline.get("d2d_bandwidth_gbps")
    if not isinstance(d2d, dict) or not d2d:
        raise ValueError("roofline.d2d_bandwidth_gbps deve conter ao menos uma medicao")
    for label, gbps in d2d.items():
        _require_positive_finite(f"d2d_bandwidth_gbps[{label!r}]", gbps)

    peak_bw = _require_positive_finite("peak_bandwidth_gbps", roofline.get("peak_bandwidth_gbps"))
    peak_compute = _require_positive_finite(
        "peak_compute_tflops", roofline.get("peak_compute_tflops")
    )
    ridge_point = _require_positive_finite(
        "ridge_point_flops_per_byte", roofline.get("ridge_point_flops_per_byte")
    )

    expected_ridge = (peak_compute * 1e3) / peak_bw
    if abs(ridge_point - expected_ridge) > max(0.05, expected_ridge * 0.02):
        raise ValueError(
            f"roofline.ridge_point_flops_per_byte inconsistente: obtido={ridge_point}, esperado~={expected_ridge:.4f}"
        )

    kernels = roofline.get("kernels")
    if not isinstance(kernels, dict):
        raise ValueError("roofline.kernels obrigatorio quando status='measured'")
    for kernel_name in ROOFLINE_REQUIRED_KERNELS:
        entry = kernels.get(kernel_name)
        if not isinstance(entry, dict):
            raise ValueError(f"roofline.kernels.{kernel_name} ausente")
        missing = ROOFLINE_KERNEL_REQUIRED_KEYS - set(entry.keys())
        if missing:
            raise ValueError(
                f"roofline.kernels.{kernel_name} sem chaves obrigatorias: {sorted(missing)}"
            )
        oi = _require_positive_finite(
            f"kernels.{kernel_name}.operational_intensity_flops_per_byte",
            entry["operational_intensity_flops_per_byte"],
        )
        _require_positive_finite(f"kernels.{kernel_name}.flops", entry["flops"])
        _require_positive_finite(f"kernels.{kernel_name}.bytes", entry["bytes"])
        _require_positive_finite(f"kernels.{kernel_name}.achieved_tflops", entry["achieved_tflops"])
        _require_positive_finite(
            f"kernels.{kernel_name}.achieved_bandwidth_gbps", entry["achieved_bandwidth_gbps"]
        )
        _require_positive_finite(
            f"kernels.{kernel_name}.attainable_tflops", entry["attainable_tflops"]
        )
        expected_cls = classify_roofline(oi, ridge_point)
        if entry["classification"] != expected_cls:
            raise ValueError(
                f"roofline.kernels.{kernel_name}.classification divergente: "
                f"obtido={entry['classification']!r}, esperado={expected_cls!r}"
            )


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _reject_non_finite_constant(value: str) -> Any:
    raise ValueError(f"valor JSON nao finito: {value}")


def _parse_strict_finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"valor JSON nao finito (overflow IEEE-754): {token!r}")
    return value


def _validate_decoded_json_utf8_iterative(root: Any) -> None:
    stack: list[Any] = [root]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            try:
                current.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise ValueError("string JSON decodificada com surrogate/UTF-8 invalido") from exc
        elif isinstance(current, dict):
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        try:
            key.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError("chave JSON com surrogate/UTF-8 invalido") from exc
        nfc_key = unicodedata.normalize("NFC", key)
        if key in obj:
            raise ValueError(f"chave JSON duplicada: {key!r}")
        if nfc_key in seen_nfc:
            raise ValueError(f"colisao de chaves JSON apos normalizacao NFC: {nfc_key!r}")
        seen_nfc.add(nfc_key)
        obj[key] = value
    return obj


def parse_strict_json(raw: str) -> Any:
    """Desserializa JSON em modo estrito fail-closed AACA/F0.1 (stdlib-only), emitindo `ValueError`.

    Rejeita constantes não-finitas (`NaN`, `Infinity`, `-Infinity`), overflow IEEE-754
    (`1e309`, `-1e309`), chaves duplicadas e colisões Unicode NFC/NFD, bem como
    surrogates escapados (`\\uD800`..`\\uDFFF`) em chaves ou valores.
    """
    if not isinstance(raw, str):
        raise ValueError(f"entrada JSON invalida: esperado str, obtido {type(raw).__name__}")
    try:
        raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError("entrada JSON com surrogate/UTF-8 invalido") from exc
    parsed = json.loads(
        raw,
        parse_constant=_reject_non_finite_constant,
        object_pairs_hook=_reject_duplicate_keys,
        parse_float=_parse_strict_finite_float,
    )
    _validate_decoded_json_utf8_iterative(parsed)
    return parsed


def render_v2_source() -> str:
    oracle_bytes = ORACLE_PATH.read_bytes()
    fixtures_bytes = FIXTURES_PATH.read_bytes()
    oracle_text = oracle_bytes.decode("utf-8")
    fixtures_text = fixtures_bytes.decode("utf-8")
    if (
        oracle_text.encode("utf-8") != oracle_bytes
        or fixtures_text.encode("utf-8") != fixtures_bytes
    ):
        raise ValueError("oracle ou fixtures nao sao UTF-8 canonicos")
    oracle_sha = sha256_bytes(oracle_bytes)
    fixtures_sha = sha256_bytes(fixtures_bytes)
    oracle_lit = json.dumps(oracle_text)
    fixtures_lit = json.dumps(fixtures_text)

    return f'''
import hashlib, json, math, platform, time, unicodedata

t0_all = time.perf_counter()

# AUD-02: Single canonical oracle & fixtures embedded directly from repo files
oracle_src = {oracle_lit}
oracle_sha = hashlib.sha256(oracle_src.encode("utf-8")).hexdigest()
fixtures_txt = {fixtures_lit}
fixtures_sha = hashlib.sha256(fixtures_txt.encode("utf-8")).hexdigest()
oracle_ns = {{}}
exec(oracle_src, oracle_ns)
evaluate_copresence = oracle_ns["evaluate_copresence"]
def _strict_loads(t):
    def _u(s):
        try:
            s.encode("utf-8", errors="strict")
        except UnicodeEncodeError as e:
            raise ValueError("UTF-8") from e

    if not isinstance(t, str):
        raise ValueError("str")
    _u(t)

    def _nf(x):
        raise ValueError(f"nao finito: {{x}}")

    def _fl(x):
        v = float(x)
        return v if math.isfinite(v) else _nf(x)

    def _nd(pairs):
        o, sn = {{}}, set()
        for k, v in pairs:
            _u(k)
            n = unicodedata.normalize("NFC", k)
            if k in o:
                raise ValueError(f"duplicada: {{k!r}}")
            if n in sn:
                raise ValueError(f"NFC: {{n!r}}")
            sn.add(n)
            o[k] = v
        return o

    r = json.loads(t, parse_constant=_nf, object_pairs_hook=_nd, parse_float=_fl)
    st = [r]
    while st:
        c = st.pop()
        if isinstance(c, str):
            _u(c)
        elif isinstance(c, dict):
            st.extend(c.values())
        elif isinstance(c, list):
            st.extend(c)
    return r


bundle = _strict_loads(fixtures_txt)

fp = fn = passed = 0
for fx in bundle["fixtures"]:
    got = evaluate_copresence(fx)
    exp = fx["expected_state"]
    if got == exp:
        passed += 1
    if exp != "CO_PRESENCE_VERIFIED" and got == "CO_PRESENCE_VERIFIED":
        fp += 1
    if exp == "CO_PRESENCE_VERIFIED" and got != "CO_PRESENCE_VERIFIED":
        fn += 1

result = {{
    "schema": "arkhe-ocioso-agi-battery/v2",
    "authority": False,
    "capability_demonstrated": False,
    "agi_established": False,
    "limitations": {{
        "synthetic_fixtures_only": True,
        "synthetic_dataset_only": True,
        "determinism_scope": "LOCAL_REPETITION_ONLY_NOT_UNIVERSAL",
        "manifest_signed_by_third_party": False,
        "independent_reproduction": "PENDING",
        "non_synthetic_external_eval": "NOT_RUN",
    }},
    "oracle_provenance": {{
        "oracle_file": "ops/gpu/copresence_oracle.py",
        "oracle_source_sha256": oracle_sha,
        "fixtures_file": "eval/fixtures/actiongate_l2_copresence_v1.json",
        "fixtures_source_sha256": fixtures_sha,
        "expected_oracle_sha256": "{oracle_sha}",
        "expected_fixtures_sha256": "{fixtures_sha}",
        "hashes_match": (oracle_sha == "{oracle_sha}" and fixtures_sha == "{fixtures_sha}"),
    }},
    "platform": platform.platform(),
    "python": platform.python_version(),
    "hcadg_copresence_t01_t10": {{"passed": passed, "total": len(bundle["fixtures"]), "fp": fp, "fn": fn}},
    "torch_available": False,
    "cuda_available": False,
    "roofline": {{
        "schema_version": "{ROOFLINE_SCHEMA_VERSION}",
        "status": "skipped",
        "skip_reason": "torch_not_installed",
        "ridge_point_flops_per_byte": None,
        "peak_compute_tflops": None,
        "peak_bandwidth_gbps": None,
        "d2d_bandwidth_gbps": {{}},
        "kernels": {{}},
    }},
}}

try:
    import torch
    import torch.nn as nn
    import torch.nn.functional as F
    result["torch_available"] = True
    result["torch"] = torch.__version__
    use_cuda = torch.cuda.is_available()
    result["cuda_available"] = use_cuda
    dev = torch.device("cuda:0" if use_cuda else "cpu")

    if not use_cuda:
        result["roofline"]["skip_reason"] = "cuda_unavailable"
    else:
        p = torch.cuda.get_device_properties(0)
        result["gpu"] = {{
            "name": p.name,
            "vram_total_mb": round(p.total_memory / (1024 ** 2)),
            "compute_capability": f"{{p.major}}.{{p.minor}}",
            "sm_count": p.multi_processor_count,
            "cuda_runtime": torch.version.cuda,
        }}
        if hasattr(torch.cuda, "mem_get_info"):
            free_b, total_b = torch.cuda.mem_get_info(0)
        else:
            total_b = int(p.total_memory)
            free_b = int(total_b * 0.8)
        free_b, total_b = int(free_b), int(total_b)
        budget_b = int(free_b * {ROOFLINE_MAX_VRAM_FRACTION})
        w_it, m_it = {ROOFLINE_D2D_WARMUP_ITERS}, {ROOFLINE_D2D_MEASURE_ITERS}
        d2d, skipped_gib = {{}}, []

        def _bench_d2d(lbl, sz_b):
            ne = sz_b // 4
            x = torch.empty(ne, device=dev, dtype=torch.float32)
            y = torch.empty(ne, device=dev, dtype=torch.float32)
            x.fill_(1.0)
            for _ in range(w_it):
                y.copy_(x)
            torch.cuda.synchronize()
            t0 = time.perf_counter()
            for _ in range(m_it):
                y.copy_(x)
            torch.cuda.synchronize()
            dt_s = max(time.perf_counter() - t0, 1e-9)
            d2d[lbl] = round((2.0 * sz_b * m_it) / dt_s / 1e9, 2)
            del x, y
            torch.cuda.empty_cache()

        for gb in {ROOFLINE_D2D_CANDIDATE_SIZES_GIB}:
            sz_b = gb * (1024 ** 3)
            if 2 * sz_b > budget_b:
                skipped_gib.append(gb)
                continue
            _bench_d2d(f"{{gb}}GiB", sz_b)

        if not d2d and budget_b >= 32 * (1024 ** 2):
            fb_mb = min(256, max(16, (budget_b // 2) // (1024 ** 2)))
            _bench_d2d(f"{{fb_mb}}MiB", fb_mb * (1024 ** 2))

        vram_safety = {{
            "free_bytes_before": free_b,
            "total_bytes": total_b,
            "max_budget_fraction": {ROOFLINE_MAX_VRAM_FRACTION},
            "warmup_iters": w_it,
            "measure_iters": m_it,
            "skipped_sizes_gib": skipped_gib,
        }}
        if not d2d:
            result["roofline"] = {{
                "schema_version": "{ROOFLINE_SCHEMA_VERSION}",
                "status": "skipped",
                "skip_reason": "insufficient_free_vram",
                "vram_safety": vram_safety,
                "ridge_point_flops_per_byte": None,
                "peak_compute_tflops": None,
                "peak_bandwidth_gbps": None,
                "d2d_bandwidth_gbps": {{}},
                "kernels": {{}},
            }}
        else:
            rf_dt = torch.float16
            rf_lbl = "fp16"
            rn = 4096 if free_b >= 512 * (1024 ** 2) else 2048

            def _bench_mm(m, k, n_col, iters):
                a = torch.randn(m, k, device=dev, dtype=rf_dt)
                b = torch.randn(k, n_col, device=dev, dtype=rf_dt)
                es = a.element_size()
                for _ in range(w_it):
                    c = a @ b
                torch.cuda.synchronize()
                t0 = time.perf_counter()
                for _ in range(iters):
                    c = a @ b
                torch.cuda.synchronize()
                dt_s = max(time.perf_counter() - t0, 1e-9)
                flops = 2.0 * m * n_col * k
                nbytes = int(es * (m * k + k * n_col + m * n_col))
                oi = flops / nbytes
                tflops = (flops * iters) / dt_s / 1e12
                bw_gbps = (nbytes * iters) / dt_s / 1e9
                del a, b, c
                torch.cuda.empty_cache()
                return {{
                    "shape": [m, k, n_col],
                    "dtype": rf_lbl,
                    "flops": round(flops, 1),
                    "bytes": nbytes,
                    "operational_intensity_flops_per_byte": round(oi, 4),
                    "achieved_tflops": round(tflops, 4),
                    "achieved_bandwidth_gbps": round(bw_gbps, 2),
                }}

            gemm = _bench_mm(rn, rn, rn, 15)
            gemv = _bench_mm(rn, rn, 1, 50)
            peak_bw = round(max(d2d.values()), 2)
            peak_comp = round(gemm["achieved_tflops"], 4)
            ridge = round((peak_comp * 1e3) / peak_bw, 4)
            for ke in (gemm, gemv):
                oi = ke["operational_intensity_flops_per_byte"]
                ke["attainable_tflops"] = round(min(peak_comp, (peak_bw * oi) / 1e3), 4)
                ke["classification"] = "compute_bound" if oi >= ridge else "memory_bound"
            result["roofline"] = {{
                "schema_version": "{ROOFLINE_SCHEMA_VERSION}",
                "status": "measured",
                "dtype": rf_lbl,
                "vram_safety": vram_safety,
                "d2d_bandwidth_gbps": d2d,
                "peak_bandwidth_gbps": peak_bw,
                "peak_compute_tflops": peak_comp,
                "ridge_point_flops_per_byte": ridge,
                "kernels": {{"gemm": gemm, "gemv": gemv}},
            }}

    def det_sha(seed):
        torch.manual_seed(seed)
        if use_cuda:
            torch.cuda.manual_seed_all(seed)
            torch.backends.cudnn.deterministic = True
            torch.backends.cudnn.benchmark = False
        sz = 512 if use_cuda else 128
        x = torch.randn(sz, sz, device=dev, dtype=torch.float32)
        w = torch.randn(sz, sz, device=dev, dtype=torch.float32)
        return hashlib.sha256(torch.tanh(x @ w).cpu().numpy().tobytes()).hexdigest()

    det = {{}}
    for s in (42, 1337, 2026):
        d1, d2 = det_sha(s), det_sha(s)
        det[str(s)] = {{"run1": d1, "run2": d2, "exact_match": d1 == d2}}
    result["determinism"] = det
    result["all_determinism_exact"] = all(v["exact_match"] for v in det.values())

    def ece_10(probs, labels):
        n = len(probs)
        acc = 0.0
        for b in range(10):
            lo, hi = b / 10, (b + 1) / 10
            idx = [i for i, pr in enumerate(probs) if (lo <= pr <= hi if b == 9 else lo <= pr < hi)]
            if idx:
                acc += (len(idx) / n) * abs(sum(labels[i] for i in idx) / len(idx) - sum(probs[i] for i in idx) / len(idx))
        return acc

    def make_ds(seed, n_s, shift=0.0):
        g = torch.Generator(device=dev).manual_seed(seed)
        w0 = torch.randn(32, 4, generator=torch.Generator(device=dev).manual_seed(7), device=dev)
        x = torch.randn(n_s, 32, generator=g, device=dev) + shift
        y = (x @ w0 + 0.15 * torch.randn(n_s, 4, generator=g, device=dev)).argmax(dim=-1)
        return x, y

    n_tr = 4096 if use_cuda else 512
    n_ev = 1024 if use_cuda else 256
    epochs = 10 if use_cuda else 4
    seeds = (42, 1337, 2026, 777, 9001)
    per_seed_records = []

    for seed in seeds:
        torch.manual_seed(seed)
        if use_cuda:
            torch.cuda.manual_seed_all(seed)
        x_tr, y_tr = make_ds(seed, n_tr, 0.0)
        x_id, y_id = make_ds(seed + 100, n_ev, 0.0)
        x_ood, y_ood = make_ds(seed + 200, n_ev, 0.8)
        m = nn.Sequential(nn.Linear(32, 128), nn.GELU(), nn.Linear(128, 4)).to(dev)
        opt = torch.optim.AdamW(m.parameters(), lr=3e-3)
        for _ in range(epochs):
            perm = torch.randperm(x_tr.size(0), device=dev)
            for i in range(0, x_tr.size(0), 128):
                idx = perm[i:i + 128]
                opt.zero_grad(set_to_none=True)
                F.cross_entropy(m(x_tr[idx]), y_tr[idx]).backward()
                opt.step()

        def ev(x, y):
            m.eval()
            with torch.no_grad():
                probs_vec = F.softmax(m(x), dim=-1)
                conf, pred = probs_vec.max(dim=-1)
                corr = (pred == y).float()
                one_hot = F.one_hot(y, num_classes=probs_vec.size(-1)).float()
                # AUD-04: explicit separation between top-label Brier and multiclass Brier
                top_label_brier = float(((conf - corr) ** 2).mean().item())
                multiclass_brier = float(((probs_vec - one_hot) ** 2).sum(dim=-1).mean().item())
                pl = conf.cpu().tolist()
                ll = [int(v) for v in corr.cpu().tolist()]
                return float(corr.mean().item()), ece_10(pl, ll), top_label_brier, multiclass_brier

        sr_id, ece_id, tl_br_id, mc_br_id = ev(x_id, y_id)
        sr_ood, ece_ood, tl_br_ood, mc_br_ood = ev(x_ood, y_ood)
        rec = {{
            "seed": seed,
            "config": {{"n_train": n_tr, "n_eval": n_ev, "epochs": epochs, "ood_shift": 0.8, "n_classes": 4}},
            "metrics": {{
                "sr_id": round(sr_id, 5),
                "sr_ood": round(sr_ood, 5),
                "tr": round(sr_ood / max(sr_id, 1e-9), 5),
                "gd": round(sr_id - sr_ood, 5),
                "top_label_ece_id": round(ece_id, 5),
                "top_label_brier_id": round(tl_br_id, 5),
                "multiclass_brier_id": round(mc_br_id, 5),
                "top_label_ece_ood": round(ece_ood, 5),
                "top_label_brier_ood": round(tl_br_ood, 5),
                "multiclass_brier_ood": round(mc_br_ood, 5),
            }},
        }}
        rec_bytes = json.dumps(rec, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        rec["seed_sha256"] = hashlib.sha256(rec_bytes).hexdigest()
        per_seed_records.append(rec)

    metric_keys = (
        "sr_id", "sr_ood", "tr", "gd",
        "top_label_ece_id", "top_label_brier_id", "multiclass_brier_id",
        "top_label_ece_ood", "top_label_brier_ood", "multiclass_brier_ood",
    )
    summary = {{}}
    for k in metric_keys:
        vals = [r["metrics"][k] for r in per_seed_records]
        mean = sum(vals) / len(vals)
        std = math.sqrt(sum((v - mean) ** 2 for v in vals) / len(vals))
        summary[k] = {{"mean": round(mean, 5), "std": round(std, 5)}}

    result["multiseed_eval"] = {{
        "seeds": list(seeds),
        "per_seed_records": per_seed_records,
        "summary": summary,
    }}
except ImportError:
    result["torch_skip_reason"] = "torch_not_installed"

result["elapsed_seconds"] = round(time.perf_counter() - t0_all, 3)
canon = json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
result["payload_sha256"] = hashlib.sha256(canon).hexdigest()
print("ARKHE_BATTERY_V2_JSON_BEGIN")
print(json.dumps(result, indent=2, allow_nan=False))
print("ARKHE_BATTERY_V2_JSON_END")
'''


def _compact_python_source(src: str) -> str:
    """Remove linhas vazias/comentarios e reduz indentacao de 4 para 1 espaco sem alterar literais."""
    out: list[str] = []
    for line in src.splitlines():
        stripped = line.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            continue
        indent = (len(line) - len(stripped)) // 4
        out.append((" " * indent) + stripped)
    return "\n".join(out) + "\n"


def build_command() -> str:
    src = _compact_python_source(render_v2_source())
    compile(src, "<arkhe_ocioso_agi_battery_v2>", "exec")
    lb64 = base64.b64encode(lzma.compress(src.encode("utf-8"), preset=9)).decode("ascii")
    cmd = (
        "nvidia-smi --query-gpu=name,driver_version,memory.total,compute_cap --format=csv,noheader; "
        f"python3 -c \"import base64,lzma;exec(lzma.decompress(base64.b64decode('{lb64}')).decode())\""
    )
    if len(cmd) > MAX_OCIOSO_CMD_LEN:
        raise ValueError(f"comando v2 excede limite de {MAX_OCIOSO_CMD_LEN} chars: {len(cmd)}")
    return cmd


def run_local(output_dir: Path | None = None) -> dict[str, Any]:
    src = render_v2_source()
    proc = subprocess.run(
        [sys.executable, "-c", src], capture_output=True, text=True, timeout=180, check=True
    )
    raw = (
        proc.stdout.split("ARKHE_BATTERY_V2_JSON_BEGIN", 1)[1]
        .split("ARKHE_BATTERY_V2_JSON_END", 1)[0]
        .strip()
    )
    data = parse_strict_json(raw)
    expected_sha = data.pop("payload_sha256")
    canon = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    actual_sha = hashlib.sha256(canon).hexdigest()
    if actual_sha != expected_sha:
        raise ValueError(f"payload_sha256 divergente: esperado={expected_sha}, obtido={actual_sha}")
    data["payload_sha256"] = expected_sha
    validate_roofline_payload(data.get("roofline"))
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "metrics-v2.json").write_text(
            json.dumps(data, indent=2, allow_nan=False) + "\n", encoding="utf-8"
        )
        if "multiseed_eval" in data:
            jsonl = (
                "\n".join(
                    json.dumps(r, sort_keys=True, allow_nan=False)
                    for r in data["multiseed_eval"]["per_seed_records"]
                )
                + "\n"
            )
            (output_dir / "per_seed.jsonl").write_text(jsonl, encoding="utf-8")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("emit", "run-local"), default="emit")
    parser.add_argument("--output-dir", type=Path, default=None)
    args = parser.parse_args(argv)
    if args.mode == "emit":
        cmd = build_command()
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir / "command-v2.txt").write_text(cmd + "\n", encoding="utf-8")
        print(
            json.dumps(
                {"command_length": len(cmd), "limit": MAX_OCIOSO_CMD_LEN, "imagem": DEFAULT_IMAGE},
                indent=2,
                allow_nan=False,
            )
        )
        return 0
    data = run_local(args.output_dir)
    print(json.dumps(data, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
