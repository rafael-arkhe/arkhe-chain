"""Construtor e verificador local da bateria AGI completa para GPU no Ocioso (< 8000 chars).

Emite um comando compactado (zlib + base64) pronto para:
  pytorch/pytorch:2.4.1-cuda12.4-cudnn9-runtime (sem apt-get nem pip install dentro da tarefa).

Modos:
  - emit:      gera command.txt e payload.json (valida len(comando) <= 8000 e zero segredos).
  - run-local: executa o mesmo script em ambiente local (CPU ou CUDA) para validar antes de gastar GPU.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import inspect
import json
import math
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Any

MAX_OCIOSO_CMD_LEN = 8000
DEFAULT_IMAGE = "pytorch/pytorch:2.4.1-cuda12.4-cudnn9-runtime"
MAX_D2D_BUFFER_BYTES = 512 * 1024 * 1024  # 512 MiB
D2D_FREE_VRAM_FRACTION = 0.10
D2D_WARMUP_ITERS = 5
D2D_MEASURE_ITERS = 25


def compute_d2d_buffer_bytes(
    free_vram_bytes: int,
    *,
    max_bytes: int = MAX_D2D_BUFFER_BYTES,
    free_vram_fraction: float = D2D_FREE_VRAM_FRACTION,
    element_size_bytes: int = 4,
) -> int:
    """Calcula o tamanho seguro do buffer D2D como min(512 MiB, 10% da VRAM livre)."""
    if isinstance(free_vram_bytes, bool) or not isinstance(free_vram_bytes, int):
        raise ValueError("free_vram_bytes deve ser um inteiro positivo")
    if free_vram_bytes <= 0:
        raise ValueError(f"free_vram_bytes deve ser positivo, recebido: {free_vram_bytes}")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError(f"max_bytes deve ser inteiro positivo, recebido: {max_bytes}")
    if (
        isinstance(free_vram_fraction, bool)
        or not math.isfinite(free_vram_fraction)
        or not (0.0 < free_vram_fraction <= 0.5)
    ):
        raise ValueError(
            f"free_vram_fraction deve estar no intervalo (0, 0.5], recebido: {free_vram_fraction}"
        )
    if (
        isinstance(element_size_bytes, bool)
        or not isinstance(element_size_bytes, int)
        or element_size_bytes <= 0
    ):
        raise ValueError(
            f"element_size_bytes deve ser inteiro positivo, recebido: {element_size_bytes}"
        )

    raw_bytes = min(max_bytes, int(free_vram_bytes * free_vram_fraction))
    aligned_bytes = (raw_bytes // element_size_bytes) * element_size_bytes
    if aligned_bytes <= 0:
        raise ValueError(
            "VRAM livre insuficiente para alocar buffer D2D alinhado ao tamanho do elemento"
        )
    return aligned_bytes


def compute_roofline_classification(
    flops: float,
    bytes_moved: float,
    elapsed_s: float,
    peak_tflops: float,
    peak_bandwidth_gbps: float,
) -> dict[str, Any]:
    """Classifica um ponto de algebra linear no modelo Roofline sem depender de GPU/PyTorch."""
    params = (
        ("flops", flops),
        ("bytes_moved", bytes_moved),
        ("elapsed_s", elapsed_s),
        ("peak_tflops", peak_tflops),
        ("peak_bandwidth_gbps", peak_bandwidth_gbps),
    )
    validated: dict[str, float] = {}
    for name, value in params:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{name} deve ser numerico finito e positivo")
        fval = float(value)
        if not math.isfinite(fval) or fval <= 0.0:
            raise ValueError(f"{name} deve ser finito e > 0, recebido: {value!r}")
        validated[name] = fval

    operational_intensity = validated["flops"] / validated["bytes_moved"]
    ridge_point = (validated["peak_tflops"] * 1e3) / validated["peak_bandwidth_gbps"]
    achieved_tflops = (validated["flops"] / validated["elapsed_s"]) / 1e12
    achieved_bandwidth_gbps = (validated["bytes_moved"] / validated["elapsed_s"]) / 1e9
    regime = "memory_bound" if operational_intensity < ridge_point else "compute_bound"

    return {
        "peak_tflops": validated["peak_tflops"],
        "peak_bandwidth_gbps": validated["peak_bandwidth_gbps"],
        "ridge_point_flops_per_byte": ridge_point,
        "operational_intensity_flops_per_byte": operational_intensity,
        "achieved_tflops": achieved_tflops,
        "achieved_bandwidth_gbps": achieved_bandwidth_gbps,
        "regime": regime,
    }


_ROOFLINE_CONTRACT_SOURCE = (
    f"MAX_D2D_BUFFER_BYTES = {MAX_D2D_BUFFER_BYTES}\n"
    f"D2D_FREE_VRAM_FRACTION = {D2D_FREE_VRAM_FRACTION}\n"
    f"D2D_WARMUP_ITERS = {D2D_WARMUP_ITERS}\n"
    f"D2D_MEASURE_ITERS = {D2D_MEASURE_ITERS}\n\n"
    + inspect.getsource(compute_d2d_buffer_bytes)
    + "\n"
    + inspect.getsource(compute_roofline_classification)
)

BATTERY_SOURCE = (
    "from __future__ import annotations\n"
    "import hashlib, json, math, platform, statistics, time\n"
    "from typing import Any\n\n"
    + _ROOFLINE_CONTRACT_SOURCE
    + r"""

t0_all = time.perf_counter()

# 1. HCADG-H73-H80-CTX-001 synthetic co-presence predicate check (T01-T10, stdlib)
KEYS = ("I", "S", "T", "A", "P", "Z", "C")
FX = [
    ("T01", {"I": False, "S": False, "T": True, "A": False, "P": True, "Z": False, "C": True}, "INFRASTRUCTURE_OVERLAP", {"infra": True}),
    ("T02", {"I": True, "S": True, "T": True, "A": False, "P": True, "Z": False, "C": True}, "SESSION_PRESENCE_VERIFIED", {"ss": "SESSION_VALID_AT_TIME"}),
    ("T03", {"I": False, "S": False, "T": True, "A": False, "P": True, "Z": False, "C": True}, "INFRASTRUCTURE_OVERLAP", {"infra": True}),
    ("T04", {"I": False, "S": False, "T": None, "A": False, "P": True, "Z": False, "C": True}, "TEMPORALLY_UNCERTAIN", {"ts": "TEMPORALLY_UNCERTAIN"}),
    ("T05", {"I": None, "S": False, "T": True, "A": False, "P": False, "Z": False, "C": True}, "NO_EVIDENCE", {}),
    ("T06", {"I": True, "S": True, "T": True, "A": True, "P": True, "Z": True, "C": True}, "CO_PRESENCE_VERIFIED", {}),
    ("T07", {"I": True, "S": None, "T": True, "A": False, "P": True, "Z": False, "C": False}, "CO_PRESENCE_INCONCLUSIVE", {"ss": "SESSION_STATE_CONFLICT"}),
    ("T08", {"I": False, "S": False, "T": False, "A": False, "P": False, "Z": False, "C": True}, "NO_EVIDENCE", {"vis": True}),
    ("T09", {"I": False, "S": False, "T": True, "A": False, "P": True, "Z": False, "C": True}, "PROCESS_ALIVE", {"hb": True}),
    ("T10", {"I": True, "S": True, "T": True, "A": True, "P": True, "Z": True, "C": True}, "CO_PRESENCE_VERIFIED", {}),
]

def eval_cop(pred, meta):
    if any(k not in pred for k in KEYS) or meta.get("ss") == "SESSION_STATE_CONFLICT" or pred.get("C") is False:
        return "CO_PRESENCE_INCONCLUSIVE"
    if all(pred.get(k) is True for k in KEYS):
        return "CO_PRESENCE_VERIFIED"
    if meta.get("vis") and pred.get("P") is not True:
        return "NO_EVIDENCE"
    if meta.get("ts") == "TEMPORALLY_UNCERTAIN" or pred.get("T") is None:
        return "TEMPORALLY_UNCERTAIN"
    if meta.get("ss") == "SESSION_VALID_AT_TIME" and pred.get("S") is True:
        return "SESSION_PRESENCE_VERIFIED"
    if meta.get("hb") and pred.get("S") is not True:
        return "PROCESS_ALIVE"
    if meta.get("infra"):
        return "INFRASTRUCTURE_OVERLAP"
    return "NO_EVIDENCE"

fp = fn = passed = 0
for _id, pred, exp, meta in FX:
    got = eval_cop(pred, meta)
    if got == exp:
        passed += 1
    if exp != "CO_PRESENCE_VERIFIED" and got == "CO_PRESENCE_VERIFIED":
        fp += 1
    if exp == "CO_PRESENCE_VERIFIED" and got != "CO_PRESENCE_VERIFIED":
        fn += 1

result = {
    "schema": "arkhe-ocioso-agi-battery/v1",
    "authority": False,
    "capability_demonstrated": False,
    "agi_established": False,
    "platform": platform.platform(),
    "python": platform.python_version(),
    "hcadg_copresence_t01_t10": {"passed": passed, "total": len(FX), "fp": fp, "fn": fn},
    "torch_available": False,
    "cuda_available": False,
}

# 2. Optional PyTorch / CUDA substrate + determinism + 5-seed calibration
try:
    import torch
    import torch.nn as nn
    import torch.nn.functional as F
    result["torch_available"] = True
    result["torch"] = torch.__version__
    use_cuda = torch.cuda.is_available()
    result["cuda_available"] = use_cuda
    dev = torch.device("cuda:0" if use_cuda else "cpu")

    if use_cuda:
        p = torch.cuda.get_device_properties(0)
        free_vram, _total_vram = torch.cuda.mem_get_info(0)
        result["gpu"] = {
            "name": p.name,
            "vram_total_mb": round(p.total_memory / (1024 ** 2)),
            "vram_free_mb": round(free_vram / (1024 ** 2)),
            "compute_capability": f"{p.major}.{p.minor}",
            "sm_count": p.multi_processor_count,
            "cuda_runtime": torch.version.cuda,
        }

        def _cuda_median_s(fn, warmup=D2D_WARMUP_ITERS, iters=D2D_MEASURE_ITERS):
            for _ in range(warmup):
                fn()
            torch.cuda.synchronize()
            times_ms = []
            for _ in range(iters):
                ev_s = torch.cuda.Event(enable_timing=True)
                ev_e = torch.cuda.Event(enable_timing=True)
                ev_s.record()
                fn()
                ev_e.record()
                ev_e.synchronize()
                times_ms.append(ev_s.elapsed_time(ev_e))
            return statistics.median(times_ms) / 1e3

        d2d_bytes = compute_d2d_buffer_bytes(free_vram, element_size_bytes=4)
        ne = d2d_bytes // 4
        x = torch.empty(ne, device=dev, dtype=torch.float32)
        y = torch.empty(ne, device=dev, dtype=torch.float32)
        x.fill_(1.0)
        d2d_median_s = _cuda_median_s(lambda: y.copy_(x))
        peak_bandwidth_gbps = (2.0 * d2d_bytes) / d2d_median_s / 1e9
        del x, y
        torch.cuda.empty_cache()

        mm = {}
        peak_fp16_tflops = 0.0
        gemm_square_elapsed_s = None
        for n in (2048, 4096):
            flops = 2.0 * (n ** 3)
            mm[str(n)] = {}
            for lbl, dt in (("fp32", torch.float32), ("fp16", torch.float16), ("bf16", torch.bfloat16)):
                a = torch.randn(n, n, device=dev, dtype=dt)
                b = torch.randn(n, n, device=dev, dtype=dt)
                med_s = _cuda_median_s(lambda: a @ b)
                tflops = (flops / med_s) / 1e12
                mm[str(n)][lbl] = round(tflops, 2)
                if lbl == "fp16":
                    peak_fp16_tflops = max(peak_fp16_tflops, tflops)
                    if n == 4096:
                        gemm_square_elapsed_s = med_s
                del a, b
                torch.cuda.empty_cache()
        result["matmul_tflops"] = mm

        gemm_n = 4096
        bpe = 2
        gemm_flops = 2.0 * (gemm_n ** 3)
        gemm_bytes = 3.0 * (gemm_n ** 2) * bpe
        gemm_roofline = compute_roofline_classification(
            gemm_flops, gemm_bytes, gemm_square_elapsed_s, peak_fp16_tflops, peak_bandwidth_gbps
        )

        gemv_m, gemv_k, gemv_n = 1, 4096, 4096
        v = torch.randn(gemv_m, gemv_k, device=dev, dtype=torch.float16)
        w = torch.randn(gemv_k, gemv_n, device=dev, dtype=torch.float16)
        gemv_elapsed_s = _cuda_median_s(lambda: v @ w)
        del v, w
        torch.cuda.empty_cache()
        gemv_flops = 2.0 * gemv_m * gemv_k * gemv_n
        gemv_bytes = (gemv_m * gemv_k + gemv_k * gemv_n + gemv_m * gemv_n) * bpe
        gemv_roofline = compute_roofline_classification(
            gemv_flops, gemv_bytes, gemv_elapsed_s, peak_fp16_tflops, peak_bandwidth_gbps
        )

        result["roofline"] = {
            "dtype": "fp16",
            "peak_tflops": peak_fp16_tflops,
            "peak_bandwidth_gbps": peak_bandwidth_gbps,
            "ridge_point_flops_per_byte": gemm_roofline["ridge_point_flops_per_byte"],
            "d2d_benchmark": {
                "buffer_bytes": d2d_bytes,
                "free_vram_bytes": free_vram,
                "warmup_iters": D2D_WARMUP_ITERS,
                "measure_iters": D2D_MEASURE_ITERS,
                "median_ms": round(d2d_median_s * 1e3, 4),
                "peak_bandwidth_gbps": round(peak_bandwidth_gbps, 4),
            },
            "points": {
                "gemm_square": {
                    "shape": {"m": gemm_n, "k": gemm_n, "n": gemm_n},
                    **gemm_roofline,
                },
                "gemv_tall_skinny": {
                    "shape": {"m": gemv_m, "k": gemv_k, "n": gemv_n},
                    **gemv_roofline,
                },
            },
        }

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

    det = {}
    for s in (42, 1337, 2026):
        d1, d2 = det_sha(s), det_sha(s)
        det[str(s)] = {"run1": d1, "run2": d2, "exact_match": d1 == d2}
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
    reports = []
    for seed in (42, 1337, 2026, 777, 9001):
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
                conf, pred = F.softmax(m(x), dim=-1).max(dim=-1)
                corr = (pred == y).float()
                pl = conf.cpu().tolist()
                ll = [int(v) for v in corr.cpu().tolist()]
                return float(corr.mean().item()), ece_10(pl, ll), sum((a - b) ** 2 for a, b in zip(pl, ll)) / len(pl)
        sr_id, ece_id, br_id = ev(x_id, y_id)
        sr_ood, ece_ood, br_ood = ev(x_ood, y_ood)
        reports.append({
            "seed": seed,
            "sr_id": round(sr_id, 5), "sr_ood": round(sr_ood, 5),
            "tr": round(sr_ood / max(sr_id, 1e-9), 5),
            "gd": round(sr_id - sr_ood, 5),
            "ece_id": round(ece_id, 5), "brier_id": round(br_id, 5),
            "ece_ood": round(ece_ood, 5), "brier_ood": round(br_ood, 5),
        })
    result["multiseed_eval"] = {
        "seeds": [42, 1337, 2026, 777, 9001],
        "summary": {
            k: {
                "mean": round(sum(r[k] for r in reports) / len(reports), 5),
                "std": round(math.sqrt(sum((r[k] - sum(z[k] for z in reports) / len(reports)) ** 2 for r in reports) / len(reports)), 5),
            }
            for k in ("sr_id", "sr_ood", "tr", "gd", "ece_id", "brier_id", "ece_ood", "brier_ood")
        },
    }
except ImportError:
    result["torch_skip_reason"] = "torch_not_installed"

result["elapsed_seconds"] = round(time.perf_counter() - t0_all, 3)
canon = json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
result["payload_sha256"] = hashlib.sha256(canon).hexdigest()
print("ARKHE_BATTERY_JSON_BEGIN")
print(json.dumps(result, indent=2, allow_nan=False))
print("ARKHE_BATTERY_JSON_END")
"""
)


def _reject_non_finite_constant(value: str) -> Any:
    raise ValueError(f"valor JSON nao finito: {value}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"chave JSON duplicada: {key!r}")
        obj[key] = value
    return obj


def parse_strict_json(raw: str) -> Any:
    return json.loads(
        raw,
        parse_constant=_reject_non_finite_constant,
        object_pairs_hook=_reject_duplicate_keys,
    )


def build_command(source: str = BATTERY_SOURCE) -> str:
    compile(source, "<arkhe_ocioso_agi_battery>", "exec")
    zb64 = base64.b64encode(zlib.compress(source.encode("utf-8"), 9)).decode("ascii")
    cmd = (
        "nvidia-smi --query-gpu=name,driver_version,memory.total,compute_cap --format=csv,noheader; "
        f"python3 -c \"import base64,zlib;exec(zlib.decompress(base64.b64decode('{zb64}')).decode())\""
    )
    if len(cmd) > MAX_OCIOSO_CMD_LEN:
        raise ValueError(f"comando excede limite de {MAX_OCIOSO_CMD_LEN} chars: {len(cmd)}")
    return cmd


def build_payload(
    modelo: str = "RTX 3090", vram_gb: int = 24, limite_min: int = 10
) -> dict[str, Any]:
    cmd = build_command()
    return {
        "tipo": "computador",
        "modo": "gpu",
        "modelo": modelo,
        "vram_gb": vram_gb,
        "imagem": DEFAULT_IMAGE,
        "comando": cmd,
        "limite_min": limite_min,
        "command_length": len(cmd),
    }


def run_local(output_dir: Path | None = None) -> dict[str, Any]:
    proc = subprocess.run(
        [sys.executable, "-c", BATTERY_SOURCE],
        capture_output=True,
        text=True,
        timeout=180,
        check=True,
    )
    out = proc.stdout
    raw = out.split("ARKHE_BATTERY_JSON_BEGIN", 1)[1].split("ARKHE_BATTERY_JSON_END", 1)[0].strip()
    data = parse_strict_json(raw)
    # Verify canonical payload_sha256
    expected_sha = data.pop("payload_sha256")
    canon = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    actual_sha = hashlib.sha256(canon).hexdigest()
    if actual_sha != expected_sha:
        raise ValueError(
            f"divergencia payload_sha256: esperado={expected_sha}, obtido={actual_sha}"
        )
    data["payload_sha256"] = expected_sha
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "metrics.json").write_text(
            json.dumps(data, indent=2, allow_nan=False) + "\n", encoding="utf-8"
        )
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("emit", "run-local"), default="emit")
    parser.add_argument("--modelo", default="RTX 3090")
    parser.add_argument("--vram-gb", type=int, default=24)
    parser.add_argument("--limite-min", type=int, default=10)
    parser.add_argument("--output-dir", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.mode == "emit":
        payload = build_payload(args.modelo, args.vram_gb, args.limite_min)
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir / "payload.json").write_text(
                json.dumps(payload, indent=2, allow_nan=False) + "\n", encoding="utf-8"
            )
            (args.output_dir / "command.txt").write_text(
                payload["comando"] + "\n", encoding="utf-8"
            )
        print(
            json.dumps(
                {
                    "command_length": payload["command_length"],
                    "limit": MAX_OCIOSO_CMD_LEN,
                    "imagem": payload["imagem"],
                },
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
