"""Construtor da bateria v2 para GPU no Ocioso (fecha AUD-02, AUD-04 e AUD-05; preserva v1).

Diferencas em relacao a v1 (ops/gpu/build_ocioso_agi_battery.py):
  - AUD-02: embute literalmente ops/gpu/copresence_oracle.py + eval/fixtures/actiongate_l2_copresence_v1.json
            (zero logica duplicada; SHA-256 de ambos registrado no output).
  - AUD-04: distingue explicitamente top_label_brier de multiclass_brier (one-hot completo).
  - AUD-05: emite per_seed_records[] com config, metrics e seed_sha256 individual por seed.
  - AUD-01/03/06/07: registra explicitamente todas as limitacoes no proprio JSON de saida.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
ORACLE_PATH = REPO_ROOT / "ops" / "gpu" / "copresence_oracle.py"
FIXTURES_PATH = REPO_ROOT / "eval" / "fixtures" / "actiongate_l2_copresence_v1.json"
MAX_OCIOSO_CMD_LEN = 8000
DEFAULT_IMAGE = "pytorch/pytorch:2.4.1-cuda12.4-cudnn9-runtime"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


def render_v2_source() -> str:
    oracle_bytes = ORACLE_PATH.read_bytes()
    fixtures_bytes = FIXTURES_PATH.read_bytes()
    oracle_sha = sha256_bytes(oracle_bytes)
    fixtures_sha = sha256_bytes(fixtures_bytes)
    oracle_b64 = base64.b64encode(zlib.compress(oracle_bytes, 9)).decode("ascii")
    fixtures_b64 = base64.b64encode(zlib.compress(fixtures_bytes, 9)).decode("ascii")

    return f'''
import base64, hashlib, json, math, platform, time, zlib

t0_all = time.perf_counter()

# AUD-02: Single canonical oracle & fixtures embedded directly from repo files
oracle_src = zlib.decompress(base64.b64decode("{oracle_b64}")).decode("utf-8")
oracle_sha = hashlib.sha256(oracle_src.encode("utf-8")).hexdigest()
fixtures_raw = zlib.decompress(base64.b64decode("{fixtures_b64}"))
fixtures_sha = hashlib.sha256(fixtures_raw).hexdigest()
oracle_ns = {{}}
exec(oracle_src, oracle_ns)
evaluate_copresence = oracle_ns["evaluate_copresence"]
def _strict_loads(raw_text):
    def _bad_const(val):
        raise ValueError(f"valor JSON nao finito: {{val}}")

    def _no_dups(pairs):
        obj = {{}}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"chave JSON duplicada: {{k!r}}")
            obj[k] = v
        return obj

    return json.loads(raw_text, parse_constant=_bad_const, object_pairs_hook=_no_dups)


bundle = _strict_loads(fixtures_raw.decode("utf-8"))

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

    if use_cuda:
        p = torch.cuda.get_device_properties(0)
        result["gpu"] = {{
            "name": p.name,
            "vram_total_mb": round(p.total_memory / (1024 ** 2)),
            "compute_capability": f"{{p.major}}.{{p.minor}}",
            "sm_count": p.multi_processor_count,
            "cuda_runtime": torch.version.cuda,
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


def build_command() -> str:
    src = render_v2_source()
    compile(src, "<arkhe_ocioso_agi_battery_v2>", "exec")
    zb64 = base64.b64encode(zlib.compress(src.encode("utf-8"), 9)).decode("ascii")
    cmd = (
        "nvidia-smi --query-gpu=name,driver_version,memory.total,compute_cap --format=csv,noheader; "
        f"python3 -c \"import base64,zlib;exec(zlib.decompress(base64.b64decode('{zb64}')).decode())\""
    )
    if len(cmd) > MAX_OCIOSO_CMD_LEN:
        raise ValueError(f"comando v2 excede limite de {MAX_OCIOSO_CMD_LEN} chars: {len(cmd)}")
    return cmd


def run_local(output_dir: Path | None = None) -> dict[str, Any]:
    src = render_v2_source()
    proc = subprocess.run([sys.executable, "-c", src], capture_output=True, text=True, timeout=180, check=True)
    raw = proc.stdout.split("ARKHE_BATTERY_V2_JSON_BEGIN", 1)[1].split("ARKHE_BATTERY_V2_JSON_END", 1)[0].strip()
    data = parse_strict_json(raw)
    expected_sha = data.pop("payload_sha256")
    canon = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    actual_sha = hashlib.sha256(canon).hexdigest()
    if actual_sha != expected_sha:
        raise ValueError(f"payload_sha256 divergente: esperado={expected_sha}, obtido={actual_sha}")
    data["payload_sha256"] = expected_sha
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "metrics-v2.json").write_text(json.dumps(data, indent=2, allow_nan=False) + "\n", encoding="utf-8")
        if "multiseed_eval" in data:
            jsonl = "\n".join(
                json.dumps(r, sort_keys=True, allow_nan=False)
                for r in data["multiseed_eval"]["per_seed_records"]
            ) + "\n"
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
