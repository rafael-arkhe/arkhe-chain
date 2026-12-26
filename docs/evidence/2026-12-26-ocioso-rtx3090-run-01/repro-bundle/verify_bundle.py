"""Verificador offline fail-closed para repro-bundle (Task #200 RTX 3090)."""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[3]
SECRET_RE = re.compile(r"\boc_[A-Za-z0-9_\-]{6,}\b")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_bundle(bundle_dir: Path = HERE, *, check_repo_files: bool = True) -> dict[str, object]:
    manifest_path = bundle_dir / "MANIFEST.sha256"
    if not manifest_path.is_file():
        raise ValueError("MANIFEST.sha256 ausente")

    checked = 0
    for raw in manifest_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        expected_sha, rel = line.split("  ", 1)
        target = bundle_dir / rel
        if not target.is_file():
            raise ValueError(f"arquivo listado no manifesto ausente: {rel}")
        actual_sha = sha256_file(target)
        if actual_sha != expected_sha:
            raise ValueError(f"divergencia SHA-256 em {rel}: esperado {expected_sha}, obtido {actual_sha}")
        if SECRET_RE.search(target.read_text(encoding="utf-8", errors="replace")):
            raise ValueError(f"segredo detectado em {rel}")
        checked += 1

    metrics = json.loads((bundle_dir / "original" / "metrics.json").read_text(encoding="utf-8"))
    if metrics.get("authority") is not False:
        raise ValueError("original/metrics.json deve declarar authority=false")
    if metrics.get("capability_demonstrated") is not False:
        raise ValueError("original/metrics.json deve declarar capability_demonstrated=false")
    if metrics.get("agi_established") is not False:
        raise ValueError("original/metrics.json deve declarar agi_established=false")
    expected_payload = metrics.pop("payload_sha256")
    canon = json.dumps(metrics, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    actual_payload = hashlib.sha256(canon).hexdigest()
    if actual_payload != expected_payload:
        raise ValueError(f"payload_sha256 divergente: esperado {expected_payload}, obtido {actual_payload}")

    tm = json.loads((bundle_dir / "task-and-versions-manifest.json").read_text(encoding="utf-8"))
    if tm.get("independent_evaluation", {}).get("status") != "PENDING":
        raise ValueError("independent_evaluation.status deve permanecer PENDING sem auditor externo")

    if check_repo_files:
        cr = json.loads((bundle_dir / "code-ref.json").read_text(encoding="utf-8"))
        for rel, expected_code_sha in cr.get("files", {}).items():
            p = REPO_ROOT / rel
            if not p.is_file():
                raise ValueError(f"arquivo de codigo referenciado ausente: {rel}")
            if sha256_file(p) != expected_code_sha:
                raise ValueError(f"codigo divergiu de code-ref.json em {rel}")

    return {"status": "PASS", "manifest_files_checked": checked, "payload_sha256": actual_payload}


def main() -> int:
    try:
        res = verify_bundle()
    except ValueError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
