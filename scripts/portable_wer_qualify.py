"""Production PortableWer qualification harness using external KMS/HSM signers,
pinned multi-key WerTrust policies, optional PostgreSQL custody, and external TSA timestamping.

Never generates throwaway private keys or writes raw private key seeds to disk.
"""

import argparse
import hashlib
import json
import subprocess
import sys
import urllib.parse
from pathlib import Path

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

import tool_broker  # noqa: E402


def _validate_url(url, label):
    if not isinstance(url, str) or not url:
        raise ValueError(f"{label} must be a non-empty URL string")
    if any(ch.isspace() for ch in url) or not url.isprintable():
        raise ValueError(f"{label} must not contain whitespace or control characters")
    parsed = urllib.parse.urlsplit(url)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{label} has an invalid port") from exc
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or parsed.netloc.endswith(":")
        or (port is not None and not (1 <= port <= 65535))
    ):
        raise ValueError(f"{label} must not contain credentials or invalid port")
    if parsed.scheme == "https":
        if not parsed.hostname:
            raise ValueError(f"{label} must include a non-empty hostname")
        return
    if parsed.scheme == "http":
        origin = f"{parsed.scheme}://{parsed.netloc}"
        tool_broker.strict_loopback_http_url(origin, label)
        return
    raise ValueError(f"{label} must use https:// or loopback http://")


def _validate_pubkey_hex(value, label):
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(c not in "0123456789abcdefABCDEF" for c in value)
        or value == "0" * 64
    ):
        raise ValueError(f"{label} must be non-zero 64-character hex Ed25519 public key")


def qualify(
    executable,
    native,
    trust_path,
    output,
    *,
    worker_kms_url,
    worker_key_id,
    worker_public_key_hex,
    log_kms_url,
    log_key_id,
    log_public_key_hex,
    worker_kms_token_env=None,
    log_kms_token_env=None,
    tsa_url=None,
    tsa_token_env=None,
    database_url=None,
    journal=None,
):
    _validate_url(worker_kms_url, "worker_kms_url")
    _validate_url(log_kms_url, "log_kms_url")
    _validate_pubkey_hex(worker_public_key_hex, "worker_public_key_hex")
    _validate_pubkey_hex(log_public_key_hex, "log_public_key_hex")
    if tsa_url is not None:
        _validate_url(tsa_url, "tsa_url")
    if database_url is None and journal is None:
        raise ValueError("either database_url or journal is required")

    output.mkdir(parents=True, exist_ok=False)

    def save(name, value):
        (output / name).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")

    trust = tool_broker.parse_strict_json(Path(trust_path).read_text(encoding="utf-8"))

    def command(*args):
        return subprocess.run(
            [str(Path(executable).resolve()), *map(str, args)],
            capture_output=True,
            timeout=60,
            check=False,
            creationflags=subprocess.CREATE_NO_WINDOW
            if hasattr(subprocess, "CREATE_NO_WINDOW")
            else 0,
        )

    seal_args = [
        "seal",
        "--native",
        Path(native).resolve(),
        "--trust",
        Path(trust_path).resolve(),
        "--worker-kms-url",
        worker_kms_url,
        "--worker-key-id",
        worker_key_id,
        "--worker-public-key-hex",
        worker_public_key_hex,
        "--log-kms-url",
        log_kms_url,
        "--log-key-id",
        log_key_id,
        "--log-public-key-hex",
        log_public_key_hex,
        "--output",
        output / "portable-wer.json",
    ]
    if worker_kms_token_env:
        seal_args.extend(["--worker-kms-token-env", worker_kms_token_env])
    if log_kms_token_env:
        seal_args.extend(["--log-kms-token-env", log_kms_token_env])
    if tsa_url:
        seal_args.extend(["--tsa-url", tsa_url])
    if tsa_token_env:
        seal_args.extend(["--tsa-token-env", tsa_token_env])
    if database_url:
        seal_args.extend(["--database-url", database_url])
    if journal:
        seal_args.extend(["--journal", Path(journal).resolve()])

    sealed = command(*seal_args)
    if sealed.returncode:
        raise RuntimeError(sealed.stderr.decode(errors="replace"))
    receipt = tool_broker.parse_strict_json(sealed.stdout)
    save("receipt.json", receipt)

    verified = command(
        "verify", "--bundle", output / "portable-wer.json", "--trust", Path(trust_path).resolve()
    )
    if verified.returncode:
        raise RuntimeError(verified.stderr.decode(errors="replace"))
    verification = tool_broker.parse_strict_json(verified.stdout)
    save("verification.json", verification)

    # Negative check 1: tampered WER output digest must be rejected.
    tampered = tool_broker.parse_strict_json(
        (output / "portable-wer.json").read_text(encoding="utf-8")
    )
    tampered["signed_wer"]["worker"]["output_digest"][0] ^= 1
    save("tampered-wer.json", tampered)
    rejected = command(
        "verify", "--bundle", output / "tampered-wer.json", "--trust", Path(trust_path).resolve()
    )
    if rejected.returncode == 0:
        raise AssertionError("tampered WER accepted")

    # Negative check 2: mismatched worker trust key must be rejected.
    wrong_trust = tool_broker.parse_strict_json(json.dumps(trust, allow_nan=False))
    if wrong_trust.get("worker_keys"):
        for entry in wrong_trust["worker_keys"]:
            entry["public_key"][0] ^= 1
    else:
        wrong_trust["worker_public_key"][0] ^= 1
    save("wrong-trust.json", wrong_trust)
    wrong = command(
        "verify", "--bundle", output / "portable-wer.json", "--trust", output / "wrong-trust.json"
    )
    if wrong.returncode == 0:
        raise AssertionError("wrong signer accepted")

    result = {
        "scope": "PRODUCTION_KMS_QUALIFICATION",
        "source_sha256": hashlib.sha256(Path(native).read_bytes()).hexdigest(),
        "executable_sha256": hashlib.sha256(Path(executable).read_bytes()).hexdigest(),
        "trust_sha256": hashlib.sha256(Path(trust_path).read_bytes()).hexdigest(),
        "keys": "EXTERNAL_KMS_HSM_NO_RAW_SEEDS",
        "custody_backend": "POSTGRES_RLS" if database_url else "LOCAL_JSONL_EXPORT",
        "offline_verification": "PASS",
        "tampered_wer_rejected": True,
        "wrong_signer_rejected": True,
        "trusted_timestamp_verified": verification.get("trusted_timestamp")
        == "VERIFIED_EXTERNAL_TIMESTAMP",
        "capability_demonstrated": False,
    }
    save("qualification-result.json", result)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--trust", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--worker-kms-url", required=True)
    parser.add_argument("--worker-key-id", required=True)
    parser.add_argument("--worker-public-key-hex", required=True)
    parser.add_argument("--worker-kms-token-env")
    parser.add_argument("--log-kms-url", required=True)
    parser.add_argument("--log-key-id", required=True)
    parser.add_argument("--log-public-key-hex", required=True)
    parser.add_argument("--log-kms-token-env")
    parser.add_argument("--tsa-url")
    parser.add_argument("--tsa-token-env")
    parser.add_argument("--database-url")
    parser.add_argument("--journal", type=Path)
    args = parser.parse_args()
    print(
        json.dumps(
            qualify(
                args.exe,
                args.native,
                args.trust,
                args.output_dir.resolve(),
                worker_kms_url=args.worker_kms_url,
                worker_key_id=args.worker_key_id,
                worker_public_key_hex=args.worker_public_key_hex,
                worker_kms_token_env=args.worker_kms_token_env,
                log_kms_url=args.log_kms_url,
                log_key_id=args.log_key_id,
                log_public_key_hex=args.log_public_key_hex,
                log_kms_token_env=args.log_kms_token_env,
                tsa_url=args.tsa_url,
                tsa_token_env=args.tsa_token_env,
                database_url=args.database_url,
                journal=args.journal,
            ),
            indent=2,
        )
    )
