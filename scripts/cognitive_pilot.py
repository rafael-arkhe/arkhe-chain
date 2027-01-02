#!/usr/bin/env python3
"""Bounded local or opt-in remote inference pilot paired with deterministic Rust verifiers.
Scores separate external model capabilities from Arkhe Rust verifier guarantees and are not AGI claims.
"""

import argparse
import hashlib
import json
import platform
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from verify_federation_contract import loads_strict_json_object  # noqa: E402

AFFINE_RESPONSE_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "answer": {"type": "integer"},
        "confidence_bps": {"type": "integer", "minimum": 0, "maximum": 10000},
    },
    "required": ["answer", "confidence_bps"],
}


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def identity(repo):
    if git(repo, "status", "--porcelain", "--untracked-files=normal"):
        raise ValueError("source checkout must be clean")
    return {"commit": git(repo, "rev-parse", "HEAD"), "tree": git(repo, "rev-parse", "HEAD^{tree}")}


def validate_endpoint(url, allow_remote=False):
    p = urlsplit(url)
    if p.username or p.password or p.query or p.fragment:
        raise ValueError("credentials, query, and fragments are forbidden in endpoint URL")
    if allow_remote:
        if p.scheme not in ("http", "https") or not p.hostname or not p.path.endswith("/v1"):
            raise ValueError("remote endpoint must be http(s)://HOST[:PORT]/.../v1")
        return url
    if p.scheme != "http" or p.hostname != "127.0.0.1" or p.path != "/v1":
        raise ValueError("only http://127.0.0.1:PORT/v1 is allowed")
    if not p.port:
        raise ValueError("explicit port required")
    return url


def cases():
    """Fixed v1/v2 pilot, declared before live scoring. All items must be reported."""
    for a, b in [(2, 1), (3, 2), (4, -1)]:
        examples = ", ".join(f"{x}->{a * x + b}" for x in [1, 2, 3])
        for x in [5, 7]:
            target = str(a * x + b)
            for condition in ["explicit_rule", "examples", "transfer"]:
                if condition == "explicit_rule":
                    prompt = f"Rule: y = {a} * x + ({b}). For x={x}, return y."
                elif condition == "examples":
                    prompt = f"Use the simplest affine rule in these examples: {examples}. What is the output for {x}?"
                else:
                    prompt = f"A machine follows the simplest affine rule: {examples}. A parcel has input {x}. What output label does the machine assign?"
                yield {
                    "id": f"{a}_{b}_{x}_{condition}",
                    "condition": condition,
                    "a": a,
                    "b": b,
                    "x": x,
                    "prompt": prompt,
                    "expected": target,
                }


def payload(case, model, grammar_constrained=False):
    if grammar_constrained:
        return {
            "model": model,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        'Return ONLY a JSON object matching {"answer": <integer>, '
                        '"confidence_bps": <0..10000>}, without explanation. /no_think'
                    ),
                },
                {"role": "user", "content": case["prompt"]},
            ],
            "temperature": 0,
            "seed": 17,
            "max_tokens": 128,
            "stream": False,
            "chat_template_kwargs": {"enable_thinking": False},
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "arkhe_affine_candidate",
                    "strict": True,
                    "schema": AFFINE_RESPONSE_SCHEMA,
                },
            },
        }
    return {
        "model": model,
        "messages": [
            {
                "role": "system",
                "content": "Return only the signed integer answer, without explanation. /no_think",
            },
            {"role": "user", "content": case["prompt"]},
        ],
        "temperature": 0,
        "seed": 17,
        "max_tokens": 128,
        "stream": False,
        "chat_template_kwargs": {"enable_thinking": False},
    }


def validate_structured_answer(answer):
    """Strict local schema validator matching AFFINE_RESPONSE_SCHEMA."""
    try:
        obj = loads_strict_json_object(answer, context="structured answer")
    except Exception:
        return False, None, None
    if not isinstance(obj, dict) or set(obj.keys()) != {"answer", "confidence_bps"}:
        return False, None, None
    ans = obj["answer"]
    conf = obj["confidence_bps"]
    if isinstance(ans, bool) or not isinstance(ans, int):
        return False, None, None
    if isinstance(conf, bool) or not isinstance(conf, int) or conf < 0 or conf > 10000:
        return False, None, None
    return True, ans, conf


def correct_answer(answer, finish, expected, grammar_constrained=False):
    if finish != "stop":
        return False
    if grammar_constrained:
        valid, parsed_answer, _ = validate_structured_answer(answer)
        return valid and str(parsed_answer) == expected
    return answer.strip() == expected


def compute_calibration(records):
    """Exact integer Brier score (ppm) and ECE (bps) over structured records."""
    scored = [r for r in records if isinstance(r.get("confidence_bps"), int)]
    if not scored:
        return {"samples": 0, "brier_score_ppm": None, "ece_bps": None}
    n = len(scored)
    counts = [0] * 10
    successes = [0] * 10
    sums = [0] * 10
    sq_err = 0
    for r in scored:
        pred = r["confidence_bps"]
        ok = 1 if r.get("correct") else 0
        b = min(pred // 1000, 9)
        counts[b] += 1
        successes[b] += ok
        sums[b] += pred
        err = pred - (10000 if ok else 0)
        sq_err += err * err
    gap = sum(abs(sums[i] - successes[i] * 10000) for i in range(10))
    return {
        "samples": n,
        "brier_score_ppm": sq_err // (n * 100),
        "ece_bps": gap // n,
    }


def verify_with_rust_worker(verifier_bin, case, raw_answer, model, model_revision):
    """Invoke compiled arkhe-eval-worker to run llguidance + HostAdmission verification."""
    req = {
        "id": case["id"],
        "task": {
            "domain": "verify_affine",
            "a": case["a"],
            "b": case["b"],
            "x": case["x"],
            "candidate_json": raw_answer,
            "model_id": model,
            "model_revision": model_revision,
        },
        "observations": [],
    }
    proc = subprocess.run(
        [str(verifier_bin)],
        input=json.dumps(req, allow_nan=False) + "\n",
        text=True,
        capture_output=True,
        timeout=15,
        check=True,
    )
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    if len(lines) < 2:
        raise ValueError("arkhe-eval-worker returned incomplete output")
    return loads_strict_json_object(lines[-1], context="arkhe-eval-worker output")["response"]


def infer(endpoint, request):
    body = json.dumps(request, allow_nan=False).encode()
    req = urllib.request.Request(
        endpoint + "/chat/completions", data=body, headers={"Content-Type": "application/json"}
    )

    # Never follow redirects or inherit HTTP proxy settings for local requests.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(req, timeout=60) as response:
        raw = response.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError("response exceeds 1 MiB")
    data = loads_strict_json_object(
        raw.decode("utf-8", errors="strict"),
        context="inference response",
    )
    choice = data["choices"][0]
    content = choice["message"]["content"]
    if not isinstance(content, str):
        raise ValueError("missing textual answer")
    return data, content, choice.get("finish_reason")


def run(args):
    repo = Path(__file__).resolve().parents[1]
    source = identity(repo)
    allow_remote = getattr(args, "allow_remote_endpoint", False)
    grammar_constrained = getattr(args, "grammar_constrained", False)
    model_revision = getattr(args, "model_revision", "operator-attested")
    verifier_bin = getattr(args, "verifier_bin", None)

    endpoint = validate_endpoint(args.endpoint, allow_remote=allow_remote)
    output = args.output.resolve()
    if output.is_relative_to(repo):
        raise ValueError("output must be outside source checkout")
    if digest(args.weights) != args.weights_sha256:
        raise ValueError("weights SHA256 mismatch")
    binary_hash = digest(args.server_binary)
    if binary_hash != args.server_sha256:
        raise ValueError("server binary SHA256 mismatch")
    verifier_hash = digest(verifier_bin) if verifier_bin else None

    output.mkdir(parents=True, exist_ok=False)
    manifest = {
        "schema": "arkhe-cognitive-pilot-v2" if grammar_constrained else "arkhe-cognitive-pilot-v1",
        **source,
        "model": args.model,
        "model_revision": model_revision,
        "grammar_constrained": grammar_constrained,
        "weights_sha256": args.weights_sha256,
        "server_binary_sha256": binary_hash,
        "verifier_binary_sha256": verifier_hash,
        "endpoint": endpoint,
        "platform": platform.platform(),
        "python": platform.python_version(),
        "limits": {"requests": 18, "max_tokens_per_request": 128, "timeout_seconds": 60},
        "claim_limits": [
            "external model capabilities are distinct from Arkhe Rust verifier guarantees",
            "local backend identity is operator attested",
            "no weight updates or online fine-tuning",
            "no ContainmentGate signing or direct authority",
            "not an AGI evaluation",
        ],
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2, allow_nan=False) + "\n")
    records = []
    with (output / "attempts.jsonl").open("x") as log:
        for case in cases():
            request = payload(case, args.model, grammar_constrained=grammar_constrained)
            record = {**case, "request": request, "correct": False}
            start = time.monotonic()
            log.write(json.dumps({"event": "started", "id": case["id"]}, allow_nan=False) + "\n")
            log.flush()
            try:
                response, answer, finish = infer(endpoint, request)
                record.update(response=response, answer=answer, finish_reason=finish)
                if grammar_constrained:
                    fmt_ok, parsed_ans, conf_bps = validate_structured_answer(answer)
                    record["format_valid"] = fmt_ok and finish == "stop"
                    record["parsed_answer"] = parsed_ans
                    record["confidence_bps"] = conf_bps
                    record["correct"] = correct_answer(
                        answer, finish, case["expected"], grammar_constrained=True
                    )
                    if verifier_bin:
                        v_out = verify_with_rust_worker(
                            verifier_bin, case, answer, args.model, model_revision
                        )
                        record["rust_verifier"] = v_out
                        record["format_valid"] = (
                            bool(v_out.get("format_valid")) and finish == "stop"
                        )
                        record["correct"] = bool(v_out.get("verified")) and finish == "stop"
                else:
                    record["correct"] = correct_answer(answer, finish, case["expected"])
            except Exception as error:
                record["error"] = f"{type(error).__name__}: {error}"
                if grammar_constrained:
                    record["format_valid"] = False
            record["seconds"] = time.monotonic() - start
            records.append(record)
            log.write(json.dumps({"event": "finished", **record}, allow_nan=False) + "\n")
            log.flush()

    summary = {
        "source_unchanged": identity(repo) == source,
        "weights_unchanged": digest(args.weights) == args.weights_sha256,
        "server_binary_unchanged": digest(args.server_binary) == binary_hash,
        "conditions": {},
    }
    for condition in ["explicit_rule", "examples", "transfer"]:
        group = [r for r in records if r["condition"] == condition]
        summary["conditions"][condition] = {
            "correct": sum(r["correct"] for r in group),
            "total": len(group),
            "errors": sum("error" in r for r in group),
        }
    if grammar_constrained:
        summary["model_capabilities"] = {
            "grammar_constrained": True,
            "format_violations": sum(not r.get("format_valid", False) for r in records),
            "calibration": compute_calibration(records),
        }
        summary["rust_verifier_guarantees"] = {
            "verifier_invoked": verifier_bin is not None,
            "verifier_binary_sha256": verifier_hash,
            "artifact_digests": [
                r["rust_verifier"].get("artifact_digest")
                for r in records
                if isinstance(r.get("rust_verifier"), dict)
            ],
            "authority_boundary": "NoSigningAuthority; ContainmentGate admission remains external",
        }
    summary["attempts_sha256"] = digest(output / "attempts.jsonl")
    summary["manifest_sha256"] = digest(output / "manifest.json")
    (output / "summary.json").write_text(json.dumps(summary, indent=2, allow_nan=False) + "\n")
    print(json.dumps(summary, indent=2, allow_nan=False))
    return (
        0
        if all(
            summary[k] for k in ["source_unchanged", "weights_unchanged", "server_binary_unchanged"]
        )
        and not any("error" in r for r in records)
        else 1
    )


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--endpoint", default="http://127.0.0.1:8087/v1")
    p.add_argument("--allow-remote-endpoint", action="store_true")
    p.add_argument("--grammar-constrained", action="store_true")
    p.add_argument("--model", required=True)
    p.add_argument("--model-revision", default="operator-attested")
    p.add_argument("--weights", type=Path, required=True)
    p.add_argument("--weights-sha256", required=True)
    p.add_argument("--server-binary", type=Path, required=True)
    p.add_argument("--server-sha256", required=True)
    p.add_argument("--verifier-bin", type=Path, default=None)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    try:
        return run(args)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        p.exit(1, str(error) + "\n")


if __name__ == "__main__":
    raise SystemExit(main())
