"""No private-data RAG release until its serving integration has been reviewed.

Verifies the AI security policy and executes the offline behavioral adversarial
test suites for `arkhe-rag` and `arkhe-ollama`.
"""
import json
import subprocess
import sys
from pathlib import Path

BEHAVIORAL_TEST_COMMANDS = [
    ["cargo", "test", "-p", "arkhe-rag", "--test", "behavioral_adversarial", "--locked"],
    ["cargo", "test", "-p", "arkhe-ollama", "--test", "behavioral_adversarial", "--locked"],
]


def main() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    policy = json.loads((repo_root / "config" / "ai-security.json").read_text(encoding="utf-8-sig"))
    if policy["privateRagEnabled"] is not False:
        raise SystemExit("FAIL private RAG serving is not approved or implemented")

    for cmd in BEHAVIORAL_TEST_COMMANDS:
        print(f"RUN {' '.join(cmd)}", flush=True)
        result = subprocess.run(cmd, cwd=repo_root, check=False)
        if result.returncode != 0:
            raise SystemExit(f"FAIL behavioral adversarial suite failed: {' '.join(cmd)}")

    print("PASS private RAG disabled and behavioral adversarial suites passed")


if __name__ == "__main__":
    main()

