"""Run Arkhe with the installed local Ollama; never pulls models or enables external tools."""

import argparse
import json
import math
import os
import subprocess
import time
import unicodedata
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, NoReturn

import tool_broker

ROOT = Path(__file__).resolve().parents[1]


def _reject_non_finite_constant(token: str) -> NoReturn:
    raise ValueError(f"non-finite JSON constant is not allowed: {token}")


def _parse_strict_finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"non-finite JSON float is not allowed: {token!r}")
    return value


def _reject_duplicate_or_nfc_colliding_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        try:
            key.encode("utf-8", errors="strict")
        except UnicodeEncodeError as error:
            raise ValueError("JSON key must be valid UTF-8") from error
        nfc_key = unicodedata.normalize("NFC", key)
        if key in result:
            raise ValueError(f"duplicate JSON key is not allowed: {key!r}")
        if nfc_key in seen_nfc:
            raise ValueError(f"NFC-colliding JSON key is not allowed: {nfc_key!r}")
        seen_nfc.add(nfc_key)
        result[key] = value
    return result


def load_endpoint(config_path: Path) -> tuple[str, urllib.parse.SplitResult]:
    """Load and validate the local loopback Ollama endpoint from a strict JSON config."""
    raw_text = config_path.read_text(encoding="utf-8")
    config = json.loads(
        raw_text,
        parse_constant=_reject_non_finite_constant,
        parse_float=_parse_strict_finite_float,
        object_pairs_hook=_reject_duplicate_or_nfc_colliding_keys,
    )
    if not isinstance(config, dict):
        raise ValueError("Ollama config must be a JSON object")
    endpoint: str = tool_broker.strict_loopback_http_url(config.get("base_url"), "base_url")
    return endpoint, urllib.parse.urlsplit(endpoint)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=Path, default=ROOT / "config/ollama.json")
    p.add_argument("action", choices=["status", "chat", "triage"])
    p.add_argument("arguments", nargs="*")
    a = p.parse_args()
    endpoint, url = load_endpoint(a.config)

    def ready():
        try:
            with urllib.request.urlopen(endpoint + "/api/version", timeout=2) as r:
                return r.status == 200
        except OSError:
            return False

    if not ready():
        executable = Path(
            os.environ.get(
                "ARKHE_OLLAMA_EXE", str(Path.home() / "AppData/Local/Programs/Ollama/ollama.exe")
            )
        )
        if not executable.is_file():
            raise FileNotFoundError("Set ARKHE_OLLAMA_EXE to the installed Ollama executable")
        log = ROOT / "ops/local/ollama-server.log"
        log.parent.mkdir(parents=True, exist_ok=True)
        env = {**os.environ, "OLLAMA_HOST": url.netloc}
        with log.open("ab") as output:
            subprocess.Popen(
                [str(executable), "serve"],
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.STDOUT,
                env=env,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
                start_new_session=os.name != "nt",
            )
        deadline = time.monotonic() + 30
        while not ready():
            if time.monotonic() > deadline:
                raise RuntimeError(
                    "Ollama did not become ready; inspect ops/local/ollama-server.log"
                )
            time.sleep(0.5)
    env = {**os.environ, "ARKHE_OLLAMA_CONFIG": str(a.config.resolve())}
    if a.action == "triage":
        command = [
            "cargo",
            "run",
            "--locked",
            "-p",
            "arkhe-bugbounty",
            "--bin",
            "ollama_triage",
            "--",
            *a.arguments,
        ]
    else:
        command = ["cargo", "run", "--locked", "-p", "arkhe-ollama", "--", a.action, *a.arguments]
    subprocess.run(command, cwd=ROOT, env=env, check=True)


if __name__ == "__main__":
    main()
