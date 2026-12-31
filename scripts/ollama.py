"""Run Arkhe with the installed local Ollama; never pulls models or enables external tools."""

import argparse
import json
import os
import stat
import subprocess
import time
import unicodedata
import urllib.parse
import urllib.request
from pathlib import Path

from tool_broker import strict_loopback_http_url

ROOT = Path(__file__).resolve().parents[1]

ALLOWED_CONFIG_KEYS = frozenset(
    {
        "base_url",
        "model",
        "model_digest",
        "timeout_seconds",
        "context_tokens",
        "max_output_tokens",
    }
)


def _reject_json_constant(value):
    raise ValueError(f"invalid JSON constant: {value}")


def _strict_object_pairs_hook(pairs):
    obj = {}
    seen_nfc = set()
    for key, value in pairs:
        normalized = unicodedata.normalize("NFC", key)
        if normalized in seen_nfc:
            raise ValueError(f"duplicate JSON key: {key}")
        seen_nfc.add(normalized)
        obj[key] = value
    return obj


def load_config(config_path):
    raw = Path(config_path).read_text(encoding="utf-8")
    config = json.loads(
        raw,
        parse_constant=_reject_json_constant,
        object_pairs_hook=_strict_object_pairs_hook,
    )
    if not isinstance(config, dict):
        raise ValueError("config must be a JSON object")
    unknown_keys = sorted(set(config) - ALLOWED_CONFIG_KEYS)
    if unknown_keys:
        raise ValueError(f"unexpected config keys: {', '.join(unknown_keys)}")
    if "base_url" not in config:
        raise ValueError("config must define base_url")
    endpoint = strict_loopback_http_url(config["base_url"], "base_url")
    return config, endpoint


def resolve_ollama_executable(raw_executable=None):
    if raw_executable is None:
        raw_executable = os.environ.get(
            "ARKHE_OLLAMA_EXE", str(Path.home() / "AppData/Local/Programs/Ollama/ollama.exe")
        )
    if (
        not isinstance(raw_executable, str)
        or not raw_executable
        or len(raw_executable) > 4096
        or raw_executable != raw_executable.strip()
        or "\x00" in raw_executable
        or not raw_executable.isprintable()
    ):
        raise ValueError(
            "ARKHE_OLLAMA_EXE must be a non-empty printable path without control chars"
        )
    candidate = Path(raw_executable)
    if not candidate.is_absolute():
        raise ValueError("ARKHE_OLLAMA_EXE must be an absolute path")
    try:
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError as error:
        raise FileNotFoundError(
            "Set ARKHE_OLLAMA_EXE to the installed Ollama executable"
        ) from error
    except (RuntimeError, OSError) as error:
        raise ValueError("ARKHE_OLLAMA_EXE could not be resolved") from error
    if not resolved.is_absolute():
        raise ValueError("ARKHE_OLLAMA_EXE must resolve to an absolute path")
    try:
        st = resolved.stat()
    except OSError as error:
        raise ValueError("ARKHE_OLLAMA_EXE could not be inspected") from error
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("ARKHE_OLLAMA_EXE must point to an executable file")
    if os.name != "nt" and not (st.st_mode & 0o111 and os.access(resolved, os.X_OK)):
        raise ValueError("ARKHE_OLLAMA_EXE must point to an executable file")
    return resolved


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=Path, default=ROOT / "config/ollama.json")
    p.add_argument("action", choices=["status", "chat", "triage"])
    p.add_argument("arguments", nargs="*")
    a = p.parse_args()
    _config, endpoint = load_config(a.config)
    url = urllib.parse.urlsplit(endpoint)

    def ready():
        try:
            with urllib.request.urlopen(endpoint + "/api/version", timeout=2) as r:
                return r.status == 200
        except OSError:
            return False

    if not ready():
        executable = resolve_ollama_executable()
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
