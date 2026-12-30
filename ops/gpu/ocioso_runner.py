"""Adaptador fail-closed (stdlib) para executar validacoes em GPU alugada via API do Ocioso.

Seguranca e disciplina de orcamento:
  - Le OCIOSO_API_KEY exclusivamente do ambiente; nunca aceita chave via CLI nem grava a chave em disco.
  - Sempre executa POST /api/tarefas/orcamento antes de criar qualquer tarefa.
  - Recusa criar tarefa sem --confirm-price explicito ou quando o total estimado excede --max-total-cent.
  - Envia preco_h_cent e preco_gb_cent travados do orcamento para que a API recuse se o preco mudar.
  - Salva quote.json, task.json, task.log e MANIFEST.sha256 localmente (allow_nan=False).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

DEFAULT_BASE_URL = "https://ocioso.genesisinnovation.io"
TOKEN_REDACT_RE = re.compile(r"\boc_[A-Za-z0-9_\-]{6,}\b")
TASK_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
TERMINAL_STATES = frozenset({"concluida", "falhou", "cancelada", "erro", "timeout", "encerrada"})


class OciosoError(RuntimeError):
    """Erro fail-closed emitido pelo adaptador Ocioso."""


def redact_secrets(text: str) -> str:
    return TOKEN_REDACT_RE.sub("oc_[REDACTED]", text)


def validate_base_url(url: str) -> str:
    if not isinstance(url, str) or not url:
        raise OciosoError(f"base URL invalida: esperado str nao vazia, obtido {url!r}")
    if any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() for c in url):
        raise OciosoError(f"base URL contem caracteres de controle ou espacos: {url!r}")
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError as exc:
        raise OciosoError(f"base URL malformada: {url!r}") from exc
    if not parsed.hostname:
        raise OciosoError(f"base URL deve informar hostname valido: {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise OciosoError(f"base URL nao pode conter credenciais (userinfo): {url!r}")
    if parsed.scheme == "https":
        return url.rstrip("/")
    if parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost"):
        return url.rstrip("/")
    raise OciosoError(f"base URL deve usar HTTPS (ou localhost para testes): {url!r}")


def _validate_task_id(task_id: Any) -> str:
    if (
        not isinstance(task_id, str)
        or not TASK_ID_RE.fullmatch(task_id)
        or task_id == "."
        or ".." in task_id
    ):
        raise OciosoError(f"task_id invalido: {task_id!r}")
    return task_id


def require_api_key() -> str:
    key = os.environ.get("OCIOSO_API_KEY", "").strip()
    if not key:
        raise OciosoError("variavel de ambiente OCIOSO_API_KEY nao definida")
    return key


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def write_strict_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8")


def _reject_non_finite_constant(value: str) -> Any:
    raise OciosoError(f"valor JSON nao finito: {value}")


def _parse_strict_finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise OciosoError(f"valor JSON nao finito (overflow IEEE-754): {token!r}")
    return value


def _validate_decoded_json_utf8_iterative(root: Any) -> None:
    stack: list[Any] = [root]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            try:
                current.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise OciosoError("string JSON decodificada com surrogate/UTF-8 invalido") from exc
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
            raise OciosoError("chave JSON com surrogate/UTF-8 invalido") from exc
        nfc_key = unicodedata.normalize("NFC", key)
        if key in obj:
            raise OciosoError(f"chave JSON duplicada: {key!r}")
        if nfc_key in seen_nfc:
            raise OciosoError(f"colisao de chaves JSON apos normalizacao NFC: {nfc_key!r}")
        seen_nfc.add(nfc_key)
        obj[key] = value
    return obj


def parse_strict_json(raw: str, *, context: str = "payload JSON") -> Any:
    """Desserializa JSON em modo estrito fail-closed AACA/F0.1 (stdlib-only), emitindo `OciosoError`.

    Rejeita constantes não-finitas (`NaN`, `Infinity`, `-Infinity`), overflow IEEE-754
    (`1e309`, `-1e309`), chaves duplicadas e colisões Unicode NFC/NFD, bem como
    surrogates escapados (`\\uD800`..`\\uDFFF`) em chaves ou valores.
    """
    if not isinstance(raw, str):
        raise OciosoError(
            f"entrada JSON invalida de {context}: esperado str, obtido {type(raw).__name__}"
        )
    try:
        raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise OciosoError(f"entrada JSON com surrogate/UTF-8 invalido de {context}") from exc
    try:
        parsed = json.loads(
            raw,
            parse_constant=_reject_non_finite_constant,
            object_pairs_hook=_reject_duplicate_keys,
            parse_float=_parse_strict_finite_float,
        )
    except json.JSONDecodeError as exc:
        raise OciosoError(f"resposta nao-JSON de {context}: {exc}") from exc
    _validate_decoded_json_utf8_iterative(parsed)
    return parsed


def _resolve_confined_output_path(output_dir: Path, name: str) -> Path:
    if not isinstance(name, str) or not name or "\x00" in name:
        raise OciosoError(f"nome de arquivo invalido no manifesto: {name!r}")
    rel = Path(name)
    if rel.is_absolute() or not rel.parts or ".." in rel.parts:
        raise OciosoError(f"caminho fora do diretorio de saida no manifesto: {name!r}")
    base = output_dir.resolve()
    target = (base / rel).resolve()
    if not target.is_relative_to(base):
        raise OciosoError(f"caminho fora do diretorio de saida no manifesto: {name!r}")
    return target


def write_manifest(output_dir: Path, filenames: list[str]) -> Path:
    manifest = output_dir / "MANIFEST.sha256"
    lines = [
        f"# MANIFEST.sha256 — ocioso_runner ({datetime.now(UTC).strftime('%Y-%m-%dT%H:%M:%SZ')})"
    ]
    validated = [(name, _resolve_confined_output_path(output_dir, name)) for name in filenames]
    seen: set[str] = set()
    for name, target in sorted(validated, key=lambda item: item[0]):
        if name in seen:
            continue
        seen.add(name)
        if target.is_file():
            lines.append(f"{sha256_file(target)}  {name}")
    manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return manifest


def http_json(
    method: str,
    url: str,
    *,
    api_key: str | None = None,
    body: dict[str, Any] | None = None,
    timeout: int = 30,
) -> dict[str, Any]:
    headers = {
        "Accept": "application/json",
        "User-Agent": "arkhe-ocioso-runner/1.0",
    }
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    data_bytes = None
    if body is not None:
        data_bytes = json.dumps(body, ensure_ascii=False, allow_nan=False).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        raise OciosoError(f"HTTP {exc.code} em {method} {url}: {redact_secrets(err_body[:400])}") from exc
    except urllib.error.URLError as exc:
        raise OciosoError(f"erro de rede em {method} {url}: {redact_secrets(str(exc.reason))}") from exc

    parsed = parse_strict_json(raw, context=f"{method} {url}")
    if not isinstance(parsed, dict):
        raise OciosoError(f"resposta inesperada de {method} {url}: esperado objeto JSON")
    return parsed


def extract_quote_total_cent(quote: dict[str, Any]) -> int | None:
    for key in ("total_maximo_cent", "total_max_cent", "total_cent", "valor_max_cent", "custo_max_cent"):
        val = quote.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            return val
    return None


def extract_quote_tempo_cent(quote: dict[str, Any]) -> int | None:
    val = quote.get("tempo_maximo_cent")
    if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
        return val
    return None


def extract_quote_dados_cent(quote: dict[str, Any]) -> int | None:
    dados = quote.get("dados")
    if isinstance(dados, dict):
        val = dados.get("maximo_cent")
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            return val
    return None


def build_task_payload(args: argparse.Namespace) -> dict[str, Any]:
    limite_min = getattr(args, "limite_min", None)
    if (
        isinstance(limite_min, bool)
        or not isinstance(limite_min, int)
        or limite_min <= 0
        or limite_min > 1440
    ):
        raise OciosoError("--limite-min deve ser inteiro entre 1 e 1440")
    imagem = getattr(args, "imagem", None)
    if not isinstance(imagem, str) or not imagem.strip():
        raise OciosoError("--imagem deve ser string nao vazia")
    comando = getattr(args, "comando", None)
    if not isinstance(comando, str) or not comando.strip():
        raise OciosoError("--comando deve ser string nao vazia")
    modelo = getattr(args, "modelo", None)
    vram_gb = getattr(args, "vram_gb", None)
    if vram_gb is not None and (
        isinstance(vram_gb, bool) or not isinstance(vram_gb, int) or vram_gb <= 0
    ):
        raise OciosoError("--vram-gb deve ser inteiro positivo")
    modo = getattr(args, "modo", None) or ("gpu" if modelo else "ci")
    payload: dict[str, Any] = {
        "tipo": "computador",
        "modo": modo,
        "imagem": imagem,
        "comando": comando,
        "limite_min": limite_min,
    }
    if getattr(args, "aparelho_id", None):
        payload["aparelho_id"] = args.aparelho_id
    if modo == "gpu":
        if not modelo and not getattr(args, "aparelho_id", None):
            raise OciosoError("no modo gpu informe --modelo (ex.: 'RTX 3090') ou --aparelho-id")
        if modelo:
            payload["modelo"] = modelo
        if vram_gb is not None:
            payload["vram_gb"] = vram_gb
    return payload


def save_task_bundle(output_dir: Path, task: dict[str, Any], extra_files: list[str] | None = None) -> list[str]:
    output_dir.mkdir(parents=True, exist_ok=True)
    emitted = list(extra_files or [])
    sanitized_task = parse_strict_json(
        redact_secrets(json.dumps(task, ensure_ascii=False, allow_nan=False)),
        context="save_task_bundle",
    )
    write_strict_json(output_dir / "task.json", sanitized_task)
    emitted.append("task.json")

    log_text = sanitized_task.get("log") or sanitized_task.get("saida") or ""
    if isinstance(log_text, str):
        (output_dir / "task.log").write_text(redact_secrets(log_text), encoding="utf-8")
        emitted.append("task.log")

    write_manifest(output_dir, emitted)
    return emitted


def cmd_gpus(args: argparse.Namespace) -> int:
    base_url = validate_base_url(args.base_url)
    api_key = os.environ.get("OCIOSO_API_KEY", "").strip() or None
    data = http_json("GET", f"{base_url}/api/gpus", api_key=api_key)
    models = data.get("modelos", [])
    if isinstance(models, list) and args.min_vram_gb > 0:
        filtered = [m for m in models if isinstance(m, dict) and (m.get("vram_gb") or 0) >= args.min_vram_gb]
        data = {**data, "modelos": filtered, "filtro_min_vram_gb": args.min_vram_gb}
    print(json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False))
    return 0


def cmd_quote(args: argparse.Namespace) -> int:
    base_url = validate_base_url(args.base_url)
    api_key = require_api_key()
    payload = build_task_payload(args)
    quote = http_json("POST", f"{base_url}/api/tarefas/orcamento", api_key=api_key, body=payload)
    if args.output_dir:
        out = Path(args.output_dir)
        out.mkdir(parents=True, exist_ok=True)
        write_strict_json(out / "quote.json", quote)
        write_manifest(out, ["quote.json"])
    print(json.dumps(quote, indent=2, ensure_ascii=False, allow_nan=False))
    return 0


def cmd_submit(args: argparse.Namespace) -> int:
    base_url = validate_base_url(args.base_url)
    api_key = require_api_key()
    payload = build_task_payload(args)
    quote = http_json("POST", f"{base_url}/api/tarefas/orcamento", api_key=api_key, body=payload)
    total_cent = extract_quote_total_cent(quote)
    tempo_cent = extract_quote_tempo_cent(quote)
    dados_cent = extract_quote_dados_cent(quote)
    saldo_ok = quote.get("saldo_ok")
    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    write_strict_json(out / "quote.json", quote)

    summary = {
        "modo": payload.get("modo"),
        "modelo": payload.get("modelo"),
        "vram_gb": payload.get("vram_gb"),
        "preco_h_cent": quote.get("preco_h_cent"),
        "preco_gb_cent": quote.get("preco_gb_cent"),
        "tempo_maximo_cent": tempo_cent,
        "dados_reserva_reembolsavel_cent": dados_cent,
        "total_maximo_cent": total_cent,
        "saldo_ok": saldo_ok,
        "limite_min": args.limite_min,
        "confirm_price": args.confirm_price,
    }
    if "saldo_ok" in quote and quote["saldo_ok"] is not True:
        write_manifest(out, ["quote.json"])
        raise OciosoError(
            "saldo insuficiente para este modo/placa (saldo_ok=false; GPU exige saldo_pago_cent > 0) "
            f"(resumo={json.dumps(summary, ensure_ascii=False, allow_nan=False)})"
        )
    if not args.confirm_price:
        write_manifest(out, ["quote.json"])
        raise OciosoError(
            "confirmacao explicita obrigatoria: revise quote.json e repita com --confirm-price "
            f"(resumo={json.dumps(summary, ensure_ascii=False, allow_nan=False)})"
        )
    if args.max_tempo_cent is not None:
        if tempo_cent is None:
            write_manifest(out, ["quote.json"])
            raise OciosoError("orcamento nao informou tempo_maximo_cent; bloqueado por --max-tempo-cent")
        if tempo_cent > args.max_tempo_cent:
            write_manifest(out, ["quote.json"])
            raise OciosoError(
                f"custo maximo de computacao ({tempo_cent} cent) excede --max-tempo-cent ({args.max_tempo_cent} cent)"
            )
    if args.max_total_cent is not None:
        if total_cent is None:
            write_manifest(out, ["quote.json"])
            raise OciosoError("orcamento nao informou total em centavos; bloqueado por --max-total-cent")
        if total_cent > args.max_total_cent:
            write_manifest(out, ["quote.json"])
            raise OciosoError(
                f"total do orcamento ({total_cent} cent) excede --max-total-cent ({args.max_total_cent} cent)"
            )

    locked_payload = dict(payload)
    if "preco_h_cent" in quote:
        locked_payload["preco_h_cent"] = quote["preco_h_cent"]
    if "preco_gb_cent" in quote:
        locked_payload["preco_gb_cent"] = quote["preco_gb_cent"]

    task = http_json("POST", f"{base_url}/api/tarefas", api_key=api_key, body=locked_payload)
    raw_task_id = task.get("id") if task.get("id") is not None else task.get("tarefa_id")
    task_id = _validate_task_id(raw_task_id) if raw_task_id is not None else None

    if args.poll and task_id:
        deadline = time.monotonic() + args.poll_timeout_seconds
        while time.monotonic() < deadline:
            state = str(task.get("estado") or task.get("status") or "").lower()
            if state in TERMINAL_STATES:
                break
            time.sleep(max(0.1, args.poll_interval_seconds))
            task = http_json("GET", f"{base_url}/api/tarefas/{task_id}", api_key=api_key)

    save_task_bundle(out, task, extra_files=["quote.json"])
    print(
        json.dumps(
            {"id": task_id, "estado": task.get("estado"), "output_dir": str(out)},
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        )
    )
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    base_url = validate_base_url(args.base_url)
    task_id = _validate_task_id(args.task_id)
    api_key = require_api_key()
    task = http_json("GET", f"{base_url}/api/tarefas/{task_id}", api_key=api_key)
    if args.output_dir:
        save_task_bundle(Path(args.output_dir), task)
    print(json.dumps(task, indent=2, ensure_ascii=False, allow_nan=False))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_gpus = sub.add_parser("gpus", help="Lista GPUs disponiveis em GET /api/gpus")
    p_gpus.add_argument("--min-vram-gb", type=int, default=0)
    p_gpus.set_defaults(func=cmd_gpus)

    p_quote = sub.add_parser("quote", help="Executa POST /api/tarefas/orcamento sem cobrar")
    p_quote.add_argument("--modo", choices=("ci", "bare_metal", "gpu", "comando", "adb"), default=None)
    p_quote.add_argument("--modelo", default=None, help="Ex.: 'RTX 3090' (modo gpu)")
    p_quote.add_argument("--vram-gb", type=int, default=None, help="Variante VRAM em GB (ex.: 24)")
    p_quote.add_argument("--imagem", default="nvidia/cuda:12.4.1-runtime-ubuntu22.04")
    p_quote.add_argument("--comando", required=True)
    p_quote.add_argument("--limite-min", type=int, default=10)
    p_quote.add_argument("--aparelho-id", default=None)
    p_quote.add_argument("--output-dir", default=None)
    p_quote.set_defaults(func=cmd_quote)

    p_submit = sub.add_parser("submit", help="Orca e cria tarefa travando preco (exige --confirm-price)")
    p_submit.add_argument("--modo", choices=("ci", "bare_metal", "gpu", "comando", "adb"), default=None)
    p_submit.add_argument("--modelo", default=None, help="Ex.: 'RTX 3090' (modo gpu)")
    p_submit.add_argument("--vram-gb", type=int, default=None, help="Variante VRAM em GB (ex.: 24)")
    p_submit.add_argument("--imagem", default="nvidia/cuda:12.4.1-runtime-ubuntu22.04")
    p_submit.add_argument("--comando", required=True)
    p_submit.add_argument("--limite-min", type=int, default=10)
    p_submit.add_argument("--aparelho-id", default=None)
    p_submit.add_argument("--output-dir", required=True)
    p_submit.add_argument("--confirm-price", action="store_true")
    p_submit.add_argument("--max-tempo-cent", type=int, default=None, help="Teto de computacao (tempo_maximo_cent)")
    p_submit.add_argument("--max-total-cent", type=int, default=None, help="Teto total incluindo reserva reembolsavel")
    p_submit.add_argument("--poll", action="store_true")
    p_submit.add_argument("--poll-interval-seconds", type=float, default=5.0)
    p_submit.add_argument("--poll-timeout-seconds", type=float, default=600.0)
    p_submit.set_defaults(func=cmd_submit)

    p_status = sub.add_parser("status", help="Consulta GET /api/tarefas/{id} e salva log/manifesto")
    p_status.add_argument("--task-id", required=True)
    p_status.add_argument("--output-dir", default=None)
    p_status.set_defaults(func=cmd_status)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except OciosoError as exc:
        print(f"FAIL: {redact_secrets(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
