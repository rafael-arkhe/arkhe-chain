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
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ClassVar

_GPU_OPS_DIR = str(Path(__file__).resolve().parent)
if _GPU_OPS_DIR not in sys.path:
    sys.path.insert(0, _GPU_OPS_DIR)

from path_confinement import PathConfinementError, resolve_confined_path  # noqa: E402

_ssot_validate_http_url_syntax: Callable[..., str] | None = None
try:
    from arkhe_runtime.http_egress import (
        validate_http_url_syntax as _imported_validate_http_url_syntax,
    )
except (
    ImportError
):  # pragma: no cover - fallback stdlib para execucoes isoladas (ex.: Dockerfile.gpu)
    pass
else:
    _ssot_validate_http_url_syntax = _imported_validate_http_url_syntax

DEFAULT_BASE_URL = "https://ocioso.genesisinnovation.io"
TOKEN_REDACT_RE = re.compile(r"\boc_[A-Za-z0-9_\-]{6,}\b")
TERMINAL_STATES = frozenset({"concluida", "falhou", "cancelada", "erro", "timeout", "encerrada"})
ALLOWED_MODOS = ("ci", "bare_metal", "gpu", "comando", "adb")
TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
QUOTE_TOTAL_KEYS = (
    "total_maximo_cent",
    "total_max_cent",
    "total_cent",
    "valor_max_cent",
    "custo_max_cent",
)


class OciosoError(RuntimeError):
    """Erro fail-closed emitido pelo adaptador Ocioso."""


def redact_secrets(text: str) -> str:
    return TOKEN_REDACT_RE.sub("oc_[REDACTED]", text)


def _require_strict_int(
    value: Any,
    *,
    field_name: str,
    minimum: int,
    maximum: int | None = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        comparator = (
            f"inteiro no intervalo [{minimum}, {maximum}]"
            if maximum is not None
            else ("inteiro positivo" if minimum == 1 else f"inteiro >= {minimum}")
        )
        raise OciosoError(f"{field_name} deve ser {comparator}")
    if value < minimum or (maximum is not None and value > maximum):
        comparator = (
            f"inteiro no intervalo [{minimum}, {maximum}]"
            if maximum is not None
            else ("inteiro positivo" if minimum == 1 else f"inteiro >= {minimum}")
        )
        raise OciosoError(f"{field_name} deve ser {comparator}")
    return value


def _require_positive_finite_float(value: Any, *, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise OciosoError(f"{field_name} deve ser numero finito > 0")
    numeric = float(value)
    if not math.isfinite(numeric) or numeric <= 0.0:
        raise OciosoError(f"{field_name} deve ser numero finito > 0")
    return numeric


def _require_non_empty_str(
    value: Any,
    *,
    field_name: str,
    require_printable: bool = False,
) -> str:
    if not isinstance(value, str) or not value.strip():
        raise OciosoError(f"{field_name} deve ser string nao vazia")
    if "\x00" in value:
        raise OciosoError(f"{field_name} contem byte nulo invalido")
    if require_printable and not value.isprintable():
        raise OciosoError(f"{field_name} deve ser string nao vazia sem caracteres de controle")
    return value


def _validate_http_url_syntax_fallback(url: str) -> str:
    """Fallback stdlib estrito equivalente a `arkhe_runtime.http_egress.validate_http_url_syntax`."""
    if not isinstance(url, str) or not url:
        raise OciosoError(f"base URL invalida: {url!r}")
    if not url.isprintable() or any(
        ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F or ch.isspace() for ch in url
    ):
        raise OciosoError(f"base URL contem espacos ou caracteres de controle invalidos: {url!r}")
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise OciosoError(f"base URL malformada: {redact_secrets(url)!r}") from exc
    if parsed.scheme.lower() not in ("http", "https"):
        raise OciosoError(
            f"base URL deve usar HTTPS (ou localhost para testes): {redact_secrets(url)!r}"
        )
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise OciosoError(
            f"base URL nao pode conter credenciais embutidas: {redact_secrets(url)!r}"
        )
    if not parsed.netloc or not parsed.hostname:
        raise OciosoError(f"base URL deve informar hostname valido: {redact_secrets(url)!r}")

    host_port = parsed.netloc
    if host_port.startswith("["):
        _, sep, remainder = host_port.partition("]")
        if not sep:
            raise OciosoError(f"base URL com host IPv6 malformado: {redact_secrets(url)!r}")
        if remainder and not remainder.startswith(":"):
            raise OciosoError(f"base URL com autoridade malformada: {redact_secrets(url)!r}")
        port_part: str | None = remainder[1:] if remainder.startswith(":") else None
    elif ":" in host_port:
        _, _, port_part = host_port.partition(":")
    else:
        port_part = None

    if port_part is not None and (
        not port_part or not port_part.isascii() or not port_part.isdigit()
    ):
        raise OciosoError(f"base URL contem porta invalida: {redact_secrets(url)!r}")

    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise OciosoError(f"base URL contem porta invalida: {redact_secrets(url)!r}") from exc
    if parsed_port is not None and not (1 <= parsed_port <= 65535):
        raise OciosoError(f"base URL contem porta fora de 1..65535: {redact_secrets(url)!r}")

    before_frag, has_frag, _ = url.partition("#")
    _, has_query, _ = before_frag.partition("?")
    if parsed.query or has_query or parsed.fragment or has_frag:
        raise OciosoError(f"base URL nao pode conter query ou fragmento: {redact_secrets(url)!r}")
    return url


def _validate_http_url_syntax(url: str) -> str:
    if _ssot_validate_http_url_syntax is not None:
        try:
            return _ssot_validate_http_url_syntax(url, allow_query=False, allow_fragment=False)
        except ValueError as exc:
            raise OciosoError(redact_secrets(str(exc))) from exc
    return _validate_http_url_syntax_fallback(url)


def validate_base_url(url: str) -> str:
    validated = _validate_http_url_syntax(url)
    if not validated.isprintable():
        raise OciosoError(
            f"base URL contem espacos ou caracteres de controle invalidos: {redact_secrets(url)!r}"
        )
    try:
        parsed = urllib.parse.urlparse(validated)
    except ValueError as exc:
        raise OciosoError(f"base URL malformada: {redact_secrets(url)!r}") from exc
    if parsed.params:
        raise OciosoError(
            f"base URL nao pode conter query, params ou fragmento: {redact_secrets(url)!r}"
        )
    if not parsed.netloc or not parsed.hostname:
        raise OciosoError(f"base URL deve informar hostname valido: {redact_secrets(url)!r}")
    if ";" in parsed.netloc or ";" in parsed.hostname:
        raise OciosoError(
            f"base URL contem caracteres invalidos no hostname: {redact_secrets(url)!r}"
        )
    if parsed.scheme == "https":
        return validated.rstrip("/")
    if parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost", "::1"):
        return validated.rstrip("/")
    raise OciosoError(
        f"base URL deve usar HTTPS (ou localhost para testes): {redact_secrets(url)!r}"
    )


def validate_task_id(task_id: Any) -> str:
    if not isinstance(task_id, str) or not TASK_ID_RE.fullmatch(task_id) or ".." in task_id:
        raise OciosoError(
            f"task_id invalido (esperado identificador seguro sem path traversal): {task_id!r}"
        )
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
    path.write_text(
        json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8"
    )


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


def write_manifest(output_dir: Path, filenames: list[str]) -> Path:
    base_dir = output_dir.resolve()
    manifest = base_dir / "MANIFEST.sha256"
    lines = [
        f"# MANIFEST.sha256 — ocioso_runner ({datetime.now(UTC).strftime('%Y-%m-%dT%H:%M:%SZ')})"
    ]
    resolved_entries: dict[str, Path] = {}
    for name in filenames:
        try:
            rel_name, target = resolve_confined_path(
                name,
                base_dir=base_dir,
                field_name="manifest.filename",
                base_label="diretorio de saida",
            )
        except PathConfinementError as exc:
            raise OciosoError(str(exc)) from exc
        if not target.is_file():
            raise OciosoError(f"arquivo ausente ou invalido para MANIFEST.sha256: {rel_name!r}")
        resolved_entries[rel_name] = target
    for rel_name in sorted(resolved_entries):
        lines.append(f"{sha256_file(resolved_entries[rel_name])}  {rel_name}")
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
        raise OciosoError(
            f"HTTP {exc.code} em {method} {url}: {redact_secrets(err_body[:400])}"
        ) from exc
    except urllib.error.URLError as exc:
        raise OciosoError(
            f"erro de rede em {method} {url}: {redact_secrets(str(exc.reason))}"
        ) from exc

    parsed = parse_strict_json(raw, context=f"{method} {url}")
    if not isinstance(parsed, dict):
        raise OciosoError(f"resposta inesperada de {method} {url}: esperado objeto JSON")
    return parsed


def extract_quote_total_cent(quote: dict[str, Any]) -> int | None:
    for key in QUOTE_TOTAL_KEYS:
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


@dataclass(frozen=True, slots=True)
class OciosoTaskRequest:
    """Validador declarativo tipado para requisicao de tarefa Ocioso (`strict=True`, `extra='forbid'`)."""

    strict: ClassVar[bool] = True
    extra: ClassVar[str] = "forbid"

    modo: str
    imagem: str
    comando: str
    limite_min: int
    modelo: str | None = None
    vram_gb: int | None = None
    aparelho_id: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.modo, str) or self.modo not in ALLOWED_MODOS:
            raise OciosoError(f"modo invalido: {self.modo!r} (permitidos: {ALLOWED_MODOS})")
        _require_non_empty_str(self.imagem, field_name="imagem", require_printable=True)
        _require_non_empty_str(self.comando, field_name="comando", require_printable=False)
        if (
            isinstance(self.limite_min, bool)
            or not isinstance(self.limite_min, int)
            or self.limite_min <= 0
            or self.limite_min > 1440
        ):
            raise OciosoError("--limite-min deve estar entre 1 e 1440")
        if self.modelo is not None:
            _require_non_empty_str(self.modelo, field_name="modelo", require_printable=True)
        if self.aparelho_id is not None:
            _require_non_empty_str(
                self.aparelho_id, field_name="aparelho_id", require_printable=True
            )
        if self.vram_gb is not None:
            if (
                isinstance(self.vram_gb, bool)
                or not isinstance(self.vram_gb, int)
                or self.vram_gb <= 0
            ):
                raise OciosoError("--vram-gb deve ser inteiro positivo")
        if self.modo == "gpu" and not self.modelo and not self.aparelho_id:
            raise OciosoError("no modo gpu informe --modelo (ex.: 'RTX 3090') ou --aparelho-id")

    @classmethod
    def from_args(cls, args: argparse.Namespace) -> OciosoTaskRequest:
        modelo = getattr(args, "modelo", None)
        vram_gb = getattr(args, "vram_gb", None)
        aparelho_id = getattr(args, "aparelho_id", None)
        modo = getattr(args, "modo", None) or ("gpu" if modelo else "ci")
        return cls(
            modo=modo,
            imagem=getattr(args, "imagem", None),  # type: ignore[arg-type]
            comando=getattr(args, "comando", None),  # type: ignore[arg-type]
            limite_min=getattr(args, "limite_min", None),  # type: ignore[arg-type]
            modelo=modelo,
            vram_gb=vram_gb,
            aparelho_id=aparelho_id,
        )

    def to_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "tipo": "computador",
            "modo": self.modo,
            "imagem": self.imagem,
            "comando": self.comando,
            "limite_min": self.limite_min,
        }
        if self.aparelho_id:
            payload["aparelho_id"] = self.aparelho_id
        if self.modo == "gpu":
            if self.modelo:
                payload["modelo"] = self.modelo
            if self.vram_gb is not None:
                payload["vram_gb"] = self.vram_gb
        return payload


@dataclass(frozen=True, slots=True)
class OciosoQuoteCheck:
    """Validador declarativo tipado para orcamento e trava de preco Ocioso (`strict=True`, `extra='forbid'`)."""

    strict: ClassVar[bool] = True
    extra: ClassVar[str] = "forbid"

    preco_h_cent: int
    preco_gb_cent: int
    total_maximo_cent: int | None
    tempo_maximo_cent: int | None
    dados_maximo_cent: int | None
    saldo_ok: bool | None

    def __post_init__(self) -> None:
        _require_strict_int(self.preco_h_cent, field_name="orcamento.preco_h_cent", minimum=0)
        _require_strict_int(self.preco_gb_cent, field_name="orcamento.preco_gb_cent", minimum=0)
        if self.total_maximo_cent is not None:
            _require_strict_int(
                self.total_maximo_cent, field_name="orcamento.total_maximo_cent", minimum=0
            )
        if self.tempo_maximo_cent is not None:
            _require_strict_int(
                self.tempo_maximo_cent, field_name="orcamento.tempo_maximo_cent", minimum=0
            )
        if self.dados_maximo_cent is not None:
            _require_strict_int(
                self.dados_maximo_cent, field_name="orcamento.dados.maximo_cent", minimum=0
            )
        if self.saldo_ok is not None and not isinstance(self.saldo_ok, bool):
            raise OciosoError("orcamento.saldo_ok deve ser booleano")

    @classmethod
    def from_quote(cls, quote: dict[str, Any]) -> OciosoQuoteCheck:
        if not isinstance(quote, dict):
            raise OciosoError("orcamento deve ser um objeto JSON")
        if "preco_h_cent" not in quote or "preco_gb_cent" not in quote:
            raise OciosoError(
                "orcamento nao informou preco_h_cent/preco_gb_cent para trava de preco"
            )
        preco_h_cent = _require_strict_int(
            quote.get("preco_h_cent"), field_name="orcamento.preco_h_cent", minimum=0
        )
        preco_gb_cent = _require_strict_int(
            quote.get("preco_gb_cent"), field_name="orcamento.preco_gb_cent", minimum=0
        )
        if "saldo_ok" in quote:
            raw_saldo_ok = quote["saldo_ok"]
            if not isinstance(raw_saldo_ok, bool):
                raise OciosoError("orcamento.saldo_ok deve ser booleano")
        else:
            raw_saldo_ok = None
        return cls(
            preco_h_cent=preco_h_cent,
            preco_gb_cent=preco_gb_cent,
            total_maximo_cent=extract_quote_total_cent(quote),
            tempo_maximo_cent=extract_quote_tempo_cent(quote),
            dados_maximo_cent=extract_quote_dados_cent(quote),
            saldo_ok=raw_saldo_ok,
        )

    def build_summary(self, request: OciosoTaskRequest, *, confirm_price: bool) -> dict[str, Any]:
        return {
            "modo": request.modo,
            "modelo": request.modelo if request.modo == "gpu" else None,
            "vram_gb": request.vram_gb if request.modo == "gpu" else None,
            "preco_h_cent": self.preco_h_cent,
            "preco_gb_cent": self.preco_gb_cent,
            "tempo_maximo_cent": self.tempo_maximo_cent,
            "dados_reserva_reembolsavel_cent": self.dados_maximo_cent,
            "total_maximo_cent": self.total_maximo_cent,
            "saldo_ok": self.saldo_ok,
            "limite_min": request.limite_min,
            "confirm_price": confirm_price,
        }

    def enforce_policy(
        self,
        request: OciosoTaskRequest,
        *,
        confirm_price: bool,
        max_tempo_cent: int | None,
        max_total_cent: int | None,
    ) -> None:
        summary = self.build_summary(request, confirm_price=confirm_price)
        if self.saldo_ok is False:
            raise OciosoError(
                "saldo insuficiente para este modo/placa (saldo_ok=false; GPU exige saldo_pago_cent > 0) "
                f"(resumo={json.dumps(summary, ensure_ascii=False, allow_nan=False)})"
            )
        if not confirm_price:
            raise OciosoError(
                "confirmacao explicita obrigatoria: revise quote.json e repita com --confirm-price "
                f"(resumo={json.dumps(summary, ensure_ascii=False, allow_nan=False)})"
            )
        if max_tempo_cent is not None:
            _require_strict_int(max_tempo_cent, field_name="--max-tempo-cent", minimum=0)
            if self.tempo_maximo_cent is None:
                raise OciosoError(
                    "orcamento nao informou tempo_maximo_cent; bloqueado por --max-tempo-cent"
                )
            if self.tempo_maximo_cent > max_tempo_cent:
                raise OciosoError(
                    f"custo maximo de computacao ({self.tempo_maximo_cent} cent) excede --max-tempo-cent ({max_tempo_cent} cent)"
                )
        if max_total_cent is not None:
            _require_strict_int(max_total_cent, field_name="--max-total-cent", minimum=0)
            if self.total_maximo_cent is None:
                raise OciosoError(
                    "orcamento nao informou total em centavos; bloqueado por --max-total-cent"
                )
            if self.total_maximo_cent > max_total_cent:
                raise OciosoError(
                    f"total do orcamento ({self.total_maximo_cent} cent) excede --max-total-cent ({max_total_cent} cent)"
                )

    def locked_payload(self, base_payload: dict[str, Any]) -> dict[str, Any]:
        locked = dict(base_payload)
        locked["preco_h_cent"] = self.preco_h_cent
        locked["preco_gb_cent"] = self.preco_gb_cent
        return locked


def build_task_payload(args: argparse.Namespace) -> dict[str, Any]:
    return OciosoTaskRequest.from_args(args).to_payload()


def save_task_bundle(
    output_dir: Path, task: dict[str, Any], extra_files: list[str] | None = None
) -> list[str]:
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
        filtered = [
            m for m in models if isinstance(m, dict) and (m.get("vram_gb") or 0) >= args.min_vram_gb
        ]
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
    request = OciosoTaskRequest.from_args(args)
    if args.poll:
        _require_positive_finite_float(
            args.poll_interval_seconds, field_name="--poll-interval-seconds"
        )
        _require_positive_finite_float(
            args.poll_timeout_seconds, field_name="--poll-timeout-seconds"
        )
    payload = request.to_payload()
    quote = http_json("POST", f"{base_url}/api/tarefas/orcamento", api_key=api_key, body=payload)
    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    write_strict_json(out / "quote.json", quote)

    try:
        quote_check = OciosoQuoteCheck.from_quote(quote)
        quote_check.enforce_policy(
            request,
            confirm_price=bool(args.confirm_price),
            max_tempo_cent=args.max_tempo_cent,
            max_total_cent=args.max_total_cent,
        )
    except OciosoError:
        write_manifest(out, ["quote.json"])
        raise

    locked_payload = quote_check.locked_payload(payload)
    task = http_json("POST", f"{base_url}/api/tarefas", api_key=api_key, body=locked_payload)
    raw_task_id = task.get("id") if task.get("id") is not None else task.get("tarefa_id")
    task_id: str | None = None

    if args.poll:
        if raw_task_id is None or raw_task_id == "":
            save_task_bundle(out, task, extra_files=["quote.json"])
            raise OciosoError("resposta de criacao da tarefa nao informou id valido para polling")
        polled_task_id = validate_task_id(raw_task_id)
        task_id = polled_task_id
        deadline = time.monotonic() + args.poll_timeout_seconds
        while True:
            state = str(task.get("estado") or task.get("status") or "").lower()
            if state in TERMINAL_STATES:
                break
            if time.monotonic() >= deadline:
                save_task_bundle(out, task, extra_files=["quote.json"])
                raise OciosoError(
                    f"timeout aguardando estado terminal da tarefa {polled_task_id} (ultimo estado={state!r})"
                )
            time.sleep(max(0.1, args.poll_interval_seconds))
            task = http_json("GET", f"{base_url}/api/tarefas/{polled_task_id}", api_key=api_key)
    elif raw_task_id is not None and raw_task_id != "":
        task_id = validate_task_id(raw_task_id)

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
    task_id = validate_task_id(args.task_id)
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
    p_quote.add_argument(
        "--modo", choices=("ci", "bare_metal", "gpu", "comando", "adb"), default=None
    )
    p_quote.add_argument("--modelo", default=None, help="Ex.: 'RTX 3090' (modo gpu)")
    p_quote.add_argument("--vram-gb", type=int, default=None, help="Variante VRAM em GB (ex.: 24)")
    p_quote.add_argument("--imagem", default="nvidia/cuda:12.4.1-runtime-ubuntu22.04")
    p_quote.add_argument("--comando", required=True)
    p_quote.add_argument("--limite-min", type=int, default=10)
    p_quote.add_argument("--aparelho-id", default=None)
    p_quote.add_argument("--output-dir", default=None)
    p_quote.set_defaults(func=cmd_quote)

    p_submit = sub.add_parser(
        "submit", help="Orca e cria tarefa travando preco (exige --confirm-price)"
    )
    p_submit.add_argument(
        "--modo", choices=("ci", "bare_metal", "gpu", "comando", "adb"), default=None
    )
    p_submit.add_argument("--modelo", default=None, help="Ex.: 'RTX 3090' (modo gpu)")
    p_submit.add_argument("--vram-gb", type=int, default=None, help="Variante VRAM em GB (ex.: 24)")
    p_submit.add_argument("--imagem", default="nvidia/cuda:12.4.1-runtime-ubuntu22.04")
    p_submit.add_argument("--comando", required=True)
    p_submit.add_argument("--limite-min", type=int, default=10)
    p_submit.add_argument("--aparelho-id", default=None)
    p_submit.add_argument("--output-dir", required=True)
    p_submit.add_argument("--confirm-price", action="store_true")
    p_submit.add_argument(
        "--max-tempo-cent", type=int, default=None, help="Teto de computacao (tempo_maximo_cent)"
    )
    p_submit.add_argument(
        "--max-total-cent", type=int, default=None, help="Teto total incluindo reserva reembolsavel"
    )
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
