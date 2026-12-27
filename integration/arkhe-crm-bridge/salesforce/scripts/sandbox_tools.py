"""Sandbox-only authenticated tooling. Tokens remain in memory, never evidence."""

import json
import math
import shutil
import subprocess
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from typing import Any, NoReturn

DEFAULT_CONNECTOR_TIMEOUT_S = 10.0


def validate_connector_timeout(timeout_seconds: float) -> float:
    """Valida em modo fail-closed o timeout do conector contra o SLA canônico de 10s."""
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
        raise ValueError(
            "FAIL_CLOSED: timeout_seconds deve ser número finito no intervalo "
            f"(0, {DEFAULT_CONNECTOR_TIMEOUT_S}]"
        )
    value = float(timeout_seconds)
    if not math.isfinite(value) or value <= 0.0 or value > DEFAULT_CONNECTOR_TIMEOUT_S:
        raise ValueError(
            "FAIL_CLOSED: timeout_seconds fora do SLA canônico "
            f"(0 < timeout_seconds <= {DEFAULT_CONNECTOR_TIMEOUT_S}): {timeout_seconds!r}"
        )
    return value


def _reject_non_finite_constant(token: str) -> NoReturn:
    """Rejeita em modo fail-closed constantes JSON não-finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise ValueError(
        f"FAIL_CLOSED: constante JSON não-finita proibida pela disciplina AACA/F0.1: {token!r}"
    )


def _parse_finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(
            f"FAIL_CLOSED: float JSON não-finito proibido pela disciplina AACA/F0.1: {token!r}"
        )
    return value


def _normalize_utf8_nfc(value: str) -> str:
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(
            f"FAIL_CLOSED: string UTF-8 inválida proibida pela disciplina AACA/F0.1: {exc}"
        ) from exc
    return unicodedata.normalize("NFC", value)


def _normalize_nfc_value(value: Any) -> Any:
    if isinstance(value, str):
        return _normalize_utf8_nfc(value)
    if isinstance(value, list):
        return [_normalize_nfc_value(item) for item in value]
    if isinstance(value, dict):
        return {k: _normalize_nfc_value(v) for k, v in value.items()}
    return value


def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita em modo fail-closed chaves JSON duplicadas (incluindo colisões pós-NFC)."""
    result: dict[str, Any] = {}
    for raw_key, raw_value in pairs:
        key = _normalize_utf8_nfc(raw_key)
        if key in result:
            raise ValueError(
                f"FAIL_CLOSED: chave JSON duplicada ou colisão NFC proibida pela disciplina AACA/F0.1: {key!r}"
            )
        result[key] = raw_value
    return result


def _validate_strict_json_value(value: Any) -> None:
    """Valida recursivamente valores para serialização JSON estrita (AACA/F0.1)."""
    if isinstance(value, str):
        _normalize_utf8_nfc(value)
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(
                f"FAIL_CLOSED: float não-finito proibido pela disciplina AACA/F0.1: {value!r}"
            )
        return
    if isinstance(value, dict):
        seen_nfc: set[str] = set()
        for key, item in value.items():
            if isinstance(key, str):
                nfc_key = _normalize_utf8_nfc(key)
                if nfc_key in seen_nfc:
                    raise ValueError(
                        f"FAIL_CLOSED: colisão NFC em chave JSON proibida pela disciplina AACA/F0.1: {key!r}"
                    )
                seen_nfc.add(nfc_key)
            _validate_strict_json_value(item)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _validate_strict_json_value(item)


def strict_json_loads(raw: str | bytes | bytearray) -> Any:
    """Desserializa JSON em modo estrito fail-closed (AACA/F0.1, stdlib-only).

    Rejeita UTF-8 inválido, constantes não-finitas (`NaN`, `Infinity`, `-Infinity`),
    overflow de float e chaves duplicadas em objetos JSON (incluindo colisões NFC).
    """
    if isinstance(raw, (bytes, bytearray)):
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError(
                f"FAIL_CLOSED: entrada JSON com UTF-8 inválido proibida pela disciplina AACA/F0.1: {exc}"
            ) from exc
    elif isinstance(raw, str):
        try:
            raw.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError(
                f"FAIL_CLOSED: entrada JSON com UTF-8 inválido proibida pela disciplina AACA/F0.1: {exc}"
            ) from exc
        text = raw
    else:
        raise ValueError(
            "FAIL_CLOSED: entrada JSON estrita AACA/F0.1 deve ser str/bytes, "
            f"obtido {type(raw).__name__}"
        )
    parsed = json.loads(
        text,
        parse_constant=_reject_non_finite_constant,
        parse_float=_parse_finite_float,
        object_pairs_hook=_strict_object_pairs_hook,
    )
    return _normalize_nfc_value(parsed)


def strict_json_dumps(value: Any, **kwargs: Any) -> str:
    """Serializa JSON em modo estrito fail-closed (AACA/F0.1, `allow_nan=False`)."""
    if kwargs.get("allow_nan") is True:
        raise ValueError("FAIL_CLOSED: allow_nan=True é proibido em strict_json_dumps")
    _validate_strict_json_value(value)
    kwargs["allow_nan"] = False
    return json.dumps(value, **kwargs)


class Sandbox:
    timeout_seconds: float = DEFAULT_CONNECTOR_TIMEOUT_S

    def __init__(
        self,
        alias,
        expected_sandbox=True,
        timeout_seconds: float = DEFAULT_CONNECTOR_TIMEOUT_S,
    ):
        self.timeout_seconds = validate_connector_timeout(timeout_seconds)
        self.sf = shutil.which("sf")
        if not self.sf:
            raise RuntimeError("Salesforce CLI (sf) is required; no command was executed")
        process = subprocess.run(
            [self.sf, "org", "display", "--target-org", alias, "--verbose", "--json"],
            capture_output=True,
            text=True,
            timeout=self.timeout_seconds,
        )
        if process.returncode:
            raise RuntimeError("Cannot access the selected authenticated org")
        result = strict_json_loads(process.stdout)["result"]
        self.url = result["instanceUrl"].rstrip("/")
        self.token = result["accessToken"]
        if urllib.parse.urlparse(self.url).scheme != "https":
            raise RuntimeError("HTTPS org endpoint required")
        rows = self.query("SELECT Id, IsSandbox FROM Organization")
        if len(rows) != 1 or rows[0].get("IsSandbox") is not expected_sandbox:
            raise RuntimeError(
                "Refusing to operate: Organization.IsSandbox differs from the explicit target type"
            )
        self.org_id = rows[0]["Id"]

    def request(
        self,
        method,
        resource,
        payload=None,
        evidence=None,
        timeout_seconds: float = DEFAULT_CONNECTOR_TIMEOUT_S,
    ):
        effective_timeout = min(
            validate_connector_timeout(self.timeout_seconds),
            validate_connector_timeout(timeout_seconds),
        )
        data = None if payload is None else strict_json_dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            self.url + "/services/data/v65.0/" + resource,
            data=data,
            method=method,
            headers={"Authorization": "Bearer " + self.token, "Content-Type": "application/json"},
        )
        started = time.perf_counter()
        if evidence is not None:
            evidence["client_started_at"] = datetime.now(UTC).isoformat()
        try:
            with urllib.request.urlopen(request, timeout=effective_timeout) as response:
                if evidence is not None:
                    evidence["response_request_id_headers"] = {
                        k: v
                        for k, v in response.headers.items()
                        if k.lower() in {"x-sfdc-request-id", "x-request-id", "sforce-request-id"}
                    }
                body = response.read()
                return response.status, strict_json_loads(body) if body else None
        except urllib.error.HTTPError as error:
            if evidence is not None:
                evidence["response_request_id_headers"] = {
                    k: v
                    for k, v in error.headers.items()
                    if k.lower() in {"x-sfdc-request-id", "x-request-id", "sforce-request-id"}
                }
            body = error.read()
            return error.code, strict_json_loads(body) if body else None
        finally:
            if evidence is not None:
                evidence["client_finished_at"] = datetime.now(UTC).isoformat()
                evidence["client_elapsed_ms"] = round((time.perf_counter() - started) * 1000, 3)

    def query(self, soql):
        status, body = self.request("GET", "query?" + urllib.parse.urlencode({"q": soql}))
        if status != 200:
            raise RuntimeError("Sandbox query failed; verify API and object access")
        if body.get("done") is not True:
            raise RuntimeError("Unexpected paginated query")
        return body["records"]
