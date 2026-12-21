#!/usr/bin/env python3
"""CLI executável de contenção/quarentena fail-closed, coleta forense e verificação SHA-256.

Contrato do pacote forense (bundle):
- ``incident-metadata.json``: metadados do incidente, alerta sanitizado e resultado de drill.
- ``quarantine-plan.json``: plano/manifesto de contenção (label ``arkhe.io/quarantine=true``,
  ``NetworkPolicy`` com ``ingress: []`` e ``egress: []``, ou ``emergency.halt=true``).
- ``logs-redacted.log``: logs capturados/redigidos sem segredos ou tokens literais.
- ``process-socket-snapshot.json``: snapshot de processos e sockets (ou fixture em ``dry-run``).
- ``timeline.json``: linha do tempo UTC (``detected_at``, ``alerted_at``, ``contained_at``,
  ``mttd_seconds``, ``mttr_containment_seconds`` e teto do playbook).
- ``SHA256SUMS.json``: cadeia de custódia SHA-256 cobrindo todos os arquivos do bundle.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"
QUARANTINE_LABEL_KEY = "arkhe.io/quarantine"
QUARANTINE_LABEL_VALUE = "true"
SHA256SUMS_FILENAME = "SHA256SUMS.json"

REQUIRED_BUNDLE_FILES: tuple[str, ...] = (
    "incident-metadata.json",
    "quarantine-plan.json",
    "logs-redacted.log",
    "process-socket-snapshot.json",
    "timeline.json",
)

PLAYBOOK_MTTR_CEILING_SECONDS: dict[str, float] = {
    "SEV-1": 300.0,
    "SEV-2": 900.0,
    "SEV-3": 1800.0,
}

SEVERITY_TO_SEV_LEVEL: dict[str, str] = {
    "critical": "SEV-1",
    "sev-1": "SEV-1",
    "sev1": "SEV-1",
    "high": "SEV-1",
    "warning": "SEV-2",
    "sev-2": "SEV-2",
    "sev2": "SEV-2",
    "medium": "SEV-2",
    "info": "SEV-3",
    "low": "SEV-3",
    "sev-3": "SEV-3",
    "sev3": "SEV-3",
}

PROHIBITED_DESTRUCTIVE_COMMANDS: tuple[str, ...] = (
    "kubectl delete pod",
    "kubectl delete pods",
    "kubectl delete po",
)

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "PEM_PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            flags=re.MULTILINE,
        ),
    ),
    (
        "AWS_ACCESS_KEY",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "GITHUB_TOKEN",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    ),
    (
        "JWT_TOKEN",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    (
        "BEARER_TOKEN",
        re.compile(
            r"(?i)\b(Bearer\s+)(?!\[REDACTED:[A-Z0-9_]+\])([A-Za-z0-9._~+/=-]{8,})",
        ),
    ),
    (
        "DB_CREDENTIAL_URI",
        re.compile(
            r"(?i)\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:/\s@]+:)"
            r"(?!\[REDACTED:[A-Z0-9_]+\])([^@\s\"']+)(@)",
        ),
    ),
    (
        "GENERIC_SECRET_ASSIGNMENT",
        re.compile(
            r"(?i)(\b(?:password|passwd|pwd|secret|client_secret|api[_-]?key|access[_-]?token|"
            r"refresh[_-]?token|auth[_-]?token|private[_-]?key|session[_-]?token|bearer[_-]?token|"
            r"database[_-]?password)\b\s*[:=]\s*[\"']?)"
            r"(?!\[REDACTED:[A-Z0-9_]+\])([^\s\"',;}{]{4,})([\"']?)",
        ),
    ),
)

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclasses.dataclass(frozen=True)
class AlertContext:
    """Contrato normalizado de alerta compatível com Alertmanager e soc-security-rules.yml."""

    alertname: str
    severity: str
    severity_level: str
    category: str
    k8s_ns_name: str
    k8s_pod_name: str
    starts_at: str
    summary: str = ""
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "alertname": self.alertname,
            "severity": self.severity,
            "severity_level": self.severity_level,
            "category": self.category,
            "k8s_ns_name": self.k8s_ns_name,
            "k8s_pod_name": self.k8s_pod_name,
            "startsAt": self.starts_at,
            "summary": self.summary,
            "description": self.description,
        }


@dataclasses.dataclass(frozen=True)
class TimelineMetrics:
    """Contrato de linha do tempo UTC e métricas determinísticas de MTTD/MTTR."""

    detected_at: str
    alerted_at: str
    contained_at: str
    mttd_seconds: float
    mttr_containment_seconds: float
    playbook_mttr_ceiling_seconds: float
    within_mttr_sla: bool
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "detected_at": self.detected_at,
            "alerted_at": self.alerted_at,
            "contained_at": self.contained_at,
            "mttd_seconds": self.mttd_seconds,
            "mttr_containment_seconds": self.mttr_containment_seconds,
            "playbook_mttr_ceiling_seconds": self.playbook_mttr_ceiling_seconds,
            "within_mttr_sla": self.within_mttr_sla,
        }


@dataclasses.dataclass(frozen=True)
class VerificationFinding:
    """Achado estruturado de falha na verificação fail-closed do bundle forense."""

    code: str
    path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "path": self.path, "message": self.message}


@dataclasses.dataclass(frozen=True)
class VerificationResult:
    """Resultado consolidado da verificação fail-closed do bundle forense."""

    ok: bool
    bundle_dir: str
    verified_files: int
    findings: tuple[VerificationFinding, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "bundle_dir": self.bundle_dir,
            "verified_files": self.verified_files,
            "findings": [finding.to_dict() for finding in self.findings],
        }


def parse_utc_timestamp(value: str) -> datetime:
    """Converte string ISO-8601 UTC em ``datetime`` timezone-aware (fail-closed)."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Timestamp UTC ausente ou vazio.")
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        raise ValueError(f"Timestamp '{value}' deve incluir fuso horário UTC explícito.")
    return parsed.astimezone(UTC)


def format_utc_timestamp(dt: datetime) -> str:
    """Formata ``datetime`` em ISO-8601 UTC com sufixo ``Z``."""
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def redact_secrets(text: str) -> str:
    """Remove segredos e credenciais literais preservando rastreabilidade forense."""
    sanitized = text
    for kind, pattern in _SECRET_PATTERNS:
        if kind in {"PEM_PRIVATE_KEY", "AWS_ACCESS_KEY", "GITHUB_TOKEN", "JWT_TOKEN"}:
            sanitized = pattern.sub(f"[REDACTED:{kind}]", sanitized)
        elif kind == "BEARER_TOKEN":
            sanitized = pattern.sub(rf"\1[REDACTED:{kind}]", sanitized)
        elif kind == "DB_CREDENTIAL_URI":
            sanitized = pattern.sub(rf"\1[REDACTED:{kind}]\3", sanitized)
        elif kind == "GENERIC_SECRET_ASSIGNMENT":
            sanitized = pattern.sub(rf"\1[REDACTED:{kind}]\3", sanitized)
    return sanitized


def sanitize_structure(value: Any) -> Any:
    """Aplica ``redact_secrets`` recursivamente sobre estruturas JSON."""
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, list):
        return [sanitize_structure(item) for item in value]
    if isinstance(value, dict):
        return {str(k): sanitize_structure(v) for k, v in value.items()}
    return value


def find_leaked_secrets(text: str) -> list[str]:
    """Detecta tipos de segredos literais ainda presentes em texto."""
    leaked: list[str] = []
    for kind, pattern in _SECRET_PATTERNS:
        if pattern.search(text):
            leaked.append(kind)
    return leaked


def compute_file_sha256(path: Path) -> str:
    """Calcula o resumo SHA-256 em hexadecimal minúsculo de um arquivo."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _canonical_json_bytes(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def build_sha256sums_manifest(
    bundle_dir: Path,
    *,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Gera o manifesto ``SHA256SUMS.json`` cobrindo todos os arquivos do bundle."""
    entries: dict[str, dict[str, Any]] = {}
    for file_path in sorted(bundle_dir.rglob("*")):
        if not file_path.is_file():
            continue
        rel = file_path.relative_to(bundle_dir).as_posix()
        if rel == SHA256SUMS_FILENAME:
            continue
        entries[rel] = {
            "sha256": compute_file_sha256(file_path),
            "size_bytes": file_path.stat().st_size,
        }

    manifest_digest = hashlib.sha256(_canonical_json_bytes(entries)).hexdigest()
    return {
        "schema_version": SCHEMA_VERSION,
        "algorithm": "sha256",
        "generated_at": generated_at or format_utc_timestamp(datetime.now(UTC)),
        "bundle_files": entries,
        "manifest_digest_sha256": manifest_digest,
    }


def _load_json_object(
    path: Path, rel_path: str, findings: list[VerificationFinding]
) -> dict[str, Any] | None:
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        findings.append(
            VerificationFinding(
                code="INVALID_JSON",
                path=rel_path,
                message=f"Falha ao ler JSON válido em '{rel_path}': {exc}",
            )
        )
        return None
    if not isinstance(loaded, dict):
        findings.append(
            VerificationFinding(
                code="INVALID_JSON_ROOT",
                path=rel_path,
                message=f"Raiz de '{rel_path}' deve ser um objeto JSON.",
            )
        )
        return None
    return loaded


def _verify_quarantine_plan(plan: dict[str, Any], findings: list[VerificationFinding]) -> None:
    rel = "quarantine-plan.json"
    mode = plan.get("mode")
    if mode not in {"dry-run", "kubernetes", "runtime"}:
        findings.append(
            VerificationFinding(
                code="QUARANTINE_INVALID_MODE",
                path=rel,
                message=f"Modo de quarentena inválido: {mode!r}.",
            )
        )

    commands = plan.get("commands")
    if isinstance(commands, list):
        for cmd in commands:
            cmd_str = " ".join(str(part) for part in cmd) if isinstance(cmd, list) else str(cmd)
            lowered = cmd_str.lower()
            for prohibited in PROHIBITED_DESTRUCTIVE_COMMANDS:
                if prohibited in lowered:
                    findings.append(
                        VerificationFinding(
                            code="DESTRUCTIVE_COMMAND_PROHIBITED",
                            path=rel,
                            message=(
                                f"Comando destrutivo proibido detectado antes da preservação "
                                f"forense: {cmd_str!r}."
                            ),
                        )
                    )

    if mode in {"dry-run", "kubernetes"}:
        labels = (
            ((plan.get("label_patch") or {}).get("metadata") or {}).get("labels")
            if isinstance(plan.get("label_patch"), dict)
            else None
        )
        if (
            not isinstance(labels, dict)
            or labels.get(QUARANTINE_LABEL_KEY) != QUARANTINE_LABEL_VALUE
        ):
            findings.append(
                VerificationFinding(
                    code="QUARANTINE_LABEL_MISSING",
                    path=rel,
                    message=(
                        f"Patch de quarentena deve definir {QUARANTINE_LABEL_KEY}="
                        f"{QUARANTINE_LABEL_VALUE}."
                    ),
                )
            )

        netpol = plan.get("network_policy")
        if not isinstance(netpol, dict) or netpol.get("kind") != "NetworkPolicy":
            findings.append(
                VerificationFinding(
                    code="QUARANTINE_NETPOL_MISSING",
                    path=rel,
                    message="Manifesto NetworkPolicy de isolamento total ausente.",
                )
            )
        else:
            spec = netpol.get("spec") if isinstance(netpol.get("spec"), dict) else {}
            policy_types = set(spec.get("policyTypes") or [])
            if not {"Ingress", "Egress"}.issubset(policy_types):
                findings.append(
                    VerificationFinding(
                        code="QUARANTINE_NETPOL_POLICY_TYPES",
                        path=rel,
                        message="NetworkPolicy de quarentena deve incluir policyTypes Ingress e Egress.",
                    )
                )
            if spec.get("ingress") != [] or spec.get("egress") != []:
                findings.append(
                    VerificationFinding(
                        code="QUARANTINE_NETPOL_NOT_TOTAL_ISOLATION",
                        path=rel,
                        message="NetworkPolicy de quarentena deve impor ingress: [] e egress: [].",
                    )
                )

    if mode == "runtime":
        runtime_halt = plan.get("runtime_halt")
        if not isinstance(runtime_halt, dict) or runtime_halt.get("emergency_halt") is not True:
            findings.append(
                VerificationFinding(
                    code="RUNTIME_HALT_MISSING",
                    path=rel,
                    message="Plano em modo runtime deve registrar emergency.halt=true.",
                )
            )


def _verify_timeline(
    timeline: dict[str, Any],
    findings: list[VerificationFinding],
    *,
    max_mttr_seconds: float | None = None,
) -> None:
    rel = "timeline.json"
    required_ts = ("detected_at", "alerted_at", "contained_at")
    parsed_ts: dict[str, datetime] = {}
    for field in required_ts:
        raw = timeline.get(field)
        try:
            parsed_ts[field] = parse_utc_timestamp(raw)  # type: ignore[arg-type]
        except ValueError as exc:
            findings.append(
                VerificationFinding(
                    code="TIMELINE_INVALID_TIMESTAMP",
                    path=rel,
                    message=f"Campo '{field}' inválido: {exc}",
                )
            )

    mttd = timeline.get("mttd_seconds")
    mttr = timeline.get("mttr_containment_seconds")
    ceiling = timeline.get("playbook_mttr_ceiling_seconds")
    for field_name, val in (
        ("mttd_seconds", mttd),
        ("mttr_containment_seconds", mttr),
        ("playbook_mttr_ceiling_seconds", ceiling),
    ):
        if isinstance(val, bool) or not isinstance(val, (int, float)) or val < 0:
            findings.append(
                VerificationFinding(
                    code="TIMELINE_INVALID_METRIC",
                    path=rel,
                    message=f"Métrica '{field_name}' deve ser número não-negativo (obtido: {val!r}).",
                )
            )

    if len(parsed_ts) == 3 and isinstance(mttd, (int, float)) and isinstance(mttr, (int, float)):
        expected_mttd = round(
            (parsed_ts["alerted_at"] - parsed_ts["detected_at"]).total_seconds(), 3
        )
        expected_mttr = round(
            (parsed_ts["contained_at"] - parsed_ts["alerted_at"]).total_seconds(), 3
        )
        if expected_mttd < 0 or abs(expected_mttd - float(mttd)) > 0.5:
            findings.append(
                VerificationFinding(
                    code="TIMELINE_MTTD_MISMATCH",
                    path=rel,
                    message=(
                        f"mttd_seconds ({mttd}) diverge dos timestamps UTC "
                        f"(esperado {expected_mttd})."
                    ),
                )
            )
        if expected_mttr < 0 or abs(expected_mttr - float(mttr)) > 0.5:
            findings.append(
                VerificationFinding(
                    code="TIMELINE_MTTR_MISMATCH",
                    path=rel,
                    message=(
                        f"mttr_containment_seconds ({mttr}) diverge dos timestamps UTC "
                        f"(esperado {expected_mttr})."
                    ),
                )
            )

    if isinstance(mttr, (int, float)) and not isinstance(mttr, bool):
        effective_ceiling: float | None = None
        if isinstance(ceiling, (int, float)) and not isinstance(ceiling, bool):
            effective_ceiling = float(ceiling)
        if max_mttr_seconds is not None:
            effective_ceiling = (
                min(effective_ceiling, max_mttr_seconds)
                if effective_ceiling is not None
                else max_mttr_seconds
            )
        if effective_ceiling is not None and float(mttr) > effective_ceiling:
            findings.append(
                VerificationFinding(
                    code="MTTR_SLA_EXCEEDED",
                    path=rel,
                    message=(
                        f"mttr_containment_seconds ({mttr}s) excede o teto do playbook "
                        f"({effective_ceiling}s)."
                    ),
                )
            )


def verify_forensic_bundle(
    bundle_dir: Path,
    *,
    max_mttr_seconds: float | None = None,
) -> VerificationResult:
    """Valida em modo fail-closed integridade SHA-256, contrato e MTTR de um bundle forense."""
    findings: list[VerificationFinding] = []
    if not bundle_dir.is_dir():
        findings.append(
            VerificationFinding(
                code="BUNDLE_DIR_MISSING",
                path=str(bundle_dir),
                message="Diretório do bundle forense não existe.",
            )
        )
        return VerificationResult(False, str(bundle_dir), 0, tuple(findings))

    sums_path = bundle_dir / SHA256SUMS_FILENAME
    if not sums_path.is_file():
        findings.append(
            VerificationFinding(
                code="SHA256SUMS_MISSING",
                path=SHA256SUMS_FILENAME,
                message="Manifesto obrigatório SHA256SUMS.json ausente.",
            )
        )
        return VerificationResult(False, str(bundle_dir), 0, tuple(findings))

    sums_doc = _load_json_object(sums_path, SHA256SUMS_FILENAME, findings)
    if sums_doc is None:
        return VerificationResult(False, str(bundle_dir), 0, tuple(findings))

    if sums_doc.get("algorithm") != "sha256":
        findings.append(
            VerificationFinding(
                code="SHA256SUMS_INVALID_ALGORITHM",
                path=SHA256SUMS_FILENAME,
                message=f"Algoritmo inválido em SHA256SUMS.json: {sums_doc.get('algorithm')!r}.",
            )
        )

    bundle_files = sums_doc.get("bundle_files")
    if not isinstance(bundle_files, dict) or not bundle_files:
        findings.append(
            VerificationFinding(
                code="SHA256SUMS_EMPTY",
                path=SHA256SUMS_FILENAME,
                message="Campo 'bundle_files' ausente ou vazio em SHA256SUMS.json.",
            )
        )
        return VerificationResult(False, str(bundle_dir), 0, tuple(findings))

    expected_manifest_digest = hashlib.sha256(_canonical_json_bytes(bundle_files)).hexdigest()
    recorded_manifest_digest = sums_doc.get("manifest_digest_sha256")
    if recorded_manifest_digest != expected_manifest_digest:
        findings.append(
            VerificationFinding(
                code="MANIFEST_DIGEST_MISMATCH",
                path=SHA256SUMS_FILENAME,
                message="Resumo manifest_digest_sha256 não corresponde ao conteúdo de bundle_files.",
            )
        )

    for required_file in REQUIRED_BUNDLE_FILES:
        if required_file not in bundle_files:
            findings.append(
                VerificationFinding(
                    code="REQUIRED_FILE_OMITTED_FROM_MANIFEST",
                    path=required_file,
                    message=f"Arquivo obrigatório '{required_file}' omitido de SHA256SUMS.json.",
                )
            )

    actual_files = {
        path.relative_to(bundle_dir).as_posix()
        for path in bundle_dir.rglob("*")
        if path.is_file() and path.relative_to(bundle_dir).as_posix() != SHA256SUMS_FILENAME
    }
    manifest_files = set(bundle_files.keys())

    for unexpected in sorted(actual_files - manifest_files):
        findings.append(
            VerificationFinding(
                code="UNTRACKED_BUNDLE_FILE",
                path=unexpected,
                message=f"Arquivo não rastreado em SHA256SUMS.json encontrado no bundle: '{unexpected}'.",
            )
        )

    verified_count = 0
    for rel_path, entry in sorted(bundle_files.items()):
        target = bundle_dir / rel_path
        if not target.is_file():
            findings.append(
                VerificationFinding(
                    code="BUNDLE_FILE_MISSING",
                    path=rel_path,
                    message=f"Arquivo declarado em SHA256SUMS.json ausente do disco: '{rel_path}'.",
                )
            )
            continue

        if not isinstance(entry, dict):
            findings.append(
                VerificationFinding(
                    code="SHA256SUMS_INVALID_ENTRY",
                    path=rel_path,
                    message=f"Entrada inválida em SHA256SUMS.json para '{rel_path}'.",
                )
            )
            continue

        expected_sha = entry.get("sha256")
        expected_size = entry.get("size_bytes")
        if not isinstance(expected_sha, str) or not _SHA256_HEX_RE.match(expected_sha):
            findings.append(
                VerificationFinding(
                    code="SHA256SUMS_MALFORMED_HASH",
                    path=rel_path,
                    message=f"Hash SHA-256 malformado para '{rel_path}'.",
                )
            )
            continue

        actual_sha = compute_file_sha256(target)
        actual_size = target.stat().st_size
        if actual_sha != expected_sha or actual_size != expected_size:
            findings.append(
                VerificationFinding(
                    code="SHA256_MISMATCH",
                    path=rel_path,
                    message=(
                        f"Adulteração detectada em '{rel_path}': hash esperado {expected_sha} "
                        f"({expected_size} B), obtido {actual_sha} ({actual_size} B)."
                    ),
                )
            )
            continue

        try:
            text_content = target.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            text_content = ""
        leaked_kinds = find_leaked_secrets(text_content)
        if leaked_kinds:
            findings.append(
                VerificationFinding(
                    code="SECRET_LEAK_DETECTED",
                    path=rel_path,
                    message=(
                        f"Segredo literal detectado em '{rel_path}': {', '.join(leaked_kinds)}."
                    ),
                )
            )

        verified_count += 1

    plan_path = bundle_dir / "quarantine-plan.json"
    if plan_path.is_file():
        plan_doc = _load_json_object(plan_path, "quarantine-plan.json", findings)
        if plan_doc is not None:
            _verify_quarantine_plan(plan_doc, findings)

    timeline_path = bundle_dir / "timeline.json"
    if timeline_path.is_file():
        timeline_doc = _load_json_object(timeline_path, "timeline.json", findings)
        if timeline_doc is not None:
            _verify_timeline(timeline_doc, findings, max_mttr_seconds=max_mttr_seconds)

    metadata_path = bundle_dir / "incident-metadata.json"
    if metadata_path.is_file():
        metadata_doc = _load_json_object(metadata_path, "incident-metadata.json", findings)
        if (
            metadata_doc is not None
            and metadata_doc.get("preserve_evidence_before_termination") is not True
        ):
            findings.append(
                VerificationFinding(
                    code="EVIDENCE_PRESERVATION_FLAG_MISSING",
                    path="incident-metadata.json",
                    message="Metadados do incidente devem afirmar preserve_evidence_before_termination=true.",
                )
            )

    return VerificationResult(
        ok=len(findings) == 0,
        bundle_dir=str(bundle_dir),
        verified_files=verified_count,
        findings=tuple(findings),
    )


def build_arg_parser() -> argparse.ArgumentParser:
    """Constrói o parser CLI para verificação e execução de contenção forense."""
    parser = argparse.ArgumentParser(
        description=(
            "CLI de contenção/quarentena fail-closed, coleta forense com cadeia de custódia "
            "SHA-256 e verificador de integridade."
        )
    )
    parser.add_argument(
        "--verify-bundle",
        type=Path,
        default=None,
        help="Verifica integridade SHA-256, contrato e MTTR de um bundle forense existente.",
    )
    parser.add_argument(
        "--max-mttr-seconds",
        type=float,
        default=None,
        help="Teto máximo de MTTR de contenção (em segundos) para validação fail-closed.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite saída estruturada em JSON.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.verify_bundle is not None:
        result = verify_forensic_bundle(
            args.verify_bundle,
            max_mttr_seconds=args.max_mttr_seconds,
        )
        if args.json:
            print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
        elif result.ok:
            print(
                f"OK: Bundle forense íntegro ({result.verified_files} arquivos verificados "
                f"em {result.bundle_dir})."
            )
        else:
            print(
                f"FALHA: Verificação fail-closed encontrou {len(result.findings)} "
                f"violação(ões) em {result.bundle_dir}:",
                file=sys.stderr,
            )
            for finding in result.findings:
                print(
                    f"  - [{finding.code}] {finding.path}: {finding.message}",
                    file=sys.stderr,
                )
        return 0 if result.ok else 1

    parser.error("Informe --verify-bundle <dir>.")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
