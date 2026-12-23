"""Contratos de schema, redação LGPD de PII e linhagem encadeada do ETL corvo-arkhe.

Define as fronteiras fail-closed entre os estágios do pipeline:
- `NormalizedLineRecord`: contrato dos registros emitidos em `normalized.jsonl`.
- `AtomRecord`: contrato mínimo obrigatório validado antes da atestação WormGraph.
- `redact_pii_line`: redação determinística de CPF, CNPJ, e-mail e telefone.
- `StageLineageEntry` e `PipelineLineageManifest`: manifesto de linhagem SHA-256
  encadeado entre estágios (`out/lineage_manifest.json`).
"""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

LINEAGE_SCHEMA_VERSION = "corvo-arkhe.lineage.v1"
VALID_VERDICTS = frozenset({"Allow", "Reject"})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

# Redação LGPD determinística (ordem evita colisões entre padrões numéricos).
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CNPJ_FMT_RE = re.compile(r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b")
_CNPJ_LABELED_RE = re.compile(r"(?i)(\bcnpj\s*[:=-]?\s*)\d{14}\b")
_CPF_FMT_RE = re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b")
_CPF_LABELED_RE = re.compile(r"(?i)(\bcpf\s*[:=-]?\s*)\d{11}\b")
_PHONE_RE = re.compile(
    r"(?<![\w-])"
    r"(?:"
    r"(?:\+55[\s-]?)?\(\d{2}\)\s*(?:9\s*)?\d{4}[-\s]?\d{4}"
    r"|\+55[\s-]?\d{2}[\s-]+(?:9\s*)?\d{4}[-\s]?\d{4}"
    r"|\+55\d{10,11}"
    r"|\d{2}[\s-]+9\d{4}[-\s]?\d{4}"
    r"|\d{2}[\s-]+\d{4}-\d{4}"
    r"|9\d{4}-\d{4}"
    r")"
    r"(?![\w-])"
)


class SchemaValidationError(ValueError):
    """Erro fail-closed para violação de contrato de schema ou linhagem."""


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_non_empty_str(data: Mapping[str, Any], field: str) -> str:
    if field not in data:
        raise SchemaValidationError(f"campo obrigatório ausente: {field}")
    value = data[field]
    if not isinstance(value, str) or not value.strip():
        raise SchemaValidationError(f"campo '{field}' deve ser string não vazia")
    return value


def _require_str_list(data: Mapping[str, Any], field: str) -> tuple[str, ...]:
    if field not in data:
        raise SchemaValidationError(f"campo obrigatório ausente: {field}")
    value = data[field]
    if not isinstance(value, list):
        raise SchemaValidationError(f"campo '{field}' deve ser lista de strings")
    items: list[str] = []
    for idx, item in enumerate(value):
        if not isinstance(item, str) or not item.strip():
            raise SchemaValidationError(f"campo '{field}[{idx}]' deve ser string não vazia")
        items.append(item)
    return tuple(items)


def _require_sha256(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.match(value):
        raise SchemaValidationError(
            f"campo '{field}' deve ser hash SHA-256 hexadecimal de 64 chars"
        )
    return value


def redact_pii_line(text: str) -> tuple[str, int]:
    """Redige PII (e-mail, CNPJ, CPF e telefone) de forma determinística.

    Retorna `(texto_redigido, total_redacoes)`.
    """
    if not isinstance(text, str):
        raise SchemaValidationError("entrada de redact_pii_line deve ser string")

    total = 0
    redacted, count = _EMAIL_RE.subn("[REDACTED_EMAIL]", text)
    total += count

    redacted, count = _CNPJ_FMT_RE.subn("[REDACTED_CNPJ]", redacted)
    total += count
    redacted, count = _CNPJ_LABELED_RE.subn(r"\1[REDACTED_CNPJ]", redacted)
    total += count

    redacted, count = _CPF_FMT_RE.subn("[REDACTED_CPF]", redacted)
    total += count
    redacted, count = _CPF_LABELED_RE.subn(r"\1[REDACTED_CPF]", redacted)
    total += count

    redacted, count = _PHONE_RE.subn("[REDACTED_PHONE]", redacted)
    total += count

    return redacted, total


@dataclass(frozen=True)
class NormalizedLineRecord:
    """Contrato estrito de um registro em `out/corpus/normalized.jsonl`."""

    ln: int
    epoch: int
    text: str
    topics: tuple[str, ...]
    sens: tuple[str, ...]
    moves: tuple[str, ...]
    fp: bool

    def __post_init__(self) -> None:
        if not _is_strict_int(self.ln) or self.ln < 1:
            raise SchemaValidationError("campo 'ln' deve ser inteiro >= 1")
        if not _is_strict_int(self.epoch) or not (0 <= self.epoch <= 9):
            raise SchemaValidationError("campo 'epoch' deve ser inteiro entre 0 e 9")
        if not isinstance(self.text, str) or not self.text.strip():
            raise SchemaValidationError("campo 'text' deve ser string não vazia")
        if not isinstance(self.fp, bool):
            raise SchemaValidationError("campo 'fp' deve ser booleano")
        for field_name in ("topics", "sens", "moves"):
            seq = getattr(self, field_name)
            if not isinstance(seq, tuple) or any(
                not isinstance(item, str) or not item.strip() for item in seq
            ):
                raise SchemaValidationError(f"campo '{field_name}' deve conter strings não vazias")

    @classmethod
    def from_dict(cls, data: Any) -> NormalizedLineRecord:
        if not isinstance(data, Mapping):
            raise SchemaValidationError("registro normalized deve ser objeto JSON")
        ln = data.get("ln")
        if not _is_strict_int(ln) or ln < 1:
            raise SchemaValidationError("campo 'ln' deve ser inteiro >= 1")
        epoch = data.get("epoch")
        if not _is_strict_int(epoch) or not (0 <= epoch <= 9):
            raise SchemaValidationError("campo 'epoch' deve ser inteiro entre 0 e 9")
        text = _require_non_empty_str(data, "text")
        topics = _require_str_list(data, "topics")
        sens = _require_str_list(data, "sens")
        moves = _require_str_list(data, "moves")
        if "fp" not in data or not isinstance(data["fp"], bool):
            raise SchemaValidationError("campo 'fp' deve ser booleano")
        return cls(
            ln=ln,
            epoch=epoch,
            text=text,
            topics=topics,
            sens=sens,
            moves=moves,
            fp=data["fp"],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "ln": self.ln,
            "epoch": self.epoch,
            "text": self.text,
            "topics": list(self.topics),
            "sens": list(self.sens),
            "moves": list(self.moves),
            "fp": self.fp,
        }


@dataclass(frozen=True)
class AtomRecord:
    """Contrato estrito de um átomo em `atoms.jsonl` e `atoms.restricted.jsonl`."""

    atom_id: str
    kind: str
    claim: str
    verdict: str
    reject_reason: str | None
    support: tuple[int, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.atom_id, str) or not self.atom_id.strip():
            raise SchemaValidationError("campo 'atom_id' deve ser string não vazia")
        if not isinstance(self.kind, str) or not self.kind.strip():
            raise SchemaValidationError("campo 'kind' deve ser string não vazia")
        if not isinstance(self.claim, str) or not self.claim.strip():
            raise SchemaValidationError("campo 'claim' deve ser string não vazia")
        if not isinstance(self.verdict, str) or self.verdict not in VALID_VERDICTS:
            raise SchemaValidationError("campo 'verdict' deve ser 'Allow' ou 'Reject'")
        if self.verdict == "Allow":
            if self.reject_reason is not None:
                raise SchemaValidationError(
                    "campo 'reject_reason' deve ser nulo quando verdict == 'Allow'"
                )
        else:
            if not isinstance(self.reject_reason, str) or not self.reject_reason.strip():
                raise SchemaValidationError(
                    "campo 'reject_reason' deve ser string não vazia quando verdict == 'Reject'"
                )
        if not isinstance(self.support, tuple) or len(self.support) == 0:
            raise SchemaValidationError("campo 'support' deve ser lista não vazia de inteiros >= 1")
        if any(not _is_strict_int(ln) or ln < 1 for ln in self.support):
            raise SchemaValidationError("todos os itens de 'support' devem ser inteiros >= 1")

    @classmethod
    def from_dict(cls, data: Any) -> AtomRecord:
        if not isinstance(data, Mapping):
            raise SchemaValidationError("registro atom deve ser objeto JSON")
        atom_id = _require_non_empty_str(data, "atom_id")
        kind = _require_non_empty_str(data, "kind")
        claim = _require_non_empty_str(data, "claim")
        verdict = _require_non_empty_str(data, "verdict")
        if verdict not in VALID_VERDICTS:
            raise SchemaValidationError(f"verdict inválido: {verdict!r} (esperado Allow ou Reject)")
        if "reject_reason" not in data:
            raise SchemaValidationError("campo obrigatório ausente: reject_reason")
        reject_reason = data["reject_reason"]
        if "support" not in data or not isinstance(data["support"], list) or not data["support"]:
            raise SchemaValidationError("campo 'support' deve ser lista não vazia de inteiros >= 1")
        support_vals: list[int] = []
        for idx, ln in enumerate(data["support"]):
            if not _is_strict_int(ln) or ln < 1:
                raise SchemaValidationError(f"campo 'support[{idx}]' deve ser inteiro >= 1")
            support_vals.append(ln)
        return cls(
            atom_id=atom_id,
            kind=kind,
            claim=claim,
            verdict=verdict,
            reject_reason=reject_reason,
            support=tuple(support_vals),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "atom_id": self.atom_id,
            "kind": self.kind,
            "claim": self.claim,
            "verdict": self.verdict,
            "reject_reason": self.reject_reason,
            "support": list(self.support),
        }


def hash_file_sha256(path: str, chunk_size: int = 1 << 16) -> str:
    """Calcula SHA-256 de um arquivo em streaming com memória O(1)."""
    if not os.path.isfile(path):
        raise SchemaValidationError(f"artefato ausente para cálculo de linhagem: {path}")
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def hash_artifacts(paths: Sequence[str]) -> str:
    """Calcula SHA-256 determinístico de um ou mais arquivos de entrada/saída."""
    if not paths:
        raise SchemaValidationError("lista de artefatos para hash de linhagem não pode ser vazia")
    if len(paths) == 1:
        return hash_file_sha256(paths[0])
    digest = hashlib.sha256()
    for path in sorted(paths):
        file_digest = hash_file_sha256(path)
        digest.update(f"{os.path.basename(path)}:{file_digest}\n".encode())
    return digest.hexdigest()


@dataclass(frozen=True)
class StageLineageEntry:
    """Entrada de linhagem criptográfica para um estágio do pipeline."""

    stage: str
    input_sha256: str
    output_sha256: str
    parent_stage_sha256: str | None
    row_count: int
    pii_redacted_count: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.stage, str) or not self.stage.strip():
            raise SchemaValidationError("campo 'stage' deve ser string não vazia")
        _require_sha256(self.input_sha256, "input_sha256")
        _require_sha256(self.output_sha256, "output_sha256")
        if self.parent_stage_sha256 is not None:
            _require_sha256(self.parent_stage_sha256, "parent_stage_sha256")
        if not _is_strict_int(self.row_count) or self.row_count < 0:
            raise SchemaValidationError("campo 'row_count' deve ser inteiro >= 0")
        if not _is_strict_int(self.pii_redacted_count) or self.pii_redacted_count < 0:
            raise SchemaValidationError("campo 'pii_redacted_count' deve ser inteiro >= 0")

    @classmethod
    def from_dict(cls, data: Any) -> StageLineageEntry:
        if not isinstance(data, Mapping):
            raise SchemaValidationError("entrada de linhagem deve ser objeto JSON")
        stage = _require_non_empty_str(data, "stage")
        input_sha256 = _require_sha256(data.get("input_sha256"), "input_sha256")
        output_sha256 = _require_sha256(data.get("output_sha256"), "output_sha256")
        if "parent_stage_sha256" not in data:
            raise SchemaValidationError("campo obrigatório ausente: parent_stage_sha256")
        parent = data["parent_stage_sha256"]
        if parent is not None:
            parent = _require_sha256(parent, "parent_stage_sha256")
        row_count = data.get("row_count")
        pii_redacted_count = data.get("pii_redacted_count")
        return cls(
            stage=stage,
            input_sha256=input_sha256,
            output_sha256=output_sha256,
            parent_stage_sha256=parent,
            row_count=row_count,
            pii_redacted_count=pii_redacted_count,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "input_sha256": self.input_sha256,
            "output_sha256": self.output_sha256,
            "parent_stage_sha256": self.parent_stage_sha256,
            "row_count": self.row_count,
            "pii_redacted_count": self.pii_redacted_count,
        }


@dataclass(frozen=True)
class PipelineLineageManifest:
    """Manifesto completo de linhagem encadeada dos estágios do pipeline."""

    stages: tuple[StageLineageEntry, ...]
    schema_version: str = LINEAGE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not isinstance(self.schema_version, str) or not self.schema_version.strip():
            raise SchemaValidationError("campo 'schema_version' deve ser string não vazia")
        if not isinstance(self.stages, tuple) or len(self.stages) == 0:
            raise SchemaValidationError("manifesto de linhagem deve conter ao menos um estágio")
        self.verify_chain()

    def verify_chain(self) -> None:
        """Valida fail-closed o encadeamento `parent_stage_sha256` entre estágios."""
        expected_parent: str | None = None
        seen_stages: set[str] = set()
        for idx, entry in enumerate(self.stages):
            if entry.stage in seen_stages:
                raise SchemaValidationError(f"estágio duplicado no manifesto: {entry.stage}")
            seen_stages.add(entry.stage)
            if idx == 0 and entry.parent_stage_sha256 is not None:
                raise SchemaValidationError(
                    "primeiro estágio do manifesto deve ter parent_stage_sha256 nulo"
                )
            if idx > 0 and entry.parent_stage_sha256 != expected_parent:
                raise SchemaValidationError(
                    f"encadeamento quebrado no estágio '{entry.stage}': "
                    f"esperado {expected_parent}, obtido {entry.parent_stage_sha256}"
                )
            expected_parent = entry.output_sha256

    @classmethod
    def from_dict(cls, data: Any) -> PipelineLineageManifest:
        if not isinstance(data, Mapping):
            raise SchemaValidationError("manifesto de linhagem deve ser objeto JSON")
        schema_version = _require_non_empty_str(data, "schema_version")
        raw_stages = data.get("stages")
        if not isinstance(raw_stages, list) or not raw_stages:
            raise SchemaValidationError("campo 'stages' deve ser lista não vazia")
        entries = tuple(StageLineageEntry.from_dict(item) for item in raw_stages)
        return cls(stages=entries, schema_version=schema_version)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "stages": [entry.to_dict() for entry in self.stages],
        }
