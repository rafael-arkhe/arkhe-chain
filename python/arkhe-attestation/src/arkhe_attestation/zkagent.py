"""Contrato e implementação fail-closed do formato `.zkagent` vinculado a AFiR e AKG-MMR-v2.

Define o schema `ZkAgentEnvelope`, o resultado estruturado `ZkAgentVerificationResult`,
o protocolo `SnarkProofBackend`, a interface abstrata `ZkAgentVerifier`, o empacotador
`.zkagent` determinístico e o verificador fail-closed `DefaultZkAgentVerifier`,
reutilizando diretamente os esquemas de prova (`ProofSchemeId`) e a camada MMR existente
(`compute_ovb_mmr_root` via `arkhe_native.MmrV2`) em `arkhe_attestation`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import zipfile
from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from .bundle import compute_ovb_mmr_root
from .co_attestation import REJECTED_UNSUPPORTED_PROOF_SCHEME, ProofSchemeId

ZKAGENT_FORMAT_VERSION = 1
ZKAGENT_ENVELOPE_SCHEMA = "arkhe-zkagent/v1"
ZKAGENT_MAGIC = b"ARKHE:ZKAGENT:v1"
ZKAGENT_ENVELOPE_MAX_BYTES = 8 * 1024 * 1024
ZKAGENT_MAX_PROOF_BYTES = 4 * 1024 * 1024
ZKAGENT_RECEIPT_ID_DOMAIN = b"ARKHE:ZKAGENT:RECEIPT_ID:v1\x00"
ZKAGENT_MMR_LEAF_DOMAIN = b"ARKHE:ZKAGENT:MMR_LEAF:v1\x00"
ZKAGENT_STATEMENT_DOMAIN = b"ARKHE:ZKAGENT:STATEMENT:v1\x00"
ZKAGENT_BINDING_DOMAIN = ZKAGENT_STATEMENT_DOMAIN
ZKAGENT_PACKAGE_EXTENSION = ".zkagent"

SUPPORTED_ZKAGENT_PROOF_SCHEMES: frozenset[str] = frozenset(
    {
        ProofSchemeId.BN254_GROTH16.value,
        ProofSchemeId.BLS12_381_GROTH16.value,
        ProofSchemeId.PQ_STARK_HASH.value,
    }
)

ZKAGENT_APPROVED = "APPROVED"
REJECTED_INVALID_ENVELOPE = "REJECTED_INVALID_ENVELOPE"
REJECTED_EMPTY_PROOF = "REJECTED_EMPTY_PROOF"
REJECTED_MISSING_VERIFYING_KEY = "REJECTED_MISSING_VERIFYING_KEY"
REJECTED_UNKNOWN_VERIFYING_KEY = "REJECTED_UNKNOWN_VERIFYING_KEY"
REJECTED_INVALID_AFIR_RECEIPT_ID = "REJECTED_INVALID_AFIR_RECEIPT_ID"
REJECTED_INVALID_MMR_ROOT = "REJECTED_INVALID_MMR_ROOT"
REJECTED_MISSING_MMR_ANCHOR = "REJECTED_MISSING_MMR_ANCHOR"
REJECTED_AFIR_MMR_BINDING_MISMATCH = "REJECTED_AFIR_MMR_BINDING_MISMATCH"
REJECTED_MISSING_SNARK_BACKEND = "REJECTED_MISSING_SNARK_BACKEND"
REJECTED_INVALID_SNARK_PROOF = "REJECTED_INVALID_SNARK_PROOF"
REJECTED_SECRET_LEAKAGE = "REJECTED_SECRET_LEAKAGE"

_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_ARCHIVE_FIXED_DATE = (2026, 1, 1, 0, 0, 0)
_ARCHIVE_REQUIRED_ENTRIES: frozenset[str] = frozenset({"envelope.json", "proof.bin", "SHA256SUMS"})
_ENVELOPE_REQUIRED_FIELDS: frozenset[str] = frozenset(
    {
        "schema",
        "execution_metadata",
        "input_sha256",
        "output_sha256",
        "proof_scheme",
        "verifying_key_id",
        "proof_bytes_hex",
        "afir_receipt_id",
        "mmr_root",
        "binding_digest",
    }
)


class ZkAgentSecretLeakageError(ValueError):
    """Erro disparado quando material secreto privado é detectado em um pacote `.zkagent`."""


def sha256_hex(data: bytes) -> str:
    """Calcula o digest SHA-256 em hexadecimal minúsculo."""
    return hashlib.sha256(data).hexdigest()


def _canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def _is_valid_hex_digest(raw: object) -> bool:
    if not isinstance(raw, str) or not raw or raw != raw.strip():
        return False
    if len(raw) != 64 or any(ch not in _HEX_CHARS for ch in raw):
        return False
    return any(b != 0 for b in bytes.fromhex(raw))


def _contains_secret_material(obj: Any) -> bool:
    if isinstance(obj, Mapping):
        for key, value in obj.items():
            if isinstance(key, str) and key == "seed_hex":
                return True
            if _contains_secret_material(key) or _contains_secret_material(value):
                return True
        return False
    if isinstance(obj, (list, tuple, set)):
        return any(_contains_secret_material(item) for item in obj)
    if isinstance(obj, str):
        return "arkhe-secret/v1" in obj or '"seed_hex"' in obj
    return False


def _validate_execution_metadata(metadata: Any) -> bool:
    if not isinstance(metadata, Mapping) or len(metadata) == 0:
        return False
    for key in metadata:
        if not isinstance(key, str) or not key.strip():
            return False
    try:
        _canonical_json_bytes(dict(metadata))
    except (TypeError, ValueError):
        return False
    return True


def _normalize_leaf_hex(leaf: bytes | str) -> str:
    if isinstance(leaf, bytes):
        return leaf.decode("utf-8", errors="ignore").lower()
    return leaf.lower()


def compute_zkagent_binding_digest(
    *,
    execution_metadata: Mapping[str, Any],
    input_sha256: str,
    output_sha256: str,
    proof_scheme: str,
    verifying_key_id: str,
    afir_receipt_id: str,
    mmr_root: str,
    schema: str = ZKAGENT_ENVELOPE_SCHEMA,
) -> str:
    """Deriva o digest SHA-256 canônico vinculando execução, esquema, VK, AFiR e MMR."""
    payload = _canonical_json_bytes(
        {
            "schema": schema,
            "execution_metadata": dict(execution_metadata),
            "input_sha256": input_sha256.lower(),
            "output_sha256": output_sha256.lower(),
            "proof_scheme": proof_scheme,
            "verifying_key_id": verifying_key_id,
            "afir_receipt_id": afir_receipt_id.lower(),
            "mmr_root": mmr_root.lower(),
        }
    )
    return sha256_hex(ZKAGENT_BINDING_DOMAIN + payload)


@dataclass(frozen=True)
class ZkAgentEnvelope:
    """Envelope canônico `.zkagent` que vincula execução de agente a SNARK + AFiR/MMR."""

    execution_metadata: dict[str, Any]
    input_sha256: str
    output_sha256: str
    proof_scheme: str
    verifying_key_id: str
    proof_bytes: bytes
    afir_receipt_id: str
    mmr_root: str
    binding_digest: str
    schema: str = ZKAGENT_ENVELOPE_SCHEMA

    def to_dict(self) -> dict[str, Any]:
        """Serializa o envelope em dicionário JSON canônico."""
        return {
            "schema": self.schema,
            "execution_metadata": dict(self.execution_metadata),
            "input_sha256": self.input_sha256,
            "output_sha256": self.output_sha256,
            "proof_scheme": self.proof_scheme,
            "verifying_key_id": self.verifying_key_id,
            "proof_bytes_hex": self.proof_bytes.hex(),
            "afir_receipt_id": self.afir_receipt_id,
            "mmr_root": self.mmr_root,
            "binding_digest": self.binding_digest,
        }

    @classmethod
    def from_dict(cls, data: Any) -> ZkAgentEnvelope:
        """Desserializa um dicionário JSON em `ZkAgentEnvelope` com validação estrutural estrita."""
        if not isinstance(data, Mapping):
            raise ValueError("FAIL_CLOSED: envelope .zkagent deve ser um objeto JSON")

        keys = set(data.keys())
        missing = sorted(_ENVELOPE_REQUIRED_FIELDS - keys)
        if missing:
            raise ValueError(
                f"FAIL_CLOSED: campos obrigatórios ausentes em ZkAgentEnvelope: {', '.join(missing)}"
            )
        extra = sorted(keys - _ENVELOPE_REQUIRED_FIELDS)
        if extra:
            raise ValueError(
                f"FAIL_CLOSED: campos desconhecidos em ZkAgentEnvelope: {', '.join(extra)}"
            )

        schema = data["schema"]
        if not isinstance(schema, str) or schema != ZKAGENT_ENVELOPE_SCHEMA:
            raise ValueError(f"FAIL_CLOSED: schema .zkagent não suportado: {schema!r}")

        metadata = data["execution_metadata"]
        if not isinstance(metadata, Mapping):
            raise ValueError("FAIL_CLOSED: execution_metadata deve ser um objeto JSON")

        proof_hex = data["proof_bytes_hex"]
        if not isinstance(proof_hex, str) or not proof_hex.strip():
            raise ValueError("FAIL_CLOSED: proof_bytes_hex deve ser hexadecimal não vazio")
        try:
            proof_bytes = bytes.fromhex(proof_hex)
        except ValueError as exc:
            raise ValueError(f"FAIL_CLOSED: proof_bytes_hex inválido: {exc}") from exc

        for field_name in (
            "input_sha256",
            "output_sha256",
            "proof_scheme",
            "verifying_key_id",
            "afir_receipt_id",
            "mmr_root",
            "binding_digest",
        ):
            if not isinstance(data[field_name], str):
                raise ValueError(f"FAIL_CLOSED: campo '{field_name}' deve ser string")

        return cls(
            schema=schema,
            execution_metadata=dict(metadata),
            input_sha256=data["input_sha256"],
            output_sha256=data["output_sha256"],
            proof_scheme=data["proof_scheme"],
            verifying_key_id=data["verifying_key_id"],
            proof_bytes=proof_bytes,
            afir_receipt_id=data["afir_receipt_id"],
            mmr_root=data["mmr_root"],
            binding_digest=data["binding_digest"],
        )


@dataclass(frozen=True)
class ZkAgentVerificationResult:
    """Resultado estruturado da verificação fail-closed de um envelope `.zkagent`."""

    allowed: bool
    reason: str
    checks: dict[str, bool] = field(default_factory=dict)
    envelope_binding_digest: str = ""


@runtime_checkable
class SnarkProofBackend(Protocol):
    """Protocolo de backend criptográfico para verificação de provas SNARK."""

    def verify_snark(
        self,
        *,
        proof_scheme: str,
        verifying_key_id: str,
        verifying_key: bytes,
        public_inputs_digest: bytes,
        proof_bytes: bytes,
    ) -> bool:
        """Verifica a prova SNARK contra a chave de verificação e o digest público vinculado."""
        ...


class ZkAgentVerifier(ABC):
    """Interface abstrata de verificador fail-closed para envelopes `.zkagent`."""

    @abstractmethod
    def verify(
        self,
        envelope: ZkAgentEnvelope,
        *,
        expected_mmr_root: str | None = None,
        mmr_leaves: Sequence[bytes | str] | None = None,
        expected_afir_receipt_id: str | None = None,
    ) -> ZkAgentVerificationResult:
        """Valida estrutura, vínculo AFiR/MMR e prova SNARK em modo fail-closed."""


def package_zkagent_envelope(
    *,
    execution_metadata: Mapping[str, Any],
    proof_scheme: ProofSchemeId | str,
    verifying_key_id: str,
    proof_bytes: bytes,
    afir_receipt_id: str,
    input_payload: bytes | None = None,
    output_payload: bytes | None = None,
    input_sha256: str | None = None,
    output_sha256: str | None = None,
    mmr_leaves: Sequence[bytes | str] | None = None,
    mmr_root: str | None = None,
) -> ZkAgentEnvelope:
    """Empacota uma execução verificável em `ZkAgentEnvelope` reutilizando `compute_ovb_mmr_root`."""
    if not _validate_execution_metadata(execution_metadata):
        raise ValueError("FAIL_CLOSED: execution_metadata deve ser um objeto JSON não vazio")
    if _contains_secret_material(execution_metadata):
        raise ZkAgentSecretLeakageError(
            "FAIL_CLOSED: segredo privado detectado em execution_metadata"
        )

    resolved_input_sha = (
        sha256_hex(input_payload) if input_payload is not None else (input_sha256 or "")
    ).lower()
    resolved_output_sha = (
        sha256_hex(output_payload) if output_payload is not None else (output_sha256 or "")
    ).lower()
    if not _is_valid_hex_digest(resolved_input_sha):
        raise ValueError("FAIL_CLOSED: input_sha256 inválido ou ausente")
    if not _is_valid_hex_digest(resolved_output_sha):
        raise ValueError("FAIL_CLOSED: output_sha256 inválido ou ausente")

    scheme_str = (
        proof_scheme.value if isinstance(proof_scheme, ProofSchemeId) else str(proof_scheme)
    )
    if scheme_str not in SUPPORTED_ZKAGENT_PROOF_SCHEMES:
        raise ValueError(f"FAIL_CLOSED: proof_scheme não suportado: {scheme_str!r}")

    if (
        not isinstance(verifying_key_id, str)
        or not verifying_key_id.strip()
        or verifying_key_id != verifying_key_id.strip()
    ):
        raise ValueError("FAIL_CLOSED: verifying_key_id ausente ou inválido")

    if not isinstance(proof_bytes, bytes) or not proof_bytes or all(b == 0 for b in proof_bytes):
        raise ValueError("FAIL_CLOSED: proof_bytes deve ser não vazio e não nulo")

    if not _is_valid_hex_digest(afir_receipt_id):
        raise ValueError("FAIL_CLOSED: afir_receipt_id deve ser hexadecimal de 64 caracteres")
    normalized_afir_id = afir_receipt_id.lower()

    if mmr_leaves is not None:
        if len(mmr_leaves) == 0:
            raise ValueError("FAIL_CLOSED: mmr_leaves não pode ser vazio")
        leaf_set = {_normalize_leaf_hex(leaf) for leaf in mmr_leaves}
        if normalized_afir_id not in leaf_set:
            raise ValueError("FAIL_CLOSED: afir_receipt_id ausente nas folhas MMR fornecidas")
        computed_mmr_root = compute_ovb_mmr_root(mmr_leaves).lower()
        if mmr_root is not None and not hmac.compare_digest(computed_mmr_root, mmr_root.lower()):
            raise ValueError(
                "FAIL_CLOSED: mmr_root fornecido diverge da raiz AKG-MMR-v2 recomputada"
            )
        resolved_mmr_root = computed_mmr_root
    elif mmr_root is not None:
        if not _is_valid_hex_digest(mmr_root):
            raise ValueError("FAIL_CLOSED: mmr_root deve ser hexadecimal de 64 caracteres")
        resolved_mmr_root = mmr_root.lower()
    else:
        raise ValueError("FAIL_CLOSED: mmr_leaves ou mmr_root obrigatório para empacotar .zkagent")

    binding_digest = compute_zkagent_binding_digest(
        execution_metadata=execution_metadata,
        input_sha256=resolved_input_sha,
        output_sha256=resolved_output_sha,
        proof_scheme=scheme_str,
        verifying_key_id=verifying_key_id,
        afir_receipt_id=normalized_afir_id,
        mmr_root=resolved_mmr_root,
    )
    return ZkAgentEnvelope(
        execution_metadata=dict(execution_metadata),
        input_sha256=resolved_input_sha,
        output_sha256=resolved_output_sha,
        proof_scheme=scheme_str,
        verifying_key_id=verifying_key_id,
        proof_bytes=proof_bytes,
        afir_receipt_id=normalized_afir_id,
        mmr_root=resolved_mmr_root,
        binding_digest=binding_digest,
    )


def write_zkagent_package(envelope: ZkAgentEnvelope, path: Path) -> Path:
    """Grava um pacote `.zkagent` determinístico com `envelope.json`, `proof.bin` e `SHA256SUMS`."""
    if _contains_secret_material(envelope.execution_metadata):
        raise ZkAgentSecretLeakageError(
            "FAIL_CLOSED: segredo privado detectado ao gravar pacote .zkagent"
        )
    if not envelope.proof_bytes or all(b == 0 for b in envelope.proof_bytes):
        raise ValueError("FAIL_CLOSED: proof_bytes vazio ou nulo ao gravar pacote .zkagent")

    envelope_bytes = _canonical_json_bytes(envelope.to_dict())
    proof_bytes = envelope.proof_bytes
    checksum_lines = [
        f"{sha256_hex(envelope_bytes)}  envelope.json",
        f"{sha256_hex(proof_bytes)}  proof.bin",
    ]
    checksums_bytes = ("\n".join(checksum_lines) + "\n").encode("utf-8")

    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in (
            ("SHA256SUMS", checksums_bytes),
            ("envelope.json", envelope_bytes),
            ("proof.bin", proof_bytes),
        ):
            info = zipfile.ZipInfo(filename=name, date_time=_ARCHIVE_FIXED_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, data)
    return out_path


def read_zkagent_package(path: Path) -> ZkAgentEnvelope:
    """Lê e valida a integridade estrutural e de checksums de um pacote `.zkagent` (fail-closed)."""
    pkg_path = Path(path)
    if not pkg_path.is_file():
        raise ValueError(f"FAIL_CLOSED: arquivo .zkagent não encontrado: {pkg_path}")

    try:
        with zipfile.ZipFile(pkg_path, "r") as zf:
            names = zf.namelist()
            if len(names) != len(set(names)):
                raise ValueError("FAIL_CLOSED: entradas duplicadas no pacote .zkagent")
            if set(names) != _ARCHIVE_REQUIRED_ENTRIES:
                raise ValueError(
                    "FAIL_CLOSED: conjunto de arquivos inválido no pacote .zkagent: "
                    f"{sorted(names)}"
                )
            envelope_raw = zf.read("envelope.json")
            proof_raw = zf.read("proof.bin")
            sums_raw = zf.read("SHA256SUMS")
    except zipfile.BadZipFile as exc:
        raise ValueError(f"FAIL_CLOSED: pacote .zkagent corrompido: {exc}") from exc

    expected_sums: dict[str, str] = {}
    for line in sums_raw.decode("utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split("  ", 1)
        if len(parts) != 2:
            raise ValueError(f"FAIL_CLOSED: linha malformada em SHA256SUMS: {stripped!r}")
        digest_hex, member_name = parts
        expected_sums[member_name] = digest_hex.lower()

    if set(expected_sums.keys()) != {"envelope.json", "proof.bin"}:
        raise ValueError("FAIL_CLOSED: SHA256SUMS incompleto ou com entradas inesperadas")
    if not hmac.compare_digest(expected_sums["envelope.json"], sha256_hex(envelope_raw)):
        raise ValueError("FAIL_CLOSED: divergência de checksum SHA-256 em envelope.json")
    if not hmac.compare_digest(expected_sums["proof.bin"], sha256_hex(proof_raw)):
        raise ValueError("FAIL_CLOSED: divergência de checksum SHA-256 em proof.bin")

    envelope_text = envelope_raw.decode("utf-8")
    if "arkhe-secret/v1" in envelope_text or '"seed_hex"' in envelope_text:
        raise ZkAgentSecretLeakageError(
            "FAIL_CLOSED: segredo privado detectado em envelope.json do pacote .zkagent"
        )

    try:
        parsed = json.loads(envelope_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"FAIL_CLOSED: envelope.json inválido: {exc}") from exc

    if _contains_secret_material(parsed):
        raise ZkAgentSecretLeakageError(
            "FAIL_CLOSED: segredo privado detectado no conteúdo de envelope.json"
        )

    envelope = ZkAgentEnvelope.from_dict(parsed)
    if not hmac.compare_digest(proof_raw, envelope.proof_bytes):
        raise ValueError("FAIL_CLOSED: proof.bin diverge de proof_bytes_hex em envelope.json")
    return envelope


class DefaultZkAgentVerifier(ZkAgentVerifier):
    """Verificador fail-closed para envelopes e pacotes `.zkagent` vinculados a AFiR/MMR."""

    def __init__(
        self,
        *,
        verifying_keys: Mapping[str, bytes],
        snark_backend: SnarkProofBackend | None,
        supported_schemes: frozenset[str] = SUPPORTED_ZKAGENT_PROOF_SCHEMES,
    ) -> None:
        self._verifying_keys: dict[str, bytes] = {
            key_id: bytes(key_bytes)
            for key_id, key_bytes in verifying_keys.items()
            if isinstance(key_id, str)
            and key_id.strip()
            and isinstance(key_bytes, (bytes, bytearray))
            and len(key_bytes) > 0
        }
        self._snark_backend = snark_backend
        self._supported_schemes = frozenset(supported_schemes)

    def verify(
        self,
        envelope: ZkAgentEnvelope,
        *,
        expected_mmr_root: str | None = None,
        mmr_leaves: Sequence[bytes | str] | None = None,
        expected_afir_receipt_id: str | None = None,
    ) -> ZkAgentVerificationResult:
        """Valida estrutura, não-vazio, esquema, VK, vínculo AFiR/MMR e prova SNARK."""
        checks: dict[str, bool] = {
            "structure_ok": False,
            "no_secret_leakage": False,
            "proof_non_empty": False,
            "proof_scheme_supported": False,
            "verifying_key_present": False,
            "verifying_key_trusted": False,
            "afir_receipt_id_valid": False,
            "mmr_root_valid": False,
            "binding_digest_ok": False,
            "afir_mmr_binding_ok": False,
            "snark_proof_ok": False,
        }

        if not isinstance(envelope, ZkAgentEnvelope):
            return ZkAgentVerificationResult(False, REJECTED_INVALID_ENVELOPE, checks)

        if _contains_secret_material(envelope.execution_metadata):
            return ZkAgentVerificationResult(False, REJECTED_SECRET_LEAKAGE, checks)
        checks["no_secret_leakage"] = True

        structure_ok = (
            envelope.schema == ZKAGENT_ENVELOPE_SCHEMA
            and _validate_execution_metadata(envelope.execution_metadata)
            and _is_valid_hex_digest(envelope.input_sha256)
            and _is_valid_hex_digest(envelope.output_sha256)
            and _is_valid_hex_digest(envelope.binding_digest)
        )
        checks["structure_ok"] = structure_ok
        if not structure_ok:
            return ZkAgentVerificationResult(False, REJECTED_INVALID_ENVELOPE, checks)

        proof_non_empty = (
            isinstance(envelope.proof_bytes, bytes)
            and len(envelope.proof_bytes) > 0
            and any(b != 0 for b in envelope.proof_bytes)
        )
        checks["proof_non_empty"] = proof_non_empty
        if not proof_non_empty:
            return ZkAgentVerificationResult(False, REJECTED_EMPTY_PROOF, checks)

        scheme_ok = (
            isinstance(envelope.proof_scheme, str)
            and envelope.proof_scheme in self._supported_schemes
        )
        checks["proof_scheme_supported"] = scheme_ok
        if not scheme_ok:
            return ZkAgentVerificationResult(False, REJECTED_UNSUPPORTED_PROOF_SCHEME, checks)

        vk_present = (
            isinstance(envelope.verifying_key_id, str)
            and bool(envelope.verifying_key_id.strip())
            and envelope.verifying_key_id == envelope.verifying_key_id.strip()
        )
        checks["verifying_key_present"] = vk_present
        if not vk_present:
            return ZkAgentVerificationResult(False, REJECTED_MISSING_VERIFYING_KEY, checks)

        verifying_key = self._verifying_keys.get(envelope.verifying_key_id)
        checks["verifying_key_trusted"] = verifying_key is not None
        if verifying_key is None:
            return ZkAgentVerificationResult(False, REJECTED_UNKNOWN_VERIFYING_KEY, checks)

        afir_valid = _is_valid_hex_digest(envelope.afir_receipt_id)
        checks["afir_receipt_id_valid"] = afir_valid
        if not afir_valid:
            return ZkAgentVerificationResult(False, REJECTED_INVALID_AFIR_RECEIPT_ID, checks)

        mmr_valid = _is_valid_hex_digest(envelope.mmr_root)
        checks["mmr_root_valid"] = mmr_valid
        if not mmr_valid:
            return ZkAgentVerificationResult(False, REJECTED_INVALID_MMR_ROOT, checks)

        expected_binding = compute_zkagent_binding_digest(
            schema=envelope.schema,
            execution_metadata=envelope.execution_metadata,
            input_sha256=envelope.input_sha256,
            output_sha256=envelope.output_sha256,
            proof_scheme=envelope.proof_scheme,
            verifying_key_id=envelope.verifying_key_id,
            afir_receipt_id=envelope.afir_receipt_id,
            mmr_root=envelope.mmr_root,
        )
        binding_ok = hmac.compare_digest(envelope.binding_digest.lower(), expected_binding)
        checks["binding_digest_ok"] = binding_ok
        if not binding_ok:
            return ZkAgentVerificationResult(
                False,
                REJECTED_AFIR_MMR_BINDING_MISMATCH,
                checks,
                envelope_binding_digest=expected_binding,
            )

        if mmr_leaves is None and expected_mmr_root is None:
            return ZkAgentVerificationResult(
                False,
                REJECTED_MISSING_MMR_ANCHOR,
                checks,
                envelope_binding_digest=expected_binding,
            )

        afir_lower = envelope.afir_receipt_id.lower()
        mmr_lower = envelope.mmr_root.lower()

        if expected_afir_receipt_id is not None:
            if not _is_valid_hex_digest(expected_afir_receipt_id) or not hmac.compare_digest(
                afir_lower, expected_afir_receipt_id.lower()
            ):
                return ZkAgentVerificationResult(
                    False,
                    REJECTED_AFIR_MMR_BINDING_MISMATCH,
                    checks,
                    envelope_binding_digest=expected_binding,
                )

        if mmr_leaves is not None:
            if len(mmr_leaves) == 0:
                return ZkAgentVerificationResult(
                    False,
                    REJECTED_AFIR_MMR_BINDING_MISMATCH,
                    checks,
                    envelope_binding_digest=expected_binding,
                )
            leaf_set = {_normalize_leaf_hex(leaf) for leaf in mmr_leaves}
            if afir_lower not in leaf_set:
                return ZkAgentVerificationResult(
                    False,
                    REJECTED_AFIR_MMR_BINDING_MISMATCH,
                    checks,
                    envelope_binding_digest=expected_binding,
                )
            computed_mmr_root = compute_ovb_mmr_root(mmr_leaves).lower()
            if not hmac.compare_digest(mmr_lower, computed_mmr_root):
                return ZkAgentVerificationResult(
                    False,
                    REJECTED_AFIR_MMR_BINDING_MISMATCH,
                    checks,
                    envelope_binding_digest=expected_binding,
                )
            if expected_mmr_root is not None and not hmac.compare_digest(
                computed_mmr_root, expected_mmr_root.lower()
            ):
                return ZkAgentVerificationResult(
                    False,
                    REJECTED_AFIR_MMR_BINDING_MISMATCH,
                    checks,
                    envelope_binding_digest=expected_binding,
                )
        elif expected_mmr_root is not None:
            if not _is_valid_hex_digest(expected_mmr_root) or not hmac.compare_digest(
                mmr_lower, expected_mmr_root.lower()
            ):
                return ZkAgentVerificationResult(
                    False,
                    REJECTED_AFIR_MMR_BINDING_MISMATCH,
                    checks,
                    envelope_binding_digest=expected_binding,
                )

        checks["afir_mmr_binding_ok"] = True

        if self._snark_backend is None:
            return ZkAgentVerificationResult(
                False,
                REJECTED_MISSING_SNARK_BACKEND,
                checks,
                envelope_binding_digest=expected_binding,
            )

        try:
            snark_ok = (
                self._snark_backend.verify_snark(
                    proof_scheme=envelope.proof_scheme,
                    verifying_key_id=envelope.verifying_key_id,
                    verifying_key=verifying_key,
                    public_inputs_digest=bytes.fromhex(expected_binding),
                    proof_bytes=envelope.proof_bytes,
                )
                is True
            )
        except Exception:
            snark_ok = False

        checks["snark_proof_ok"] = snark_ok
        if not snark_ok:
            return ZkAgentVerificationResult(
                False,
                REJECTED_INVALID_SNARK_PROOF,
                checks,
                envelope_binding_digest=expected_binding,
            )

        return ZkAgentVerificationResult(
            True,
            ZKAGENT_APPROVED,
            checks,
            envelope_binding_digest=expected_binding,
        )

    def verify_package(
        self,
        path: Path,
        *,
        expected_mmr_root: str | None = None,
        mmr_leaves: Sequence[bytes | str] | None = None,
        expected_afir_receipt_id: str | None = None,
    ) -> ZkAgentVerificationResult:
        """Lê um arquivo `.zkagent` e executa verificação fail-closed completa."""
        try:
            envelope = read_zkagent_package(path)
        except ZkAgentSecretLeakageError:
            return ZkAgentVerificationResult(
                False,
                REJECTED_SECRET_LEAKAGE,
                {"no_secret_leakage": False},
            )
        except (ValueError, OSError, UnicodeDecodeError):
            return ZkAgentVerificationResult(
                False,
                REJECTED_INVALID_ENVELOPE,
                {"structure_ok": False},
            )

        return self.verify(
            envelope,
            expected_mmr_root=expected_mmr_root,
            mmr_leaves=mmr_leaves,
            expected_afir_receipt_id=expected_afir_receipt_id,
        )


__all__ = [
    "DefaultZkAgentVerifier",
    "REJECTED_AFIR_MMR_BINDING_MISMATCH",
    "REJECTED_EMPTY_PROOF",
    "REJECTED_INVALID_AFIR_RECEIPT_ID",
    "REJECTED_INVALID_ENVELOPE",
    "REJECTED_INVALID_MMR_ROOT",
    "REJECTED_INVALID_SNARK_PROOF",
    "REJECTED_MISSING_MMR_ANCHOR",
    "REJECTED_MISSING_SNARK_BACKEND",
    "REJECTED_MISSING_VERIFYING_KEY",
    "REJECTED_SECRET_LEAKAGE",
    "REJECTED_UNKNOWN_VERIFYING_KEY",
    "REJECTED_UNSUPPORTED_PROOF_SCHEME",
    "SUPPORTED_ZKAGENT_PROOF_SCHEMES",
    "ZKAGENT_APPROVED",
    "ZKAGENT_BINDING_DOMAIN",
    "ZKAGENT_ENVELOPE_MAX_BYTES",
    "ZKAGENT_ENVELOPE_SCHEMA",
    "ZKAGENT_FORMAT_VERSION",
    "ZKAGENT_MAGIC",
    "ZKAGENT_MAX_PROOF_BYTES",
    "ZKAGENT_MMR_LEAF_DOMAIN",
    "ZKAGENT_PACKAGE_EXTENSION",
    "ZKAGENT_RECEIPT_ID_DOMAIN",
    "ZKAGENT_STATEMENT_DOMAIN",
    "SnarkProofBackend",
    "ZkAgentEnvelope",
    "ZkAgentSecretLeakageError",
    "ZkAgentVerificationResult",
    "ZkAgentVerifier",
    "compute_zkagent_binding_digest",
    "package_zkagent_envelope",
    "read_zkagent_package",
    "sha256_hex",
    "write_zkagent_package",
]
