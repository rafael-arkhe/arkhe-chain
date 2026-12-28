"""Validador determinístico fail-closed para USF-CANON-1 RC4 (Proto Wire + JCS + Gate).

Cobre os bloqueadores P0 e P1 identificados na reconstrução de `usf.canon.v1`:
1. Parser e codificador raw-wire Protobuf estrito (`StrictProtoWireCodec`):
   - rejeita varints não mínimos (overlong), tags desconhecidas, wire types divergentes,
     grupos deprecados (3/4), duplicação de campos singulares (last-one-wins) e colisão
     de múltiplos membros do mesmo `oneof domain_state` no wire;
2. Projetor canônico `USF-CANON-1 RC4` em RFC 8785 (JCS) (`UsfCanon1Rc4Projector`):
   - validação estrita Unicode NFC, `uint64` serializado como string decimal ASCII
     canônica (`0`..`2^64-1`), `bytes` em hex minúsculo, tabela fechada de enums com
     rejeição de `*_UNSPECIFIED` (`0`) e números abertos desconhecidos, ordenação de
     chaves por code units UTF-16BE (RFC 8785), dupla projeção de `EvidenceEnvelope`
     (`USF-CANON-1-EVIDENCE-V1` vs `USF-CANON-1-SIG-V1`) e exclusão de `crl_der` com
     amarração obrigatória por `crl_der_sha256`;
3. Verificador semântico, criptográfico Ed25519 e de fronteira produtor/verificador
   (`UsfRc4SemanticGateVerifier`):
   - impõe a taxonomia de cardinalidade dos 67 campos `repeated`, predicados `COND`,
     amarração cruzada `runtime_image_digest` (`string` OCI vs `bytes` 32B),
     `KeyEpochCheckpoint` -> `EpochViewFreshnessReceipt`, isolamento dos 6 campos
     declarados pelo produtor (`I-01 / GAP-08`) e predicado global fail-closed `ALLOW`.

Nota epistemológica: `NOT_SOURCE_IDENTICAL` ao `.proto` original não recuperado
(`127ed8484f938eacb08c7874e4d55b0e3f28217916f9e252ec62f043494a4b91`); `FREEZE_NOT_AUTHORIZED`.
"""

from __future__ import annotations

import functools
import hashlib
import heapq
import json
import re
import shutil
import subprocess
import tempfile
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

EXPECTED_RECONSTRUCTED_PROTO_SHA256 = (
    "3e0464ea6d6d8a17735ebda9018a3e4447c0e8ce53b0cdc19a1252cba512efa4"
)
REPORTED_UNRECOVERED_SOURCE_SHA256 = (
    "127ed8484f938eacb08c7874e4d55b0e3f28217916f9e252ec62f043494a4b91"
)

DOMAIN_SEP_EVIDENCE_ID = b"USF-CANON-1-EVIDENCE-V1\x00"
DOMAIN_SEP_SIGNATURE_PREFIX = b"USF-CANON-1-SIG-V1\x00"
DOMAIN_SEP_CHECKPOINT = b"USF-CANON-1-CHECKPOINT-V1\x00"

UINT32_MAX = (1 << 32) - 1
UINT64_MAX = (1 << 64) - 1
JSON_SAFE_UINT_MAX = (1 << 53) - 1

SCALAR_TYPES = frozenset({"string", "bytes", "uint64", "uint32", "bool"})
VARINT_SCALAR_TYPES = frozenset({"uint64", "uint32", "bool"})

OCI_SHA256_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
HEX_LOWER_RE = re.compile(r"^[0-9a-f]+$")

IDENTIFIER_SET_REPEATED_FIELDS: frozenset[tuple[str, str]] = frozenset(
    {
        ("Scope", "resource_ids"),
        ("Scope", "control_ids"),
        ("RootPinRecord", "mount_flags"),
        ("AuthorityRecord", "allowed_roles"),
        ("RevocationRecord", "revoked_key_ids"),
        ("ThreatProfile", "required_independence_dimensions"),
        ("ThreatProfile", "mandatory_control_ids"),
        ("ThreatProfile", "explicitly_not_applicable_controls"),
        ("PolicyDecision", "mandatory_control_ids"),
        ("PolicyDecision", "optional_control_ids"),
        ("PolicyDecision", "not_applicable_control_ids"),
        ("ExecutionManifest", "test_ids"),
        ("ResourceMeasurement", "missing_metrics"),
        ("GraphCompletenessProof", "unobservable_gap_ids"),
        ("GraphCompletenessProof", "expected_entity_ids"),
        ("GraphCompletenessProof", "observed_entity_ids"),
        ("LUKSAttestation", "alternative_unlock_paths"),
    }
)

TERMINAL_VERIFIED_DOMAIN_STATES: dict[str, str] = {
    "root_pin_state": "ROOT_PIN_STATE_VERIFIED",
    "trusted_floor_state": "TRUSTED_FLOOR_STATE_COMMITTED",
    "nonce_state": "NONCE_TRANSACTION_STATE_COMMIT_CONFIRMED",
    "key_epoch_state": "KEY_EPOCH_STATE_FINALIZED",
    "tpm_quote_state": "T_P_M_QUOTE_STATE_ACCEPTED",
    "graph_state": "GRAPH_STATE_COMPLETE",
    "execution_state": "EXECUTION_STATE_VERIFIED",
    "luks_subcontrol_state": "LUKS_SUBCONTROL_STATE_VERIFIED",
}


class Rc4ValidationError(ValueError):
    """Erro determinístico fail-closed da validação USF-CANON-1 RC4."""

    def __init__(self, code: str, message: str, path: str = "$") -> None:
        super().__init__(f"[{code}] {path}: {message}")
        self.code = code
        self.detail = message
        self.path = path


def require_rc4(condition: bool, code: str, message: str, path: str = "$") -> None:
    """Verificação ativa sob `python -O` (substitui `assert`)."""
    if not condition:
        raise Rc4ValidationError(code, message, path)


def default_rc4_schema_dir() -> Path:
    """Localiza `schemas/usf/canon_v1_rc4` a partir da árvore do repositório."""
    repo_root = Path(__file__).resolve().parents[2]
    return repo_root / "schemas" / "usf" / "canon_v1_rc4"


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def validate_strict_nfc(text: str, path: str) -> None:
    require_rc4(isinstance(text, str), "TYPE_MISMATCH", "esperado str UTF-8", path)
    require_rc4(
        unicodedata.is_normalized("NFC", text),
        "NFC_VIOLATION",
        "string fora da forma normal Unicode NFC",
        path,
    )


@dataclass(frozen=True)
class FieldSpec:
    number: int
    name: str
    field_type: str
    label: str  # "optional" | "repeated" | "singular_message" | "oneof_member"
    oneof: str | None
    presence_class: str  # "REQ" | "OPT" | "COND"
    preimage_projection: str
    producer_declared_non_authoritative: bool
    condition_predicate: dict[str, Any] | None
    repeated_cardinality: dict[str, Any] | None
    digest_constraint: str | None


@dataclass(frozen=True)
class MessageSpec:
    name: str
    oneofs: tuple[str, ...]
    fields_by_number: dict[int, FieldSpec]
    fields_by_name: dict[str, FieldSpec]
    ordered_fields: tuple[FieldSpec, ...] = ()
    field_names: frozenset[str] = frozenset()
    oneof_members: tuple[tuple[str, tuple[str, ...]], ...] = ()


@dataclass(frozen=True)
class EnumSpec:
    name: str
    number_to_name: dict[int, str]
    name_to_number: dict[str, int]
    provisional_numbers: frozenset[int]


class Rc4NormativeProfile:
    """Registro normativo em memória carregado de `usf_canon_v1_rc4_normative_profile.json`."""

    def __init__(self, raw: dict[str, Any]) -> None:
        self.raw = raw
        self.enums: dict[str, EnumSpec] = {}
        for e in raw["enums"]:
            num_to_name: dict[int, str] = {}
            name_to_num: dict[str, int] = {}
            prov: set[int] = set()
            for v in e["values"]:
                num = int(v["number"])
                vname = str(v["name"])
                num_to_name[num] = vname
                name_to_num[vname] = num
                if v.get("provisional"):
                    prov.add(num)
            self.enums[str(e["name"])] = EnumSpec(
                name=str(e["name"]),
                number_to_name=num_to_name,
                name_to_number=name_to_num,
                provisional_numbers=frozenset(prov),
            )

        self.messages: dict[str, MessageSpec] = {}
        for m in raw["messages"]:
            by_num: dict[int, FieldSpec] = {}
            by_name: dict[str, FieldSpec] = {}
            for f in m["fields"]:
                spec = FieldSpec(
                    number=int(f["number"]),
                    name=str(f["name"]),
                    field_type=str(f["type"]),
                    label=str(f["label"]),
                    oneof=f["oneof"],
                    presence_class=str(f["presence_class"]),
                    preimage_projection=str(f["preimage_projection"]),
                    producer_declared_non_authoritative=bool(
                        f["producer_declared_non_authoritative"]
                    ),
                    condition_predicate=f["condition_predicate"],
                    repeated_cardinality=f["repeated_cardinality"],
                    digest_constraint=f["digest_constraint"],
                )
                by_num[spec.number] = spec
                by_name[spec.name] = spec
            ordered_fields = tuple(by_num[num] for num in sorted(by_num))
            oneofs = tuple(m["oneofs"])
            oneof_members = tuple(
                (
                    oneof_name,
                    tuple(fspec.name for fspec in ordered_fields if fspec.oneof == oneof_name),
                )
                for oneof_name in oneofs
            )
            self.messages[str(m["name"])] = MessageSpec(
                name=str(m["name"]),
                oneofs=oneofs,
                fields_by_number=by_num,
                fields_by_name=by_name,
                ordered_fields=ordered_fields,
                field_names=frozenset(by_name),
                oneof_members=oneof_members,
            )

    def is_enum(self, type_name: str) -> bool:
        return type_name in self.enums

    def is_message(self, type_name: str) -> bool:
        return type_name in self.messages


@functools.lru_cache(maxsize=16)
def _load_rc4_normative_profile_cached(
    resolved_path: str, st_mtime_ns: int, st_size: int
) -> Rc4NormativeProfile:
    raw = json.loads(Path(resolved_path).read_text(encoding="utf-8"))
    return Rc4NormativeProfile(raw)


def load_rc4_normative_profile(schema_dir: Path | None = None) -> Rc4NormativeProfile:
    """Carrega `usf_canon_v1_rc4_normative_profile.json` com contrato de cache limitado.

    Contrato de cache: reutiliza a instância imutável em memória por chave
    `(resolved_path, st_mtime_ns, st_size)` (limite LRU de 16 entradas),
    invalidando automaticamente quando o caminho resolvido, o carimbo
    `st_mtime_ns` ou o tamanho `st_size` em disco mudarem.
    """
    base = schema_dir or default_rc4_schema_dir()
    profile_path = (base / "usf_canon_v1_rc4_normative_profile.json").resolve()
    stat = profile_path.stat()
    return _load_rc4_normative_profile_cached(str(profile_path), stat.st_mtime_ns, stat.st_size)


# ---------------------------------------------------------------------------
# 1. Strict Raw-Wire Protobuf Parser & Canonical Deterministic Wire Encoder
# ---------------------------------------------------------------------------


def _encode_varint_uint64(value: int) -> bytes:
    require_rc4(
        _is_strict_int(value) and 0 <= value <= UINT64_MAX,
        "UINT64_OUT_OF_RANGE",
        f"valor fora de uint64: {value!r}",
    )
    if value == 0:
        return b"\x00"
    out = bytearray()
    rem = value
    while rem > 0:
        byte = rem & 0x7F
        rem >>= 7
        if rem > 0:
            byte |= 0x80
        out.append(byte)
    return bytes(out)


def _decode_minimal_varint(buf: bytes, offset: int, max_bits: int, path: str) -> tuple[int, int]:
    """Lê um varint exigindo codificação mínima canônica (rejeita bytes finais 0x00 redundantes)."""
    require_rc4(offset < len(buf), "WIRE_TRUNCATED", "varint truncado no fim do buffer", path)
    value = 0
    shift = 0
    idx = offset
    while True:
        require_rc4(idx < len(buf), "WIRE_TRUNCATED", "varint incompleto", path)
        byte = buf[idx]
        idx += 1
        if shift >= max_bits:
            raise Rc4ValidationError("WIRE_VARINT_OVERFLOW", f"varint excede {max_bits} bits", path)
        payload = byte & 0x7F
        # Se há mais de 1 byte e o último byte tem payload == 0, o varint é overlong (não mínimo).
        if (byte & 0x80) == 0 and idx - offset > 1 and payload == 0:
            raise Rc4ValidationError(
                "WIRE_NON_MINIMAL_VARINT",
                "varint overlong não canônico detectado no wire",
                path,
            )
        if shift == 63 and payload > 1:
            raise Rc4ValidationError("WIRE_VARINT_OVERFLOW", "overflow no bit 64 do varint", path)
        value |= payload << shift
        if (byte & 0x80) == 0:
            break
        shift += 7
    max_val = (1 << max_bits) - 1
    require_rc4(
        0 <= value <= max_val,
        "WIRE_VARINT_OVERFLOW",
        f"valor varint {value} excede limite de {max_bits} bits",
        path,
    )
    return value, idx


class StrictProtoWireCodec:
    """Codificador determinístico e parser raw-wire estrito para `usf.canon.v1`."""

    def __init__(self, profile: Rc4NormativeProfile) -> None:
        self.profile = profile

    def expected_wire_type(self, field_type: str) -> int:
        if field_type in VARINT_SCALAR_TYPES or self.profile.is_enum(field_type):
            return 0  # VARINT
        if field_type in ("string", "bytes") or self.profile.is_message(field_type):
            return 2  # LEN
        raise Rc4ValidationError("SCHEMA_UNSUPPORTED_TYPE", f"tipo inesperado: {field_type}")

    def resolve_enum_to_number(
        self,
        enum_name: str,
        val: int | str,
        path: str,
        *,
        allow_unspecified: bool = False,
        allow_provisional_enums: bool = True,
    ) -> int:
        espec = self.profile.enums[enum_name]
        if isinstance(val, str):
            require_rc4(
                val in espec.name_to_number,
                "ENUM_UNKNOWN_NAME",
                f"símbolo inválido {val!r} para {enum_name}",
                path,
            )
            num = espec.name_to_number[val]
        elif _is_strict_int(val):
            require_rc4(
                val in espec.number_to_name,
                "ENUM_UNKNOWN_NUMBER",
                f"número aberto/desconhecido {val} rejeitado para {enum_name}",
                path,
            )
            num = val
        else:
            raise Rc4ValidationError("TYPE_MISMATCH", f"enum inválido {val!r}", path)
        if not allow_unspecified:
            require_rc4(
                num != 0,
                "ENUM_UNSPECIFIED_FORBIDDEN",
                f"valor 0 (*_UNSPECIFIED) proibido em {enum_name}",
                path,
            )
        if not allow_provisional_enums and num in espec.provisional_numbers:
            raise Rc4ValidationError(
                "PROVISIONAL_ENUM_UNRECONCILED",
                f"valor provisório {espec.number_to_name[num]} ({num}) bloqueado em modo estrito "
                f"pré-reconciliação da fonte original {enum_name}",
                path,
            )
        return num

    def resolve_enum_to_name(
        self,
        enum_name: str,
        val: int | str,
        path: str,
        *,
        allow_unspecified: bool = False,
        allow_provisional_enums: bool = True,
    ) -> str:
        num = self.resolve_enum_to_number(
            enum_name,
            val,
            path,
            allow_unspecified=allow_unspecified,
            allow_provisional_enums=allow_provisional_enums,
        )
        return self.profile.enums[enum_name].number_to_name[num]

    def encode_message(self, message_name: str, data: dict[str, Any], path: str = "$") -> bytes:
        require_rc4(
            message_name in self.profile.messages,
            "UNKNOWN_MESSAGE_TYPE",
            f"mensagem desconhecida: {message_name}",
            path,
        )
        require_rc4(isinstance(data, dict), "TYPE_MISMATCH", "esperado dict para mensagem", path)
        mspec = self.profile.messages[message_name]

        if not (data.keys() <= mspec.field_names):
            unknown_keys = sorted(data.keys() - mspec.field_names)
            raise Rc4ValidationError(
                "UNKNOWN_FIELD_NAME",
                f"campos desconhecidos em {message_name}: {unknown_keys}",
                path,
            )

        seen_oneofs: dict[str, str] = {}
        out = bytearray()

        for fspec in mspec.ordered_fields:
            val = data.get(fspec.name)
            if val is None:
                continue
            fpath = f"{path}.{fspec.name}"

            if fspec.oneof is not None:
                if fspec.oneof in seen_oneofs:
                    raise Rc4ValidationError(
                        "WIRE_MULTIPLE_ONEOF_MEMBERS",
                        f"múltiplos membros de oneof {fspec.oneof}: "
                        f"{seen_oneofs[fspec.oneof]} e {fspec.name}",
                        fpath,
                    )
                seen_oneofs[fspec.oneof] = fspec.name

            if fspec.label == "repeated":
                require_rc4(isinstance(val, list), "TYPE_MISMATCH", "esperado list", fpath)
                # Pack varint repeated fields deterministically (proto3 canonical default for uint32).
                if fspec.field_type in VARINT_SCALAR_TYPES or self.profile.is_enum(
                    fspec.field_type
                ):
                    if len(val) > 0:
                        packed = bytearray()
                        for idx, item in enumerate(val):
                            packed.extend(
                                self._encode_varint_field_value(
                                    fspec.field_type, item, f"{fpath}[{idx}]"
                                )
                            )
                        tag = (fspec.number << 3) | 2
                        out.extend(_encode_varint_uint64(tag))
                        out.extend(_encode_varint_uint64(len(packed)))
                        out.extend(packed)
                else:
                    for idx, item in enumerate(val):
                        out.extend(
                            self._encode_single_field(
                                fspec.number, fspec.field_type, item, f"{fpath}[{idx}]"
                            )
                        )
            else:
                out.extend(self._encode_single_field(fspec.number, fspec.field_type, val, fpath))

        return bytes(out)

    def _encode_varint_field_value(self, field_type: str, val: Any, path: str) -> bytes:
        if field_type == "bool":
            require_rc4(isinstance(val, bool), "BOOL_TYPE_VIOLATION", "esperado bool", path)
            return b"\x01" if val else b"\x00"
        if field_type == "uint32":
            require_rc4(
                _is_strict_int(val) and 0 <= val <= UINT32_MAX,
                "UINT32_OUT_OF_RANGE",
                f"uint32 inválido: {val!r}",
                path,
            )
            return _encode_varint_uint64(val)
        if field_type == "uint64":
            require_rc4(
                _is_strict_int(val) and 0 <= val <= UINT64_MAX,
                "UINT64_OUT_OF_RANGE",
                f"uint64 inválido: {val!r}",
                path,
            )
            return _encode_varint_uint64(val)
        if self.profile.is_enum(field_type):
            num = self.resolve_enum_to_number(field_type, val, path, allow_unspecified=True)
            return _encode_varint_uint64(num)
        raise Rc4ValidationError(
            "SCHEMA_UNSUPPORTED_TYPE", f"varint inesperado: {field_type}", path
        )

    def _encode_single_field(
        self, field_number: int, field_type: str, val: Any, path: str
    ) -> bytes:
        wtype = self.expected_wire_type(field_type)
        tag_bytes = _encode_varint_uint64((field_number << 3) | wtype)
        if wtype == 0:
            return tag_bytes + self._encode_varint_field_value(field_type, val, path)
        if field_type == "string":
            validate_strict_nfc(val, path)
            raw = val.encode("utf-8")
            return tag_bytes + _encode_varint_uint64(len(raw)) + raw
        if field_type == "bytes":
            require_rc4(
                isinstance(val, (bytes, bytearray)), "TYPE_MISMATCH", "esperado bytes", path
            )
            raw = bytes(val)
            return tag_bytes + _encode_varint_uint64(len(raw)) + raw
        if self.profile.is_message(field_type):
            sub = self.encode_message(field_type, val, path)
            return tag_bytes + _encode_varint_uint64(len(sub)) + sub
        raise Rc4ValidationError("SCHEMA_UNSUPPORTED_TYPE", field_type, path)

    def decode_strict_wire(self, message_name: str, wire: bytes, path: str = "$") -> dict[str, Any]:
        """Decodifica wire Protobuf falhando em tags duplicadas, múltiplos membros de oneof,
        varints overlong, wire types incorretos e campos desconhecidos."""
        require_rc4(
            message_name in self.profile.messages,
            "UNKNOWN_MESSAGE_TYPE",
            f"mensagem desconhecida: {message_name}",
            path,
        )
        mspec = self.profile.messages[message_name]
        result: dict[str, Any] = {
            f.name: [] for f in mspec.fields_by_number.values() if f.label == "repeated"
        }
        seen_singular_tags: set[int] = set()
        seen_oneofs: dict[str, int] = {}

        offset = 0
        n = len(wire)
        while offset < n:
            tag, offset = _decode_minimal_varint(wire, offset, 32, f"{path}.<tag@{offset}>")
            field_number = tag >> 3
            wire_type = tag & 0x07
            require_rc4(
                field_number >= 1,
                "WIRE_INVALID_TAG",
                "field_number == 0 é inválido em Protobuf",
                path,
            )
            require_rc4(
                wire_type not in (3, 4),
                "WIRE_FORBIDDEN_GROUP",
                f"wire_type deprecado {wire_type} proibido",
                path,
            )
            require_rc4(
                field_number in mspec.fields_by_number,
                "WIRE_UNKNOWN_FIELD",
                f"campo desconhecido tag={field_number} em {message_name}",
                path,
            )
            fspec = mspec.fields_by_number[field_number]
            fpath = f"{path}.{fspec.name}"
            expected_wt = self.expected_wire_type(fspec.field_type)

            if fspec.label != "repeated":
                if fspec.oneof is not None and fspec.oneof in seen_oneofs:
                    prev_num = seen_oneofs[fspec.oneof]
                    raise Rc4ValidationError(
                        "WIRE_MULTIPLE_ONEOF_MEMBERS",
                        f"oneof {fspec.oneof} recebeu múltiplos membros no wire "
                        f"(tags {prev_num} e {field_number})",
                        fpath,
                    )
                if field_number in seen_singular_tags:
                    raise Rc4ValidationError(
                        "WIRE_DUPLICATE_SINGULAR_TAG",
                        f"campo singular tag={field_number} ({fspec.name}) duplicado no wire",
                        fpath,
                    )
                seen_singular_tags.add(field_number)
                if fspec.oneof is not None:
                    seen_oneofs[fspec.oneof] = field_number

                require_rc4(
                    wire_type == expected_wt,
                    "WIRE_TYPE_MISMATCH",
                    f"esperado wire_type={expected_wt}, recebido {wire_type}",
                    fpath,
                )
                val, offset = self._decode_single_value(fspec.field_type, wire, offset, fpath)
                result[fspec.name] = val
            else:
                # Repeated field: allow unpacked expected_wt OR packed LEN (2) for varint scalars/enums.
                if wire_type == 2 and expected_wt == 0:
                    length, offset = _decode_minimal_varint(wire, offset, 32, fpath)
                    require_rc4(
                        offset + length <= n,
                        "WIRE_TRUNCATED",
                        "frame packed repeated truncado",
                        fpath,
                    )
                    require_rc4(
                        length > 0,
                        "WIRE_EMPTY_PACKED_FORBIDDEN",
                        "frame packed repeated vazio não canônico no wire",
                        fpath,
                    )
                    end = offset + length
                    idx = len(result[fspec.name])
                    while offset < end:
                        item, offset = self._decode_varint_value(
                            fspec.field_type, wire, offset, f"{fpath}[{idx}]"
                        )
                        result[fspec.name].append(item)
                        idx += 1
                else:
                    require_rc4(
                        wire_type == expected_wt,
                        "WIRE_TYPE_MISMATCH",
                        f"esperado wire_type={expected_wt}, recebido {wire_type}",
                        fpath,
                    )
                    idx = len(result[fspec.name])
                    item, offset = self._decode_single_value(
                        fspec.field_type, wire, offset, f"{fpath}[{idx}]"
                    )
                    result[fspec.name].append(item)

        return result

    def _decode_varint_value(
        self, field_type: str, wire: bytes, offset: int, path: str
    ) -> tuple[Any, int]:
        max_bits = 32 if field_type == "uint32" or self.profile.is_enum(field_type) else 64
        raw_int, next_off = _decode_minimal_varint(wire, offset, max_bits, path)
        if field_type == "bool":
            require_rc4(
                raw_int in (0, 1),
                "BOOL_WIRE_VIOLATION",
                f"bool no wire deve ser 0 ou 1, recebido {raw_int}",
                path,
            )
            return bool(raw_int), next_off
        if self.profile.is_enum(field_type):
            name = self.resolve_enum_to_name(field_type, raw_int, path, allow_unspecified=True)
            return name, next_off
        return raw_int, next_off

    def _decode_single_value(
        self, field_type: str, wire: bytes, offset: int, path: str
    ) -> tuple[Any, int]:
        if field_type in VARINT_SCALAR_TYPES or self.profile.is_enum(field_type):
            return self._decode_varint_value(field_type, wire, offset, path)
        length, offset = _decode_minimal_varint(wire, offset, 32, path)
        require_rc4(
            offset + length <= len(wire),
            "WIRE_TRUNCATED",
            "payload length-delimited truncado",
            path,
        )
        chunk = wire[offset : offset + length]
        next_off = offset + length
        if field_type == "bytes":
            return chunk, next_off
        if field_type == "string":
            try:
                text = chunk.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise Rc4ValidationError("UTF8_INVALID", str(exc), path) from exc
            validate_strict_nfc(text, path)
            return text, next_off
        if self.profile.is_message(field_type):
            return self.decode_strict_wire(field_type, chunk, path), next_off
        raise Rc4ValidationError("SCHEMA_UNSUPPORTED_TYPE", field_type, path)


# ---------------------------------------------------------------------------
# 2. RFC 8785 (JCS) Canonical Preimage & Domain-Separated SHA-256 Engine
# ---------------------------------------------------------------------------


def _jcs_escape_string(text: str) -> str:
    """Serializa uma string JSON conforme RFC 8785 §3.2.2.2."""
    out = ['"']
    for ch in text:
        cp = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif cp == 0x08:
            out.append("\\b")
        elif cp == 0x09:
            out.append("\\t")
        elif cp == 0x0A:
            out.append("\\n")
        elif cp == 0x0C:
            out.append("\\f")
        elif cp == 0x0D:
            out.append("\\r")
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _utf16_code_units(text: str) -> tuple[int, ...]:
    """Chave de ordenação lexicográfica por code units UTF-16 (RFC 8785 §3.2.3)."""
    raw = text.encode("utf-16-be")
    return tuple((raw[i] << 8) | raw[i + 1] for i in range(0, len(raw), 2))


def serialize_rfc8785_jcs(obj: Any, path: str = "$") -> bytes:
    """Serializa árvore JSON validada (sem floats e sem ints > 2^53-1) em UTF-8 JCS."""
    return _render_jcs_node(obj, path).encode("utf-8")


def _render_jcs_node(obj: Any, path: str) -> str:
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if _is_strict_int(obj):
        require_rc4(
            -JSON_SAFE_UINT_MAX <= obj <= JSON_SAFE_UINT_MAX,
            "JCS_UNSAFE_INTEGER",
            f"inteiro {obj} excede ±(2^53 - 1); uint64 deve usar string decimal em RC4",
            path,
        )
        return str(obj)
    if isinstance(obj, str):
        validate_strict_nfc(obj, path)
        return _jcs_escape_string(obj)
    if isinstance(obj, list):
        inner = ",".join(_render_jcs_node(item, f"{path}[{i}]") for i, item in enumerate(obj))
        return f"[{inner}]"
    if isinstance(obj, dict):
        items: list[tuple[tuple[int, ...], str, Any]] = []
        for k, v in obj.items():
            validate_strict_nfc(k, f"{path}.{k}")
            items.append((_utf16_code_units(k), k, v))
        items.sort(key=lambda t: t[0])
        rendered = [
            f"{_jcs_escape_string(k)}:{_render_jcs_node(v, f'{path}.{k}')}" for _, k, v in items
        ]
        return "{" + ",".join(rendered) + "}"
    raise Rc4ValidationError(
        "JCS_FORBIDDEN_TYPE", f"tipo proibido em JCS: {type(obj).__name__}", path
    )


class UsfCanon1Rc4Projector:
    """Projetor canônico `USF-CANON-1 RC4` (Proto Struct -> JCS Preimage + Digest)."""

    def __init__(self, profile: Rc4NormativeProfile) -> None:
        self.profile = profile
        self.codec = StrictProtoWireCodec(profile)

    def evaluate_condition(
        self, message_name: str, field_name: str, data: dict[str, Any], path: str
    ) -> bool:
        key = (message_name, field_name)
        if message_name == "RootPinRecord":
            origin = self.codec.resolve_enum_to_name(
                "RootPinOrigin",
                data.get("pin_origin", 0),
                f"{path}.pin_origin",
                allow_unspecified=True,
            )
            if field_name in ("mount_id", "mount_ns_id", "mount_flags"):
                return origin == "ROOT_PIN_ORIGIN_IMMUTABLE_READONLY_MOUNT"
            if field_name == "nv_index_hex":
                return origin == "ROOT_PIN_ORIGIN_TPM_NV_INDEX"
            if field_name == "fuse_profile_id":
                return origin == "ROOT_PIN_ORIGIN_HARDWARE_FUSE"
        if key == ("TrustedTimeAttestation", "previous_anchor_digest"):
            pfv = data.get("previous_floor_version", 0)
            return _is_strict_int(pfv) and pfv > 0
        if key == ("ResourceMeasurement", "missing_metrics"):
            mc = data.get("measurement_complete")
            return mc is False
        if message_name == "GraphCompletenessProof" and field_name in (
            "proven_absences",
            "unobservable_gap_ids",
        ):
            exp_ids = set(data.get("expected_entity_ids") or [])
            obs_ids = set(data.get("observed_entity_ids") or [])
            has_gaps = bool(data.get("proven_absences")) or bool(data.get("unobservable_gap_ids"))
            return exp_ids != obs_ids or has_gaps
        if message_name == "PolicyDecision" and field_name in (
            "optional_control_ids",
            "not_applicable_control_ids",
        ):
            # Em proto3 wire, repeated vazio [] não tem bit de presença; projeta-se quando não vazio
            # ou quando a lista veio explicitamente populada no envelope em memória antes do wire.
            return field_name in data and len(data.get(field_name) or []) > 0
        if key == ("RevocationRecord", "signatures"):
            return bool(data.get("signatures"))
        raise Rc4ValidationError(
            "UNKNOWN_CONDITION_PREDICATE", f"{message_name}.{field_name}", path
        )

    def project_message_to_json_obj(
        self,
        message_name: str,
        data: dict[str, Any],
        *,
        projection_mode: str = "signature",
        path: str = "$",
    ) -> dict[str, Any]:
        """Converte mensagem validada para árvore JSON determinística conforme regras de preimage RC4.

        `projection_mode`:
          - `"signature"`: inclui `EvidenceEnvelope.evidence_id`, exclui `signatures`/`crl_der`;
          - `"evidence_id"`: exclui `EvidenceEnvelope.evidence_id` e `signatures`.
        """
        require_rc4(
            projection_mode in ("signature", "evidence_id"),
            "INVALID_PROJECTION_MODE",
            projection_mode,
            path,
        )
        mspec = self.profile.messages[message_name]
        out: dict[str, Any] = {}

        for fspec in mspec.ordered_fields:
            proj = fspec.preimage_projection

            if proj == "NEVER":
                continue
            if proj == "DUAL_NEVER_ID_ALWAYS_SIG" and projection_mode == "evidence_id":
                continue

            val = data.get(fspec.name)
            present = val is not None
            if proj == "WHEN_PRESENT":
                if not present:
                    continue
            elif proj == "WHEN_CONDITION_TRUE":
                cond_true = self.evaluate_condition(message_name, fspec.name, data, path)
                if not cond_true:
                    continue
                if not present:
                    if fspec.label == "repeated":
                        out[fspec.name] = []
                        continue
                    raise Rc4ValidationError(
                        "CONDITIONAL_FIELD_MISSING",
                        f"campo condicional obrigatório ausente quando predicado é verdadeiro: {fspec.name}",
                        f"{path}.{fspec.name}",
                    )
            else:
                # ALWAYS (or DUAL in signature mode)
                if fspec.oneof is not None:
                    if not present:
                        continue
                elif fspec.label == "repeated":
                    val_list = val if present else []
                    if not isinstance(val_list, list):
                        raise Rc4ValidationError(
                            "TYPE_MISMATCH", "esperado list", f"{path}.{fspec.name}"
                        )
                    if val_list:
                        fpath = f"{path}.{fspec.name}"
                        out[fspec.name] = [
                            self._project_single_value(fspec.field_type, item, f"{fpath}[{i}]")
                            for i, item in enumerate(val_list)
                        ]
                    else:
                        out[fspec.name] = []
                    continue
                elif not present:
                    raise Rc4ValidationError(
                        "MISSING_REQUIRED_FIELD",
                        f"campo obrigatório ausente na projeção canônica: {fspec.name}",
                        f"{path}.{fspec.name}",
                    )

            fpath = f"{path}.{fspec.name}"
            if fspec.label == "repeated":
                if not isinstance(val, list):
                    raise Rc4ValidationError("TYPE_MISMATCH", "esperado list", fpath)
                out[fspec.name] = [
                    self._project_single_value(fspec.field_type, item, f"{fpath}[{i}]")
                    for i, item in enumerate(val)
                ]
            else:
                out[fspec.name] = self._project_single_value(fspec.field_type, val, fpath)

        return out

    def _project_single_value(self, field_type: str, val: Any, path: str) -> Any:
        if field_type == "string":
            validate_strict_nfc(val, path)
            return val
        if field_type == "bytes":
            require_rc4(
                isinstance(val, (bytes, bytearray)), "TYPE_MISMATCH", "esperado bytes", path
            )
            return bytes(val).hex()
        if field_type == "bool":
            require_rc4(isinstance(val, bool), "BOOL_TYPE_VIOLATION", "esperado bool", path)
            return val
        if field_type == "uint32":
            require_rc4(
                _is_strict_int(val) and 0 <= val <= UINT32_MAX,
                "UINT32_OUT_OF_RANGE",
                f"uint32 fora de faixa: {val!r}",
                path,
            )
            return val
        if field_type == "uint64":
            require_rc4(
                _is_strict_int(val) and 0 <= val <= UINT64_MAX,
                "UINT64_OUT_OF_RANGE",
                f"uint64 fora de faixa: {val!r}",
                path,
            )
            # Regra crítica RC4: string decimal base-10 sem zeros à esquerda para evitar perda > 2^53-1.
            return str(val)
        if self.profile.is_enum(field_type):
            return self.codec.resolve_enum_to_name(field_type, val, path, allow_unspecified=False)
        if self.profile.is_message(field_type):
            require_rc4(isinstance(val, dict), "TYPE_MISMATCH", "esperado dict", path)
            return self.project_message_to_json_obj(
                field_type, val, projection_mode="signature", path=path
            )
        raise Rc4ValidationError("SCHEMA_UNSUPPORTED_TYPE", field_type, path)

    def signature_preimage_bytes(self, message_name: str, data: dict[str, Any]) -> bytes:
        jcs_bytes = serialize_rfc8785_jcs(
            self.project_message_to_json_obj(message_name, data, projection_mode="signature")
        )
        return DOMAIN_SEP_SIGNATURE_PREFIX + message_name.encode("ascii") + b"\x00" + jcs_bytes

    def signature_preimage_sha256(self, message_name: str, data: dict[str, Any]) -> bytes:
        return sha256_bytes(self.signature_preimage_bytes(message_name, data))

    def derive_evidence_id(self, envelope: dict[str, Any]) -> str:
        jcs_bytes = serialize_rfc8785_jcs(
            self.project_message_to_json_obj(
                "EvidenceEnvelope", envelope, projection_mode="evidence_id"
            )
        )
        digest_hex = sha256_hex(DOMAIN_SEP_EVIDENCE_ID + jcs_bytes)
        return f"ev-{digest_hex}"

    def compute_checkpoint_digest(self, checkpoint: dict[str, Any]) -> bytes:
        jcs_bytes = serialize_rfc8785_jcs(
            self.project_message_to_json_obj(
                "KeyEpochCheckpoint", checkpoint, projection_mode="signature"
            )
        )
        return sha256_bytes(DOMAIN_SEP_CHECKPOINT + jcs_bytes)


# ---------------------------------------------------------------------------
# 3. Semantic, Cryptographic & Producer/Verifier Authority Gate Verifier
# ---------------------------------------------------------------------------


class UsfRc4SemanticGateVerifier:
    """Validador semântico fail-closed para envelopes, quórum, CRL e predicado global `ALLOW`."""

    def __init__(
        self, profile: Rc4NormativeProfile, *, allow_provisional_enums: bool = True
    ) -> None:
        self.profile = profile
        self.allow_provisional_enums = allow_provisional_enums
        self.codec = StrictProtoWireCodec(profile)
        self.projector = UsfCanon1Rc4Projector(profile)

    def validate_message(
        self,
        message_name: str,
        data: dict[str, Any],
        *,
        quorum_k: int = 1,
        path: str = "$",
    ) -> None:
        require_rc4(
            message_name in self.profile.messages,
            "UNKNOWN_MESSAGE_TYPE",
            f"mensagem desconhecida: {message_name}",
            path,
        )
        require_rc4(isinstance(data, dict), "TYPE_MISMATCH", "esperado dict", path)
        mspec = self.profile.messages[message_name]

        if not (data.keys() <= mspec.field_names):
            extra = sorted(data.keys() - mspec.field_names)
            raise Rc4ValidationError(
                "UNKNOWN_FIELD_NAME",
                f"campos extras proibidos em {message_name}: {extra}",
                path,
            )

        # 1. Oneof presence & exclusivity
        for oneof_name, member_names in mspec.oneof_members:
            active = [name for name in member_names if data.get(name) is not None]
            require_rc4(
                len(active) != 0,
                "MISSING_REQUIRED_ONEOF",
                f"oneof obrigatório {oneof_name} sem membro definido",
                path,
            )
            require_rc4(
                len(active) == 1,
                "WIRE_MULTIPLE_ONEOF_MEMBERS",
                f"oneof {oneof_name} com múltiplos membros simultâneos: {active}",
                path,
            )

        # 2. Per-field presence, cardinality, type, NFC, enum, and digest validation
        for fspec in mspec.ordered_fields:
            fname = fspec.name
            val = data.get(fname)
            present = val is not None

            if fspec.oneof is not None:
                if present:
                    self._validate_single_field_value(
                        fspec, val, quorum_k=quorum_k, path=path, field_name=fname
                    )
                continue

            if fspec.label == "repeated":
                items = val if present else []
                if not isinstance(items, list):
                    raise Rc4ValidationError("TYPE_MISMATCH", "esperado list", f"{path}.{fname}")
                fpath = f"{path}.{fname}"
                self._validate_repeated_cardinality(
                    message_name, fspec, items, data, quorum_k=quorum_k, path=fpath
                )
                for idx, item in enumerate(items):
                    self._validate_single_field_value(
                        fspec, item, quorum_k=quorum_k, path=fpath, item_index=idx
                    )
                continue

            if fspec.presence_class == "REQ":
                if not present:
                    raise Rc4ValidationError(
                        "MISSING_REQUIRED_FIELD",
                        f"campo REQ ausente: {fname}",
                        f"{path}.{fname}",
                    )
                self._validate_single_field_value(
                    fspec, val, quorum_k=quorum_k, path=path, field_name=fname
                )
            elif fspec.presence_class == "OPT":
                if present:
                    self._validate_single_field_value(
                        fspec, val, quorum_k=quorum_k, path=path, field_name=fname
                    )
            elif fspec.presence_class == "COND":
                cond_true = self.projector.evaluate_condition(message_name, fname, data, path)
                forbid_when_false = bool(
                    (fspec.condition_predicate or {}).get("forbid_when_false", False)
                )
                if cond_true:
                    if not present:
                        raise Rc4ValidationError(
                            "CONDITIONAL_FIELD_MISSING",
                            f"campo COND obrigatório ausente: {fname}",
                            f"{path}.{fname}",
                        )
                    self._validate_single_field_value(
                        fspec, val, quorum_k=quorum_k, path=path, field_name=fname
                    )
                elif forbid_when_false and present:
                    raise Rc4ValidationError(
                        "CONDITIONAL_FIELD_FORBIDDEN",
                        f"campo COND proibido quando predicado é falso: {fname}",
                        f"{path}.{fname}",
                    )

        # 3. Cross-field domain invariants within message
        self._validate_intra_message_semantics(message_name, data, path)

    def _validate_repeated_cardinality(
        self,
        message_name: str,
        fspec: FieldSpec,
        items: list[Any],
        parent_data: dict[str, Any],
        *,
        quorum_k: int,
        path: str,
    ) -> None:
        rc = fspec.repeated_cardinality or {}
        ccls = rc.get("cardinality_class")
        max_items = int(rc.get("max_items", 4096))
        require_rc4(
            len(items) <= max_items,
            "REPEATED_MAX_ITEMS_VIOLATION",
            f"lista excede max_items={max_items} (len={len(items)})",
            path,
        )

        if (message_name, fspec.name) in IDENTIFIER_SET_REPEATED_FIELDS:
            str_items = [x for x in items if isinstance(x, str)]
            require_rc4(
                len(str_items) == len(set(str_items)),
                "REPEATED_DUPLICATE_ELEMENT",
                f"elementos duplicados proibidos no conjunto {message_name}.{fspec.name}",
                path,
            )

        if ccls == "REQ_QUORUM_BOUND":
            effective_min = max(1, quorum_k)
            require_rc4(
                len(items) >= effective_min,
                "QUORUM_SIGNATURE_DEFICIT",
                f"exigido ao menos quorum_k={effective_min} assinaturas, recebido {len(items)}",
                path,
            )
        elif ccls == "REQ_NON_EMPTY":
            require_rc4(
                len(items) >= 1,
                "REPEATED_MIN_ITEMS_VIOLATION",
                f"lista REQ não pode ser vazia: {fspec.name}",
                path,
            )
        elif ccls == "COND_PREDICATE_BOUND":
            cond_true = self.projector.evaluate_condition(
                message_name, fspec.name, parent_data, path
            )
            forbid_when_false = bool(
                (fspec.condition_predicate or {}).get("forbid_when_false", False)
            )
            if cond_true:
                min_true = int(rc.get("min_items_when_true", 0))
                require_rc4(
                    len(items) >= min_true,
                    "REPEATED_MIN_ITEMS_VIOLATION",
                    f"lista COND exige min_items={min_true} quando condição ativa",
                    path,
                )
            elif forbid_when_false and len(items) > 0:
                raise Rc4ValidationError(
                    "CONDITIONAL_FIELD_FORBIDDEN",
                    f"lista COND deve ser vazia quando predicado é falso: {fspec.name}",
                    path,
                )

    @staticmethod
    def _format_field_path(
        path: str, field_name: str | None = None, item_index: int | None = None
    ) -> str:
        base = f"{path}.{field_name}" if field_name is not None else path
        return f"{base}[{item_index}]" if item_index is not None else base

    def _validate_single_field_value(
        self,
        fspec: FieldSpec,
        val: Any,
        *,
        quorum_k: int,
        path: str,
        field_name: str | None = None,
        item_index: int | None = None,
    ) -> None:
        ft = fspec.field_type
        if ft == "string":
            if (
                isinstance(val, str)
                and unicodedata.is_normalized("NFC", val)
                and len(val.strip()) > 0
            ):
                if fspec.digest_constraint == "OCI_SHA256_PREFIXED_LOWER_HEX_STRING":
                    m = OCI_SHA256_RE.match(val)
                    if m is None or m.group(1) == "0" * 64:
                        raise Rc4ValidationError(
                            "INVALID_DIGEST_FORMAT",
                            "esperado formato 'sha256:<64-hex-minúsculo-não-nulo>'",
                            self._format_field_path(path, field_name, item_index),
                        )
                return
            fpath = self._format_field_path(path, field_name, item_index)
            validate_strict_nfc(val, fpath)
            require_rc4(
                len(val.strip()) > 0,
                "EMPTY_REQUIRED_STRING_OR_BYTES",
                "string não pode ser vazia ou apenas espaços",
                fpath,
            )
            return

        if ft == "bytes":
            if isinstance(val, (bytes, bytearray)):
                if len(val) > 0:
                    if fspec.digest_constraint == "RAW_SHA256_32_BYTES_NONZERO":
                        if len(val) != 32 or val == b"\x00" * 32:
                            raise Rc4ValidationError(
                                "INVALID_DIGEST_FORMAT",
                                "digest SHA-256 em bytes deve ter exatamente 32 bytes não nulos",
                                self._format_field_path(path, field_name, item_index),
                            )
                    return
                raise Rc4ValidationError(
                    "EMPTY_REQUIRED_STRING_OR_BYTES",
                    "bytes não pode ser vazio",
                    self._format_field_path(path, field_name, item_index),
                )
            raise Rc4ValidationError(
                "TYPE_MISMATCH",
                "esperado bytes",
                self._format_field_path(path, field_name, item_index),
            )

        if ft == "bool":
            if isinstance(val, bool):
                return
            raise Rc4ValidationError(
                "BOOL_TYPE_VIOLATION",
                "esperado bool",
                self._format_field_path(path, field_name, item_index),
            )

        if ft == "uint32":
            if _is_strict_int(val) and 0 <= val <= UINT32_MAX:
                return
            raise Rc4ValidationError(
                "UINT32_OUT_OF_RANGE",
                f"uint32 inválido: {val!r}",
                self._format_field_path(path, field_name, item_index),
            )

        if ft == "uint64":
            if _is_strict_int(val) and 0 <= val <= UINT64_MAX:
                return
            raise Rc4ValidationError(
                "UINT64_OUT_OF_RANGE",
                f"uint64 inválido: {val!r}",
                self._format_field_path(path, field_name, item_index),
            )

        if self.profile.is_enum(ft):
            espec = self.profile.enums[ft]
            if isinstance(val, str):
                num = espec.name_to_number.get(val)
                if (
                    num is not None
                    and num != 0
                    and (self.allow_provisional_enums or num not in espec.provisional_numbers)
                ):
                    return
            elif _is_strict_int(val):
                if (
                    val in espec.number_to_name
                    and val != 0
                    and (self.allow_provisional_enums or val not in espec.provisional_numbers)
                ):
                    return
            self.codec.resolve_enum_to_name(
                ft,
                val,
                self._format_field_path(path, field_name, item_index),
                allow_unspecified=False,
                allow_provisional_enums=self.allow_provisional_enums,
            )
            return

        if self.profile.is_message(ft):
            self.validate_message(
                ft,
                val,
                quorum_k=quorum_k,
                path=self._format_field_path(path, field_name, item_index),
            )
            return

        raise Rc4ValidationError(
            "SCHEMA_UNSUPPORTED_TYPE",
            ft,
            self._format_field_path(path, field_name, item_index),
        )

    def _validate_intra_message_semantics(
        self, message_name: str, data: dict[str, Any], path: str
    ) -> None:
        # Generic ordering checks on timestamp intervals
        for start_k, end_k in (
            ("valid_from_ms", "valid_until_ms"),
            ("effective_from_ms", "expires_at_ms"),
            ("issued_at_ms", "expires_at_ms"),
            ("this_update_ms", "next_update_ms"),
            ("started_at_ms", "completed_at_ms"),
            ("window_start_ms", "window_end_ms"),
            ("coverage_start_ms", "coverage_end_ms"),
        ):
            if (
                start_k in data
                and end_k in data
                and data[start_k] is not None
                and data[end_k] is not None
            ):
                require_rc4(
                    data[start_k] <= data[end_k],
                    "TIME_WINDOW_INVALID",
                    f"{start_k} ({data[start_k]}) > {end_k} ({data[end_k]})",
                    path,
                )

        if message_name == "RootPinRecord":
            origin = self.codec.resolve_enum_to_name(
                "RootPinOrigin", data["pin_origin"], f"{path}.pin_origin"
            )
            if origin == "ROOT_PIN_ORIGIN_IMMUTABLE_READONLY_MOUNT":
                flags = data.get("mount_flags") or []
                require_rc4(
                    "ro" in flags,
                    "ROOT_PIN_MOUNT_NOT_READONLY",
                    "mount_flags de IMMUTABLE_READONLY_MOUNT deve conter 'ro'",
                    f"{path}.mount_flags",
                )
            elif origin == "ROOT_PIN_ORIGIN_TPM_NV_INDEX":
                nv = str(data.get("nv_index_hex", ""))
                require_rc4(
                    nv.startswith("0x") and len(nv) >= 4 and HEX_LOWER_RE.match(nv[2:]) is not None,
                    "INVALID_TPM_NV_INDEX",
                    "nv_index_hex deve ser hexadecimal minúsculo prefixado por 0x",
                    f"{path}.nv_index_hex",
                )

        elif message_name == "RevocationRecord":
            actual_sha = sha256_bytes(bytes(data["crl_der"]))
            require_rc4(
                actual_sha == bytes(data["crl_der_sha256"]),
                "CRL_DER_DIGEST_MISMATCH",
                "sha256(crl_der) diverge de crl_der_sha256",
                f"{path}.crl_der",
            )

        elif message_name == "ThreatProfile":
            n = int(data["witness_n"])
            f = int(data["witness_f"])
            k = int(data["quorum_k"])
            require_rc4(
                n >= 1 and k >= 1 and k <= n and n >= (2 * f + 1) and k > f,
                "INVALID_QUORUM_PARAMETERS",
                f"parâmetros BFT/quórum inválidos: n={n}, f={f}, k={k}",
                path,
            )
            mand = set(data["mandatory_control_ids"])
            na = set(data.get("explicitly_not_applicable_controls") or [])
            require_rc4(
                mand.isdisjoint(na),
                "POLICY_CONTROL_SETS_OVERLAP",
                "mandatory_control_ids e explicitly_not_applicable_controls se interceptam",
                path,
            )

        elif message_name == "PolicyDecision":
            m_list = list(data["mandatory_control_ids"])
            o_list = list(data.get("optional_control_ids") or [])
            n_list = list(data.get("not_applicable_control_ids") or [])
            require_rc4(
                len(m_list) == len(set(m_list))
                and len(o_list) == len(set(o_list))
                and len(n_list) == len(set(n_list)),
                "DUPLICATE_CONTROL_IDS",
                "listas de controles em PolicyDecision não podem conter duplicatas",
                path,
            )
            m_set, o_set, n_set = set(m_list), set(o_list), set(n_list)
            require_rc4(
                m_set.isdisjoint(o_set) and m_set.isdisjoint(n_set) and o_set.isdisjoint(n_set),
                "POLICY_CONTROL_SETS_OVERLAP",
                "conjuntos M, O e N em PolicyDecision devem ser disjuntos dois a dois",
                path,
            )

        elif message_name == "EvidenceEnvelope":
            expected_id = self.projector.derive_evidence_id(data)
            require_rc4(
                data["evidence_id"] == expected_id,
                "EVIDENCE_ID_DERIVATION_MISMATCH",
                f"evidence_id={data['evidence_id']!r} != derivado={expected_id!r}",
                f"{path}.evidence_id",
            )
            actual_payload_sha = sha256_bytes(bytes(data["payload"]))
            require_rc4(
                actual_payload_sha == bytes(data["payload_digest"]),
                "PAYLOAD_DIGEST_MISMATCH",
                "sha256(payload) diverge de payload_digest",
                f"{path}.payload_digest",
            )

        elif message_name == "TrustedTimeAttestation":
            pfv = int(data["previous_floor_version"])
            nfv = int(data["new_floor_version"])
            require_rc4(
                nfv > pfv if pfv > 0 else nfv >= 1,
                "FLOOR_MONOTONICITY_VIOLATION",
                f"new_floor_version ({nfv}) deve avançar sobre previous_floor_version ({pfv})",
                path,
            )

        elif message_name == "TPMQuoteEvidence":
            indices = list(data["pcr_indices"])
            values = list(data["selected_pcr_values"])
            require_rc4(
                len(indices) == len(values),
                "PCR_SELECTION_MISMATCH",
                f"len(pcr_indices)={len(indices)} != len(selected_pcr_values)={len(values)}",
                path,
            )
            require_rc4(
                all(0 <= idx <= 31 for idx in indices) and indices == sorted(set(indices)),
                "PCR_SELECTION_MISMATCH",
                "pcr_indices deve ser estritamente crescente sem duplicatas em 0..31",
                f"{path}.pcr_indices",
            )

        elif message_name == "GraphCompletenessProof":
            node_ids = [str(n["node_id"]) for n in data["nodes"]]
            require_rc4(
                len(node_ids) == len(set(node_ids)),
                "GRAPH_DUPLICATE_NODE_ID",
                "node_id duplicado em GraphCompletenessProof.nodes",
                f"{path}.nodes",
            )
            node_set = set(node_ids)
            edge_ids: set[str] = set()
            for e_idx, edge in enumerate(data.get("edges") or []):
                eid = str(edge["edge_id"])
                require_rc4(
                    eid not in edge_ids,
                    "GRAPH_DUPLICATE_EDGE_ID",
                    f"edge_id duplicado: {eid}",
                    f"{path}.edges[{e_idx}]",
                )
                edge_ids.add(eid)
                require_rc4(
                    edge["source_node_id"] in node_set and edge["target_node_id"] in node_set,
                    "GRAPH_DANGLING_EDGE_ENDPOINT",
                    f"aresta {eid} referencia nó inexistente em nodes",
                    f"{path}.edges[{e_idx}]",
                )
            exp_ids = set(data["expected_entity_ids"])
            obs_ids = set(data["observed_entity_ids"])
            missing = exp_ids - obs_ids
            proven_ids = {rec["entity_id"] for rec in (data.get("proven_absences") or [])}
            gap_ids = set(data.get("unobservable_gap_ids") or [])
            require_rc4(
                missing.issubset(proven_ids | gap_ids),
                "GRAPH_MISSING_ENTITIES_UNACCOUNTED",
                f"entidades ausentes sem ProvenAbsenceRecord nem gap declarado: {sorted(missing - (proven_ids | gap_ids))}",
                path,
            )

        elif message_name == "GateDecisionVerifierAttestation":
            self._validate_gate_attestation_consistency(data, path)

    def _validate_gate_attestation_consistency(self, att: dict[str, Any], path: str) -> None:
        agg = self.codec.resolve_enum_to_name(
            "AggregateGateDecision",
            att["aggregate_gate_decision"],
            f"{path}.aggregate_gate_decision",
        )
        verdict = self.codec.resolve_enum_to_name(
            "EvaluationVerdict", att["evaluation_verdict"], f"{path}.evaluation_verdict"
        )
        impl = self.codec.resolve_enum_to_name(
            "ImplementationStatus", att["implementation_status"], f"{path}.implementation_status"
        )
        allowed = bool(att["effectful_execution_allowed"])
        trust_ok = bool(att["trust_valid"])
        ev_ok = bool(att["evidence_valid"])
        t_now = int(att["trusted_time_ms"])
        require_rc4(
            int(att["issued_at_ms"]) <= t_now <= int(att["expires_at_ms"]),
            "TIME_WINDOW_INVALID",
            "trusted_time_ms fora da janela [issued_at_ms, expires_at_ms]",
            path,
        )

        all_subcontrols_satisfied = True
        for idx, sc in enumerate(att["subcontrols"]):
            sc_path = f"{path}.subcontrols[{idx}]"
            sc_v = self.codec.resolve_enum_to_name(
                "EvaluationVerdict", sc["evaluation_verdict"], f"{sc_path}.evaluation_verdict"
            )
            sc_eff = self.codec.resolve_enum_to_name(
                "SubcontrolEffect", sc["subcontrol_effect"], f"{sc_path}.subcontrol_effect"
            )
            if sc_eff == "SUBCONTROL_EFFECT_NOT_APPLICABLE_AUTHORIZED":
                if sc_v != "EVALUATION_VERDICT_NOT_APPLICABLE":
                    all_subcontrols_satisfied = False
                continue
            if sc_v != "EVALUATION_VERDICT_PASS" or sc_eff != "SUBCONTROL_EFFECT_SATISFIED":
                all_subcontrols_satisfied = False
                continue
            matched_terminal = False
            for state_field, req_terminal in TERMINAL_VERIFIED_DOMAIN_STATES.items():
                if sc.get(state_field) is not None:
                    enum_type = (
                        self.profile.messages["SubcontrolResultVerifierAttestation"]
                        .fields_by_name[state_field]
                        .field_type
                    )
                    resolved = self.codec.resolve_enum_to_name(
                        enum_type, sc[state_field], f"{sc_path}.{state_field}"
                    )
                    matched_terminal = resolved == req_terminal
                    break
            if not matched_terminal:
                all_subcontrols_satisfied = False

        can_allow = (
            trust_ok
            and ev_ok
            and agg == "AGGREGATE_GATE_DECISION_ALLOW"
            and verdict == "EVALUATION_VERDICT_PASS"
            and impl == "IMPLEMENTATION_STATUS_VERIFIED"
            and all_subcontrols_satisfied
        )
        if allowed and not can_allow:
            raise Rc4ValidationError(
                "GATE_PREDICATE_VIOLATION",
                "effectful_execution_allowed=True viola o predicado global fail-closed ALLOW",
                path,
            )
        if agg == "AGGREGATE_GATE_DECISION_ALLOW" and not can_allow:
            raise Rc4ValidationError(
                "GATE_PREDICATE_VIOLATION",
                "AGGREGATE_GATE_DECISION_ALLOW emitido sem todas as pré-condições satisfeitas",
                path,
            )

    # -----------------------------------------------------------------------
    # Cross-Message & Cryptographic Signature / Authority Verification
    # -----------------------------------------------------------------------

    def verify_execution_manifest_and_observation_binding(
        self, manifest: dict[str, Any], observation: dict[str, Any]
    ) -> None:
        """Verifica vínculo cruzado `ExecutionManifest` <-> `ExecutionObservation` (`RC4-FIND-01`)."""
        self.validate_message("ExecutionManifest", manifest, path="$.manifest")
        self.validate_message("ExecutionObservation", observation, path="$.observation")

        require_rc4(
            manifest["execution_id"] == observation["execution_id"],
            "EXECUTION_ID_MISMATCH",
            "execution_id diverge entre ExecutionManifest e ExecutionObservation",
        )
        require_rc4(
            manifest["boot_id"] == observation["boot_id"],
            "BOOT_ID_MISMATCH",
            "boot_id diverge entre ExecutionManifest e ExecutionObservation",
        )
        require_rc4(
            bytes(manifest["artifact_digest"]) == bytes(observation["artifact_digest"]),
            "ARTIFACT_DIGEST_MISMATCH",
            "artifact_digest diverge entre ExecutionManifest e ExecutionObservation",
        )
        m = OCI_SHA256_RE.match(manifest["runtime_image_digest"])
        require_rc4(
            m is not None,
            "INVALID_DIGEST_FORMAT",
            "ExecutionManifest.runtime_image_digest inválido",
            "$.manifest.runtime_image_digest",
        )
        manifest_img_bytes = bytes.fromhex(m.group(1))  # type: ignore[union-attr]
        require_rc4(
            manifest_img_bytes == bytes(observation["runtime_image_digest"]),
            "RUNTIME_IMAGE_DIGEST_MISMATCH",
            "ExecutionManifest.runtime_image_digest (string OCI) diverge de "
            "ExecutionObservation.runtime_image_digest (bytes 32B)",
        )

    def verify_checkpoint_freshness_binding(
        self, checkpoint: dict[str, Any], receipt: dict[str, Any]
    ) -> None:
        """Verifica autenticação indireta de `KeyEpochCheckpoint` via `EpochViewFreshnessReceipt`."""
        self.validate_message("KeyEpochCheckpoint", checkpoint, path="$.checkpoint")
        self.validate_message("EpochViewFreshnessReceipt", receipt, path="$.receipt")
        require_rc4(
            checkpoint["authority_id"] == receipt["authority_id"]
            and int(checkpoint["latest_finalized_epoch"]) == int(receipt["epoch"])
            and int(checkpoint["latest_epoch_sequence"]) == int(receipt["latest_sequence"]),
            "CHECKPOINT_METADATA_MISMATCH",
            "metadados de epoch/sequência divergem entre KeyEpochCheckpoint e Receipt",
        )
        expected_digest = self.projector.compute_checkpoint_digest(checkpoint)
        require_rc4(
            expected_digest == bytes(receipt["checkpoint_digest"]),
            "CHECKPOINT_DIGEST_MISMATCH",
            "digest canônico de KeyEpochCheckpoint diverge de receipt.checkpoint_digest",
        )

    def verify_envelope_signatures(
        self,
        message_name: str,
        data: dict[str, Any],
        trust_store: dict[str, Any],
        *,
        required_role: str,
        trusted_time_ms: int,
        quorum_k: int = 1,
        allow_test_corpus_keys: bool = False,
        signature_field: str = "signatures",
    ) -> list[str]:
        """Verifica assinaturas Ed25519 contra `TrustStoreBundle`, ignorando `Signature.declared_role`."""
        self.validate_message("TrustStoreBundle", trust_store, path="$.trust_store")
        self.validate_message(message_name, data, quorum_k=quorum_k, path=f"$.{message_name}")

        require_rc4(
            int(trust_store["issued_at_ms"])
            <= trusted_time_ms
            <= int(trust_store["expires_at_ms"]),
            "TRUST_STORE_EXPIRED",
            "trusted_time_ms fora da validade do TrustStoreBundle",
        )

        revoked_keys: set[str] = set()
        for rev in trust_store.get("revocation_records") or []:
            revoked_keys.update(rev.get("revoked_key_ids") or [])

        auth_index: dict[tuple[str, str], dict[str, Any]] = {}
        for auth in trust_store["authorities"]:
            auth_index[(auth["authority_id"], auth["key_id"])] = auth

        preimage = self.projector.signature_preimage_bytes(message_name, data)
        sigs = data.get(signature_field) or []
        require_rc4(
            len(sigs) >= max(1, quorum_k),
            "QUORUM_SIGNATURE_DEFICIT",
            f"assinaturas insuficientes em {message_name}.{signature_field}",
        )

        verified_principals: list[str] = []
        seen_principals: set[str] = set()

        for idx, sig in enumerate(sigs):
            spath = f"$.{message_name}.{signature_field}[{idx}]"
            require_rc4(
                sig["algorithm"] == "Ed25519",
                "UNSUPPORTED_SIGNATURE_ALGORITHM",
                f"algoritmo não suportado no validador RC4: {sig['algorithm']!r}",
                spath,
            )
            lookup = (sig["authority_id"], sig["key_id"])
            require_rc4(
                lookup in auth_index,
                "UNKNOWN_AUTHORITY_OR_KEY",
                f"autoridade/chave não registrada no TrustStoreBundle: {lookup}",
                spath,
            )
            auth = auth_index[lookup]
            require_rc4(
                sig["key_id"] not in revoked_keys,
                "REVOKED_OR_TEST_CORPUS_KEY",
                f"chave revogada por RevocationRecord: {sig['key_id']}",
                spath,
            )
            if not allow_test_corpus_keys:
                require_rc4(
                    auth["is_test_corpus_key"] is False,
                    "REVOKED_OR_TEST_CORPUS_KEY",
                    f"chave marcada is_test_corpus_key=True proibida fora de corpus de teste: {sig['key_id']}",
                    spath,
                )
            require_rc4(
                int(auth["valid_from_ms"]) <= trusted_time_ms <= int(auth["valid_until_ms"]),
                "AUTHORITY_KEY_EXPIRED",
                f"chave {sig['key_id']} fora da janela de validade",
                spath,
            )
            # Fronteira I-01 / GAP-08: `sig["declared_role"]` é deliberadamente IGNORADO;
            # somente `auth["allowed_roles"]` no TrustStoreBundle concede papel autoritativo.
            require_rc4(
                required_role in auth["allowed_roles"],
                "UNAUTHORIZED_AUTHORITY_ROLE",
                f"autoridade {auth['authority_id']} não possui papel {required_role!r} "
                f"(allowed_roles={auth['allowed_roles']})",
                spath,
            )
            pub_bytes = bytes(auth["public_key"])
            require_rc4(
                sha256_bytes(pub_bytes) == bytes(auth["fingerprint_sha256"]),
                "AUTHORITY_FINGERPRINT_MISMATCH",
                "fingerprint_sha256 diverge de sha256(public_key)",
                spath,
            )
            try:
                pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
                pub.verify(bytes(sig["signature"]), preimage)
            except (ValueError, InvalidSignature) as exc:
                raise Rc4ValidationError(
                    "SIGNATURE_VERIFICATION_FAILED",
                    f"assinatura Ed25519 inválida para {lookup}",
                    spath,
                ) from exc

            principal_id = str(auth["principal_id"])
            require_rc4(
                principal_id not in seen_principals,
                "DUPLICATE_SIGNER_PRINCIPAL",
                f"mesmo principal_id assinou múltiplas vezes no quórum: {principal_id}",
                spath,
            )
            seen_principals.add(principal_id)
            verified_principals.append(principal_id)

        require_rc4(
            len(verified_principals) >= max(1, quorum_k),
            "QUORUM_SIGNATURE_DEFICIT",
            f"principals distintos verificados ({len(verified_principals)}) < quorum_k ({quorum_k})",
        )
        return verified_principals

    def evaluate_authoritative_gate(
        self,
        gate_input: dict[str, Any],
        policy_decision: dict[str, Any],
        verified_subcontrols: list[dict[str, Any]],
        *,
        trust_valid: bool,
        evidence_valid: bool,
        trusted_time_ms: int,
    ) -> dict[str, str | bool]:
        """Calcula decisão autoritativa ignorando 100% dos campos `declared_*` do produtor (`I-01/GAP-08`)."""
        self.validate_message("GateDecisionInput", gate_input, path="$.gate_input")
        self.validate_message("PolicyDecision", policy_decision, path="$.policy_decision")

        # Ignora explicitamente:
        # - gate_input.get("declared_gate_decision")
        # - subcontrol_evidences[*].get("declared_evaluation_verdict")
        pol_verdict = self.codec.resolve_enum_to_name(
            "PolicyVerdict", policy_decision["verdict"], "$.policy_decision.verdict"
        )
        time_ok = (
            int(policy_decision["issued_at_ms"])
            <= trusted_time_ms
            <= int(policy_decision["expires_at_ms"])
        )
        if not trust_valid or not evidence_valid or not time_ok:
            return {
                "aggregate_gate_decision": "AGGREGATE_GATE_DECISION_DENY",
                "evaluation_verdict": "EVALUATION_VERDICT_FAIL",
                "effectful_execution_allowed": False,
                "reason_code": "TRUST_EVIDENCE_OR_TIME_INVALID",
            }
        if pol_verdict == "POLICY_VERDICT_DENY":
            return {
                "aggregate_gate_decision": "AGGREGATE_GATE_DECISION_DENY",
                "evaluation_verdict": "EVALUATION_VERDICT_FAIL",
                "effectful_execution_allowed": False,
                "reason_code": "POLICY_VERDICT_DENY",
            }
        if pol_verdict == "POLICY_VERDICT_DEFER":
            return {
                "aggregate_gate_decision": "AGGREGATE_GATE_DECISION_DEFER",
                "evaluation_verdict": "EVALUATION_VERDICT_INCONCLUSIVE",
                "effectful_execution_allowed": False,
                "reason_code": "POLICY_VERDICT_DEFER",
            }

        by_control: dict[str, dict[str, Any]] = {}
        for idx, sc in enumerate(verified_subcontrols):
            self.validate_message(
                "SubcontrolResultVerifierAttestation", sc, path=f"$.verified_subcontrols[{idx}]"
            )
            cid = str(sc["control_id"])
            require_rc4(
                cid not in by_control,
                "DUPLICATE_SUBCONTROL_ATTESTATION",
                f"subcontrole duplicado: {cid}",
            )
            by_control[cid] = sc

        mandatory_ids = list(policy_decision["mandatory_control_ids"])
        for cid in mandatory_ids:
            if cid not in by_control:
                return {
                    "aggregate_gate_decision": "AGGREGATE_GATE_DECISION_DENY",
                    "evaluation_verdict": "EVALUATION_VERDICT_FAIL",
                    "effectful_execution_allowed": False,
                    "reason_code": f"MISSING_MANDATORY_SUBCONTROL:{cid}",
                }
            sc = by_control[cid]
            sc_v = self.codec.resolve_enum_to_name(
                "EvaluationVerdict", sc["evaluation_verdict"], f"$.subcontrol[{cid}]"
            )
            sc_eff = self.codec.resolve_enum_to_name(
                "SubcontrolEffect", sc["subcontrol_effect"], f"$.subcontrol[{cid}]"
            )
            if sc_v != "EVALUATION_VERDICT_PASS" or sc_eff != "SUBCONTROL_EFFECT_SATISFIED":
                return {
                    "aggregate_gate_decision": "AGGREGATE_GATE_DECISION_DENY",
                    "evaluation_verdict": "EVALUATION_VERDICT_FAIL",
                    "effectful_execution_allowed": False,
                    "reason_code": f"SUBCONTROL_NOT_SATISFIED:{cid}",
                }
            terminal_ok = False
            for sfield, expected_state in TERMINAL_VERIFIED_DOMAIN_STATES.items():
                if sc.get(sfield) is not None:
                    etype = (
                        self.profile.messages["SubcontrolResultVerifierAttestation"]
                        .fields_by_name[sfield]
                        .field_type
                    )
                    terminal_ok = (
                        self.codec.resolve_enum_to_name(etype, sc[sfield], f"$.subcontrol[{cid}]")
                        == expected_state
                    )
                    break
            if not terminal_ok:
                return {
                    "aggregate_gate_decision": "AGGREGATE_GATE_DECISION_DENY",
                    "evaluation_verdict": "EVALUATION_VERDICT_FAIL",
                    "effectful_execution_allowed": False,
                    "reason_code": f"SUBCONTROL_NON_TERMINAL_DOMAIN_STATE:{cid}",
                }

        return {
            "aggregate_gate_decision": "AGGREGATE_GATE_DECISION_ALLOW",
            "evaluation_verdict": "EVALUATION_VERDICT_PASS",
            "effectful_execution_allowed": True,
            "reason_code": "ALL_MANDATORY_SUBCONTROLS_VERIFIED",
        }

    def verify_graph_dag_acyclicity(
        self, proof: dict[str, Any], *, acyclic_relations: set[str] | None = None
    ) -> list[str]:
        """Verifica aciclicidade DAG determinística (ordenação topológica de Kahn) em `GraphCompletenessProof`."""
        self.validate_message("GraphCompletenessProof", proof, path="$.graph_proof")
        node_ids = sorted(str(n["node_id"]) for n in proof["nodes"])
        adj: dict[str, list[str]] = {nid: [] for nid in node_ids}
        indeg: dict[str, int] = {nid: 0 for nid in node_ids}
        for edge in proof.get("edges") or []:
            rel = str(edge["relation"])
            if acyclic_relations is not None and rel not in acyclic_relations:
                continue
            src = str(edge["source_node_id"])
            dst = str(edge["target_node_id"])
            require_rc4(
                src != dst,
                "GRAPH_CYCLE_DETECTED",
                f"auto-laço detectado no nó {src}",
                "$.graph_proof.edges",
            )
            adj[src].append(dst)
            indeg[dst] += 1

        ready = [nid for nid, deg in indeg.items() if deg == 0]
        heapq.heapify(ready)
        topo_order: list[str] = []
        while ready:
            cur = heapq.heappop(ready)
            topo_order.append(cur)
            for nxt in adj[cur]:
                indeg[nxt] -= 1
                if indeg[nxt] == 0:
                    heapq.heappush(ready, nxt)

        require_rc4(
            len(topo_order) == len(node_ids),
            "GRAPH_CYCLE_DETECTED",
            "ciclo direcionado detectado em GraphCompletenessProof",
            "$.graph_proof.edges",
        )
        return topo_order

    def evaluate_luks_attestation(
        self,
        attestation: dict[str, Any],
        *,
        required_subcontrols: set[str],
        verified_evidence_ids: set[str],
        authorized_alternative_unlock_paths: set[str] | None = None,
    ) -> str:
        """Agrega `LUKSAttestation` ignorando `declared_evaluation_verdict` e `declared_detail_code`."""
        self.validate_message("LUKSAttestation", attestation, path="$.luks_attestation")
        allowed_alt = authorized_alternative_unlock_paths or set()
        actual_alt = set(attestation.get("alternative_unlock_paths") or [])
        if not actual_alt.issubset(allowed_alt):
            return "LUKS_SUBCONTROL_STATE_FAILED"

        claims_by_id: dict[str, dict[str, Any]] = {}
        for claim in attestation["subcontrol_claims"]:
            cid = str(claim["control_id"])
            require_rc4(
                cid not in claims_by_id,
                "DUPLICATE_LUKS_SUBCONTROL_CLAIM",
                f"control_id duplicado em LUKSAttestation: {cid}",
                "$.luks_attestation.subcontrol_claims",
            )
            claims_by_id[cid] = claim

        for req_id in sorted(required_subcontrols):
            if req_id not in claims_by_id:
                return "LUKS_SUBCONTROL_STATE_INCONCLUSIVE"
            claim = claims_by_id[req_id]
            # Ignora `claim.get("declared_evaluation_verdict")` e `declared_detail_code` (I-01/GAP-08).
            ev_ids = {str(ev["evidence_id"]) for ev in claim["evidence"]}
            if not ev_ids.issubset(verified_evidence_ids):
                return "LUKS_SUBCONTROL_STATE_FAILED"

        return "LUKS_SUBCONTROL_STATE_VERIFIED"


class NonceLedgerGuard:
    """Máquina de estados fail-closed para uso único de nonce, quarentena e recuperação."""

    def __init__(self, verifier: UsfRc4SemanticGateVerifier) -> None:
        self.verifier = verifier
        self._records: dict[tuple[str, bytes], dict[str, Any]] = {}

    def record_transaction(self, tx: dict[str, Any]) -> str:
        self.verifier.validate_message("NonceTransactionRecord", tx, path="$.nonce_tx")
        key = (str(tx["domain_id"]), bytes(tx["nonce"]))
        nstate = self.verifier.codec.resolve_enum_to_name(
            "NonceTransactionState", tx["nonce_state"], "$.nonce_tx.nonce_state"
        )
        estate = self.verifier.codec.resolve_enum_to_name(
            "EffectState", tx["effect_state"], "$.nonce_tx.effect_state"
        )

        if estate == "EFFECT_STATE_UNKNOWN_QUARANTINED":
            require_rc4(
                nstate
                in (
                    "NONCE_TRANSACTION_STATE_EFFECT_UNKNOWN_QUARANTINED",
                    "NONCE_TRANSACTION_STATE_RECOVERY_REQUIRED",
                ),
                "NONCE_QUARANTINE_STATE_MISMATCH",
                "EFFECT_STATE_UNKNOWN_QUARANTINED exige estado de quarentena/recuperação no nonce",
                "$.nonce_tx",
            )

        if key in self._records:
            prev = self._records[key]
            # Só permite repetição idempotente exata da mesma operação e idempotency_key;
            # qualquer reuso com outra operation_id ou digest divergente é REPLAY/CONFLICT!
            require_rc4(
                prev["operation_id"] == tx["operation_id"]
                and prev["idempotency_key"] == tx["idempotency_key"]
                and bytes(prev["new_digest"]) == bytes(tx["new_digest"]),
                "NONCE_REPLAY_CONFLICT",
                f"reuso não idempotente de nonce detectado no domínio {key[0]}",
                "$.nonce_tx.nonce",
            )
            require_rc4(
                prev["nonce_state_resolved"]
                != "NONCE_TRANSACTION_STATE_EFFECT_UNKNOWN_QUARANTINED",
                "NONCE_QUARANTINED_REQUIRES_RECOVERY",
                "nonce em quarentena exige NonceRecoveryRecord antes de nova confirmação",
                "$.nonce_tx",
            )

        stored = dict(tx)
        stored["nonce_state_resolved"] = nstate
        stored["effect_state_resolved"] = estate
        self._records[key] = stored
        return nstate

    def apply_recovery(self, recovery: dict[str, Any]) -> str:
        self.verifier.validate_message("NonceRecoveryRecord", recovery, path="$.nonce_recovery")
        key = (str(recovery["domain_id"]), bytes(recovery["nonce"]))
        require_rc4(
            key in self._records,
            "NONCE_RECOVERY_UNKNOWN_TARGET",
            "NonceRecoveryRecord referencia nonce inexistente",
            "$.nonce_recovery",
        )
        prev = self._records[key]
        require_rc4(
            prev["operation_id"] == recovery["operation_id"],
            "NONCE_RECOVERY_OPERATION_MISMATCH",
            "operation_id do NonceRecoveryRecord diverge da transação em quarentena",
            "$.nonce_recovery",
        )
        rec_nstate = self.verifier.codec.resolve_enum_to_name(
            "NonceTransactionState",
            recovery["recovered_nonce_state"],
            "$.nonce_recovery.recovered_nonce_state",
        )
        rec_estate = self.verifier.codec.resolve_enum_to_name(
            "EffectState",
            recovery["reconciled_effect_state"],
            "$.nonce_recovery.reconciled_effect_state",
        )
        require_rc4(
            rec_estate != "EFFECT_STATE_UNKNOWN_QUARANTINED"
            and rec_nstate
            in (
                "NONCE_TRANSACTION_STATE_COMMIT_CONFIRMED",
                "NONCE_TRANSACTION_STATE_INITIAL",
            ),
            "NONCE_RECOVERY_INCOMPLETE",
            "recuperação não resolveu o estado incerto do efeito",
            "$.nonce_recovery",
        )
        prev["nonce_state_resolved"] = rec_nstate
        prev["effect_state_resolved"] = rec_estate
        return rec_nstate


# ---------------------------------------------------------------------------
# 4. Schema & `protoc` FileDescriptorSet Cross-Toolchain Verification
# ---------------------------------------------------------------------------


def verify_schema_and_protoc_parity(schema_dir: Path | None = None) -> dict[str, Any]:
    """Verifica SHA-256 do baseline reconstruído e paridade de descritores via `protoc`."""
    base = schema_dir or default_rc4_schema_dir()
    recon_path = base / "usf_canon_v1_rc4_reconstructed.proto"
    cand_path = base / "usf_canon_v1_rc4_candidate_v02.proto"
    profile = load_rc4_normative_profile(base)

    recon_bytes = recon_path.read_bytes()
    recon_sha = sha256_hex(recon_bytes)
    require_rc4(
        recon_sha == EXPECTED_RECONSTRUCTED_PROTO_SHA256,
        "BASELINE_SHA256_MISMATCH",
        f"usf_canon_v1_rc4_reconstructed.proto adulterado: {recon_sha}",
    )
    cand_sha = sha256_hex(cand_path.read_bytes())

    require_rc4(len(profile.enums) == 19, "ENUM_COUNT_MISMATCH", f"enums={len(profile.enums)}")
    require_rc4(
        len(profile.messages) == 40, "MESSAGE_COUNT_MISMATCH", f"msgs={len(profile.messages)}"
    )
    total_fields = sum(len(m.fields_by_number) for m in profile.messages.values())
    require_rc4(total_fields == 519, "FIELD_COUNT_MISMATCH", f"fields={total_fields}")

    protoc_bin = shutil.which("protoc")
    report: dict[str, Any] = {
        "reconstructed_sha256": recon_sha,
        "candidate_v02_sha256": cand_sha,
        "reported_unrecovered_source_sha256": REPORTED_UNRECOVERED_SOURCE_SHA256,
        "enums": 19,
        "messages": 40,
        "fields": 519,
        "protoc_available": protoc_bin is not None,
        "protoc_version": None,
        "descriptor_wire_parity_verified": False,
    }

    if protoc_bin is not None:
        ver_cp = subprocess.run(
            [protoc_bin, "--version"], check=True, capture_output=True, text=True
        )
        report["protoc_version"] = ver_cp.stdout.strip()

        from google.protobuf import descriptor_pb2

        with tempfile.TemporaryDirectory() as tmp:
            recon_desc_p = Path(tmp) / "recon.desc.pb"
            cand_desc_p = Path(tmp) / "cand.desc.pb"
            subprocess.run(
                [
                    protoc_bin,
                    f"--proto_path={base}",
                    f"--descriptor_set_out={recon_desc_p}",
                    str(recon_path),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            subprocess.run(
                [
                    protoc_bin,
                    f"--proto_path={base}",
                    f"--descriptor_set_out={cand_desc_p}",
                    str(cand_path),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            fds_r = descriptor_pb2.FileDescriptorSet()
            fds_r.ParseFromString(recon_desc_p.read_bytes())
            fds_c = descriptor_pb2.FileDescriptorSet()
            fds_c.ParseFromString(cand_desc_p.read_bytes())

            fd_r = fds_r.file[0]
            fd_c = fds_c.file[0]
            require_rc4(
                fd_r.package == "usf.canon.v1" and fd_c.package == "usf.canon.v1",
                "DESCRIPTOR_PACKAGE_MISMATCH",
                "package divergente no FileDescriptorProto",
            )
            require_rc4(
                len(fd_r.message_type) == 40 and len(fd_c.message_type) == 40,
                "DESCRIPTOR_MSG_COUNT_MISMATCH",
                "contagem de mensagens divergente no FileDescriptorProto",
            )
            require_rc4(
                len(fd_r.enum_type) == 19 and len(fd_c.enum_type) == 19,
                "DESCRIPTOR_ENUM_COUNT_MISMATCH",
                "contagem de enums divergente no FileDescriptorProto",
            )

            # Verify 100% wire compatibility of every message & field
            for mr, mc in zip(fd_r.message_type, fd_c.message_type, strict=True):
                require_rc4(mr.name == mc.name, "DESCRIPTOR_MSG_ORDER", f"{mr.name} != {mc.name}")
                require_rc4(
                    len(mr.field) == len(mc.field),
                    "DESCRIPTOR_FIELD_COUNT",
                    f"{mr.name}: {len(mr.field)} != {len(mc.field)}",
                )
                for fr, fc in zip(mr.field, mc.field, strict=True):
                    require_rc4(
                        (
                            fr.number,
                            fr.name,
                            fr.type,
                            fr.type_name,
                            fr.label,
                            fr.proto3_optional,
                        )
                        == (
                            fc.number,
                            fc.name,
                            fc.type,
                            fc.type_name,
                            fc.label,
                            fc.proto3_optional,
                        ),
                        "DESCRIPTOR_FIELD_PARITY_MISMATCH",
                        f"divergência de descritor em {mr.name}.{fr.name}",
                    )

            # Verify all baseline enum values & numbers are preserved identically in candidate v0.2
            for er, ec in zip(fd_r.enum_type, fd_c.enum_type, strict=True):
                require_rc4(er.name == ec.name, "DESCRIPTOR_ENUM_ORDER", f"{er.name} != {ec.name}")
                ec_map = {v.name: v.number for v in ec.value}
                for vr in er.value:
                    require_rc4(
                        ec_map.get(vr.name) == vr.number,
                        "DESCRIPTOR_ENUM_NUMBER_SHIFTED",
                        f"valor base alterado em {er.name}.{vr.name}",
                    )

            report["descriptor_wire_parity_verified"] = True

    return report


def reconcile_against_authoritative_proto(
    candidate_authoritative_proto: Path,
    schema_dir: Path | None = None,
) -> dict[str, Any]:
    """Reconcilia um arquivo `.proto` candidato à fonte original (`127ed848...`) contra o baseline."""
    base = schema_dir or default_rc4_schema_dir()
    recon_path = base / "usf_canon_v1_rc4_reconstructed.proto"
    target_bytes = candidate_authoritative_proto.read_bytes()
    target_sha = sha256_hex(target_bytes)

    result: dict[str, Any] = {
        "evaluated_proto_sha256": target_sha,
        "reported_original_rc4_sha256": REPORTED_UNRECOVERED_SOURCE_SHA256,
        "exact_original_sha256_match": target_sha == REPORTED_UNRECOVERED_SOURCE_SHA256,
        "protoc_compiled": False,
        "wire_compatible_with_reconstructed": False,
        "enum_diffs": [],
        "message_diffs": [],
    }

    protoc_bin = shutil.which("protoc")
    require_rc4(
        protoc_bin is not None,
        "PROTOC_UNAVAILABLE",
        "protoc é obrigatório para reconciliação estrutural de FileDescriptorProto",
    )
    from google.protobuf import descriptor_pb2

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        r_copy = tmp_dir / "reconstructed.proto"
        t_copy = tmp_dir / "target.proto"
        r_copy.write_bytes(recon_path.read_bytes())
        t_copy.write_bytes(target_bytes)
        r_desc = tmp_dir / "r.pb"
        t_desc = tmp_dir / "t.pb"
        subprocess.run(
            [protoc_bin, f"--proto_path={tmp_dir}", f"--descriptor_set_out={r_desc}", str(r_copy)],  # type: ignore[list-item]
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            [protoc_bin, f"--proto_path={tmp_dir}", f"--descriptor_set_out={t_desc}", str(t_copy)],  # type: ignore[list-item]
            check=True,
            capture_output=True,
            text=True,
        )
        result["protoc_compiled"] = True
        fds_r = descriptor_pb2.FileDescriptorSet()
        fds_r.ParseFromString(r_desc.read_bytes())
        fds_t = descriptor_pb2.FileDescriptorSet()
        fds_t.ParseFromString(t_desc.read_bytes())

    fd_r = fds_r.file[0]
    fd_t = fds_t.file[0]
    enum_r = {e.name: {v.number: v.name for v in e.value} for e in fd_r.enum_type}
    enum_t = {e.name: {v.number: v.name for v in e.value} for e in fd_t.enum_type}

    for ename in sorted(set(enum_r) | set(enum_t)):
        if ename not in enum_r or ename not in enum_t:
            result["enum_diffs"].append({"enum": ename, "issue": "MISSING_IN_ONE_SIDE"})
            continue
        vr, vt = enum_r[ename], enum_t[ename]
        if vr != vt:
            result["enum_diffs"].append(
                {
                    "enum": ename,
                    "reconstructed_values": vr,
                    "target_values": vt,
                    "numbers_shifted_or_renamed": any(
                        num in vt and vt[num] != name for num, name in vr.items()
                    ),
                }
            )

    msg_r = {
        m.name: {
            "fields": {
                f.number: (f.name, int(f.type), f.type_name, int(f.label), bool(f.proto3_optional))
                for f in m.field
            },
            "reserved_ranges": [(rr.start, rr.end) for rr in m.reserved_range],
            "reserved_names": list(m.reserved_name),
        }
        for m in fd_r.message_type
    }
    msg_t = {
        m.name: {
            "fields": {
                f.number: (f.name, int(f.type), f.type_name, int(f.label), bool(f.proto3_optional))
                for f in m.field
            },
            "reserved_ranges": [(rr.start, rr.end) for rr in m.reserved_range],
            "reserved_names": list(m.reserved_name),
        }
        for m in fd_t.message_type
    }

    wire_ok = fd_r.package == fd_t.package
    for mname in sorted(set(msg_r) | set(msg_t)):
        if mname not in msg_r or mname not in msg_t:
            wire_ok = False
            result["message_diffs"].append({"message": mname, "issue": "MISSING_IN_ONE_SIDE"})
            continue
        fr, ft = msg_r[mname]["fields"], msg_t[mname]["fields"]
        if fr != ft:
            wire_ok = False
            result["message_diffs"].append(
                {
                    "message": mname,
                    "issue": "FIELD_DEFINITION_DIFF",
                    "only_in_reconstructed": sorted(set(fr) - set(ft)),
                    "only_in_target": sorted(set(ft) - set(fr)),
                    "changed_tags": sorted(k for k in (set(fr) & set(ft)) if fr[k] != ft[k]),
                }
            )
        elif (
            msg_r[mname]["reserved_ranges"] != msg_t[mname]["reserved_ranges"]
            or msg_r[mname]["reserved_names"] != msg_t[mname]["reserved_names"]
        ):
            result["message_diffs"].append(
                {
                    "message": mname,
                    "issue": "RESERVED_DECLARATIONS_ADDED",
                    "target_reserved_ranges": msg_t[mname]["reserved_ranges"],
                    "target_reserved_names": msg_t[mname]["reserved_names"],
                }
            )

    result["wire_compatible_with_reconstructed"] = wire_ok
    return result


__all__ = [
    "DOMAIN_SEP_CHECKPOINT",
    "DOMAIN_SEP_EVIDENCE_ID",
    "DOMAIN_SEP_SIGNATURE_PREFIX",
    "EXPECTED_RECONSTRUCTED_PROTO_SHA256",
    "HEX_LOWER_RE",
    "IDENTIFIER_SET_REPEATED_FIELDS",
    "JSON_SAFE_UINT_MAX",
    "OCI_SHA256_RE",
    "REPORTED_UNRECOVERED_SOURCE_SHA256",
    "SCALAR_TYPES",
    "TERMINAL_VERIFIED_DOMAIN_STATES",
    "UINT32_MAX",
    "UINT64_MAX",
    "VARINT_SCALAR_TYPES",
    "EnumSpec",
    "FieldSpec",
    "MessageSpec",
    "NonceLedgerGuard",
    "Rc4NormativeProfile",
    "Rc4ValidationError",
    "StrictProtoWireCodec",
    "UsfCanon1Rc4Projector",
    "UsfRc4SemanticGateVerifier",
    "default_rc4_schema_dir",
    "load_rc4_normative_profile",
    "reconcile_against_authoritative_proto",
    "require_rc4",
    "serialize_rfc8785_jcs",
    "sha256_bytes",
    "sha256_hex",
    "validate_strict_nfc",
    "verify_schema_and_protoc_parity",
]
