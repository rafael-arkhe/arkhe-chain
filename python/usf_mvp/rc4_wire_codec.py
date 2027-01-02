"""Codec raw-wire Protobuf, perfil normativo e projetor JCS para USF-CANON-1 RC4.

Módulo folha do grafo de dependências de `usf_mvp.rc4_*` (zero importações circulares e
zero nós `ast.Assert`, ativo sob `python -O`):
1. Primitivas compartilhadas de validação fail-closed (`Rc4ValidationError`, `require_rc4`),
   constantes de domínio e normalização Unicode NFC;
2. Parser e codificador raw-wire Protobuf estrito (`StrictProtoWireCodec`);
3. Projetor canônico `USF-CANON-1 RC4` em RFC 8785 (JCS) (`UsfCanon1Rc4Projector`).
"""

from __future__ import annotations

import functools
import hashlib
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from usf_mvp.contracts import UsfError, strict_json_loads

DOMAIN_SEP_EVIDENCE_ID = b"USF-CANON-1-EVIDENCE-V1\x00"
DOMAIN_SEP_SIGNATURE_PREFIX = b"USF-CANON-1-SIG-V1\x00"
DOMAIN_SEP_CHECKPOINT = b"USF-CANON-1-CHECKPOINT-V1\x00"

UINT32_MAX = (1 << 32) - 1
UINT64_MAX = (1 << 64) - 1
JSON_SAFE_UINT_MAX = (1 << 53) - 1

SCALAR_TYPES = frozenset({"string", "bytes", "uint64", "uint32", "bool"})
VARINT_SCALAR_TYPES = frozenset({"uint64", "uint32", "bool"})

OCI_SHA256_RE = re.compile(r"\Asha256:([0-9a-f]{64})\Z", re.ASCII)
HEX_LOWER_RE = re.compile(r"\A[0-9a-f]+\Z", re.ASCII)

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
    try:
        raw = strict_json_loads(Path(resolved_path).read_text(encoding="utf-8"))
    except (OSError, UsfError) as exc:
        raise Rc4ValidationError(
            "STRICT_JSON_ERROR",
            f"falha na desserialização estrita do perfil normativo RC4 ({resolved_path}): {exc}",
            "$",
        ) from exc
    require_rc4(
        isinstance(raw, dict),
        "STRICT_JSON_ERROR",
        f"perfil normativo RC4 deve ser um objeto JSON ({resolved_path})",
        "$",
    )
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


__all__ = [
    "DOMAIN_SEP_CHECKPOINT",
    "DOMAIN_SEP_EVIDENCE_ID",
    "DOMAIN_SEP_SIGNATURE_PREFIX",
    "HEX_LOWER_RE",
    "IDENTIFIER_SET_REPEATED_FIELDS",
    "JSON_SAFE_UINT_MAX",
    "OCI_SHA256_RE",
    "SCALAR_TYPES",
    "TERMINAL_VERIFIED_DOMAIN_STATES",
    "UINT32_MAX",
    "UINT64_MAX",
    "VARINT_SCALAR_TYPES",
    "EnumSpec",
    "FieldSpec",
    "MessageSpec",
    "Rc4NormativeProfile",
    "Rc4ValidationError",
    "StrictProtoWireCodec",
    "UsfCanon1Rc4Projector",
    "default_rc4_schema_dir",
    "load_rc4_normative_profile",
    "require_rc4",
    "serialize_rfc8785_jcs",
    "sha256_bytes",
    "sha256_hex",
    "validate_strict_nfc",
]
