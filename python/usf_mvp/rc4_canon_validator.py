"""Validador determinístico fail-closed para USF-CANON-1 RC4 (Proto Wire + JCS + Gate).

Fachada canônica que orquestra e re-exporta os três módulos do validador RC4:
1. `usf_mvp.rc4_wire_codec`: constantes de domínio, `Rc4ValidationError`, `require_rc4`,
   perfil normativo, `StrictProtoWireCodec`, `serialize_rfc8785_jcs` e `UsfCanon1Rc4Projector`;
2. `usf_mvp.rc4_semantic_gate`: verificador semântico, criptográfico Ed25519 e de fronteira
   produtor/verificador (`UsfRc4SemanticGateVerifier`);
3. Este módulo: constantes de baseline SHA-256, `NonceLedgerGuard`,
   `verify_schema_and_protoc_parity`, `reconcile_against_authoritative_proto` e todos os
   re-exports públicos para compatibilidade integral com consumidores existentes.

Nota epistemológica: `NOT_SOURCE_IDENTICAL` ao `.proto` original não recuperado
(`127ed8484f938eacb08c7874e4d55b0e3f28217916f9e252ec62f043494a4b91`); `FREEZE_NOT_AUTHORIZED`.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .rc4_semantic_gate import UsfRc4SemanticGateVerifier
from .rc4_wire_codec import (
    DOMAIN_SEP_CHECKPOINT,
    DOMAIN_SEP_EVIDENCE_ID,
    DOMAIN_SEP_SIGNATURE_PREFIX,
    IDENTIFIER_SET_REPEATED_FIELDS,
    JSON_SAFE_UINT_MAX,
    SCALAR_TYPES,
    TERMINAL_VERIFIED_DOMAIN_STATES,
    UINT32_MAX,
    UINT64_MAX,
    VARINT_SCALAR_TYPES,
    EnumSpec,
    FieldSpec,
    MessageSpec,
    Rc4NormativeProfile,
    Rc4ValidationError,
    StrictProtoWireCodec,
    UsfCanon1Rc4Projector,
    default_rc4_schema_dir,
    is_strict_lower_hex,
    is_strict_sha256_digest,
    load_rc4_normative_profile,
    require_rc4,
    serialize_rfc8785_jcs,
    sha256_bytes,
    sha256_hex,
    validate_strict_nfc,
)

EXPECTED_RECONSTRUCTED_PROTO_SHA256 = (
    "3e0464ea6d6d8a17735ebda9018a3e4447c0e8ce53b0cdc19a1252cba512efa4"
)
REPORTED_UNRECOVERED_SOURCE_SHA256 = (
    "127ed8484f938eacb08c7874e4d55b0e3f28217916f9e252ec62f043494a4b91"
)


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
    "IDENTIFIER_SET_REPEATED_FIELDS",
    "JSON_SAFE_UINT_MAX",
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
    "is_strict_lower_hex",
    "is_strict_sha256_digest",
    "load_rc4_normative_profile",
    "reconcile_against_authoritative_proto",
    "require_rc4",
    "serialize_rfc8785_jcs",
    "sha256_bytes",
    "sha256_hex",
    "validate_strict_nfc",
    "verify_schema_and_protoc_parity",
]
