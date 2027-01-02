"""Verificador semântico, criptográfico Ed25519 e de fronteira de autoridade USF-CANON-1 RC4.

Importa exclusivamente de `usf_mvp.rc4_wire_codec` (zero ciclos e zero nós `ast.Assert`):
- impõe a taxonomia de cardinalidade dos 67 campos `repeated`, predicados `COND`,
  amarração cruzada `runtime_image_digest` (`string` OCI vs `bytes` 32B),
  `KeyEpochCheckpoint` -> `EpochViewFreshnessReceipt`, isolamento dos 6 campos
  declarados pelo produtor (`I-01 / GAP-08`) e predicado global fail-closed `ALLOW`.
"""

from __future__ import annotations

import heapq
import unicodedata
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .rc4_wire_codec import (
    HEX_LOWER_RE,
    IDENTIFIER_SET_REPEATED_FIELDS,
    OCI_SHA256_RE,
    TERMINAL_VERIFIED_DOMAIN_STATES,
    UINT32_MAX,
    UINT64_MAX,
    FieldSpec,
    Rc4NormativeProfile,
    Rc4ValidationError,
    StrictProtoWireCodec,
    UsfCanon1Rc4Projector,
    _is_strict_int,
    require_rc4,
    sha256_bytes,
    validate_strict_nfc,
)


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
                    m = OCI_SHA256_RE.fullmatch(val)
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
                    nv.startswith("0x")
                    and len(nv) >= 4
                    and HEX_LOWER_RE.fullmatch(nv[2:]) is not None,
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
        m = OCI_SHA256_RE.fullmatch(manifest["runtime_image_digest"])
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


__all__ = ["UsfRc4SemanticGateVerifier"]
