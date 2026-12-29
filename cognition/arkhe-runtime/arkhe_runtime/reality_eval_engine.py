"""Motor determinístico fail-closed de avaliação independente, revisão teórica,
proveniência PROV-DM / RO-Crate 1.3 e laboratório RC-LAB-001 (*Symbolic Law Discovery*).

Implementa:
- `HoldoutVault`: isolamento criptográfico por digest de split (`TRAIN` vs. `HOLDOUT`),
  bloqueando qualquer vazamento treino -> holdout (por `sample_id`, por `content_digest`,
  ou por adulteração de selo);
- `NegativeEvidenceLedger`: ledger estritamente append-only encadeado por SHA-256 JCS,
  proibindo exclusão, sobrescrita ou rebaixamento silencioso de refutações;
- `build_ro_crate_13_prov_bundle` e `verify_ro_crate_13_prov_bundle`: geração e
  auditoria de `ro-crate-metadata.json` v1.3 com relações `PROV-DM` (`Entity`, `Activity`,
  `Agent`, `wasGeneratedBy`, `used`, `wasDerivedFrom`) e integração roundtrip com
  `evidence_graph_codecs.py` (`encode_gai`/`decode_gai`);
- `validate_consciousness_research_extension`: validador fail-closed que bloqueia
  afirmações fenomenais não falsificáveis;
- `run_rc_lab_001_symbolic_law_discovery`: execução completa do ciclo `RD-01..RD-04`
  em dados sintéticos `SIMULATED_BENCHMARK` (nunca `OBSERVATION`), descobrindo a lei
  simbólica de queda livre $y(t) = y_0 + v_0 t + \\frac{1}{2} g t^2$ com ruído controlado.

Módulo estritamente stdlib-only (sem numpy/torch) e sem `assert` em validações de
segurança (seguro sob `python3 -O`).
"""

from __future__ import annotations

import hmac
import math
import random
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from arkhe_runtime.evidence_graph_codecs import (
    EvidenceEdge,
    EvidenceGraph,
    EvidenceNode,
    decode_gai,
    encode_gai,
)
from arkhe_runtime.f01_jcs_core import (
    F01JcsCanonicalizationError,
    is_strict_sha256_hex,
    strict_json_loads,
)
from arkhe_runtime.reality_eval_contracts import (
    GENESIS_CHAIN_DIGEST,
    HOLDOUT_SPLIT_DOMAIN,
    HOLDOUT_VAULT_SEAL_DOMAIN,
    NEGATIVE_LEDGER_ENTRY_DOMAIN,
    PROV_DM_NAMESPACE,
    RC_LAB_001_ID,
    RC_LAB_001_NAME,
    REALITY_EVAL_SCHEMA_VERSION,
    REQUIRED_PROV_DM_RELATIONS,
    RO_CRATE_13_CONFORMS_TO,
    RO_CRATE_13_CONTEXT,
    RO_CRATE_METADATA_FILENAME,
    RO_CRATE_PROV_BUNDLE_DOMAIN,
    CandidateHypothesisEvaluation,
    ConsciousnessResearchExtension,
    DataProvenanceKind,
    DataSample,
    EpistemicDisciplineLabel,
    HoldoutLeakageError,
    HypothesisStatus,
    NegativeEvidenceEntry,
    NegativeEvidenceTamperError,
    PhenomenalClaimBlockedError,
    ProvNodeKind,
    ProvNodeRecord,
    ProvRelationKind,
    ProvRelationRecord,
    ProvRoCrateIntegrityError,
    RcLab001Report,
    RealityEvalContractError,
    RealityEvalErrorCode,
    RevisionPhase,
    RoCrate13ProvBundle,
    SplitManifest,
    SplitRole,
    TheoryRevisionRecord,
    detect_phenomenal_markers,
    domain_sha256_jcs,
    require_finite_float,
    require_non_empty_text,
    require_utc_timestamp,
)

# =============================================================================
# HoldoutVault — Isolamento Criptográfico Treino -> Holdout
# =============================================================================


def _build_split_manifest(
    *,
    split_id: str,
    role: SplitRole,
    provenance_kind: DataProvenanceKind,
    samples: Sequence[DataSample],
) -> tuple[SplitManifest, tuple[DataSample, ...]]:
    """Constrói manifesto criptográfico ordenado e determinístico para um split."""
    if not samples:
        raise HoldoutLeakageError(
            f"Split '{split_id}' ({role.value}) não pode ser vazio.",
            code=RealityEvalErrorCode.HOLDOUT_EMPTY_SPLIT,
        )
    seen_ids: set[str] = set()
    validated: list[DataSample] = []
    for sample in samples:
        if not isinstance(sample, DataSample):
            raise HoldoutLeakageError(
                f"Elemento do split '{split_id}' deve ser DataSample, recebido {type(sample).__name__}.",
                code=RealityEvalErrorCode.INVALID_CONTRACT,
            )
        if sample.provenance_kind is not provenance_kind:
            raise HoldoutLeakageError(
                f"Amostra '{sample.sample_id}' tem proveniência {sample.provenance_kind.value}, "
                f"divergindo do split ({provenance_kind.value}).",
                code=RealityEvalErrorCode.SIMULATED_DATA_PROMOTION_FORBIDDEN,
            )
        if sample.sample_id in seen_ids:
            raise HoldoutLeakageError(
                f"Identificador de amostra duplicado '{sample.sample_id}' no split '{split_id}'.",
                code=RealityEvalErrorCode.HOLDOUT_LEAKAGE_SAMPLE_ID,
            )
        seen_ids.add(sample.sample_id)
        validated.append(sample)

    validated.sort(key=lambda item: item.sample_id)
    ordered = tuple(validated)
    sample_ids = tuple(item.sample_id for item in ordered)
    content_digests = tuple(item.content_digest() for item in ordered)
    split_digest = domain_sha256_jcs(
        HOLDOUT_SPLIT_DOMAIN,
        {
            "content_digests": list(content_digests),
            "provenance_kind": provenance_kind.value,
            "role": role.value,
            "sample_ids": list(sample_ids),
            "split_id": split_id,
        },
    )
    manifest = SplitManifest(
        split_id=split_id,
        role=role,
        provenance_kind=provenance_kind,
        sample_count=len(ordered),
        sample_ids=sample_ids,
        content_digests=content_digests,
        split_digest=split_digest,
    )
    return manifest, ordered


class HoldoutVault:
    """Cofre fail-closed de isolamento criptográfico por digest de split (`TRAIN` vs. `HOLDOUT`).

    Garante que:
    - Nenhuma amostra do split `HOLDOUT` apareça no split `TRAIN` (por `sample_id` ou por
      `content_digest`, bloqueando cópias renomeadas);
    - O split `HOLDOUT` permaneça encapsulado e só seja avaliado via `evaluate_on_holdout`
      após verificação criptográfica do selo (`verify_seal`);
    - Tentativas de registrar digests de treino que colidam com o holdout ou de adulterar
      manifestos falhem imediatamente com `HoldoutLeakageError`.
    """

    def __init__(
        self,
        *,
        vault_id: str,
        provenance_kind: DataProvenanceKind,
        train_samples: Sequence[DataSample],
        holdout_samples: Sequence[DataSample],
    ) -> None:
        self._vault_id = require_non_empty_text(
            vault_id,
            field_name="holdout_vault.vault_id",
            error_cls=HoldoutLeakageError,
        )
        if not isinstance(provenance_kind, DataProvenanceKind):
            raise HoldoutLeakageError(
                "Campo 'provenance_kind' deve ser DataProvenanceKind explícito.",
                code=RealityEvalErrorCode.INVALID_CONTRACT,
            )
        self._provenance_kind = provenance_kind

        train_manifest, ordered_train = _build_split_manifest(
            split_id=f"{self._vault_id}:train",
            role=SplitRole.TRAIN,
            provenance_kind=provenance_kind,
            samples=train_samples,
        )
        holdout_manifest, ordered_holdout = _build_split_manifest(
            split_id=f"{self._vault_id}:holdout",
            role=SplitRole.HOLDOUT,
            provenance_kind=provenance_kind,
            samples=holdout_samples,
        )

        # Bloqueio fail-closed de sobreposição por sample_id.
        overlapping_ids = sorted(set(train_manifest.sample_ids) & set(holdout_manifest.sample_ids))
        if overlapping_ids:
            raise HoldoutLeakageError(
                f"Vazamento treino -> holdout bloqueado: sample_ids sobrepostos={overlapping_ids}.",
                code=RealityEvalErrorCode.HOLDOUT_LEAKAGE_SAMPLE_ID,
            )

        # Bloqueio fail-closed de sobreposição por content_digest (amostras duplicadas com outro ID).
        overlapping_digests = sorted(
            set(train_manifest.content_digests) & set(holdout_manifest.content_digests)
        )
        if overlapping_digests:
            raise HoldoutLeakageError(
                "Vazamento treino -> holdout bloqueado: amostras com content_digest idêntico "
                f"entre treino e holdout ({overlapping_digests[0][:16]}...).",
                code=RealityEvalErrorCode.HOLDOUT_LEAKAGE_CONTENT_DIGEST,
            )

        self._train_manifest = train_manifest
        self._holdout_manifest = holdout_manifest
        self._train_samples: tuple[DataSample, ...] = ordered_train
        self._holdout_samples: tuple[DataSample, ...] = ordered_holdout
        self._holdout_id_set: frozenset[str] = frozenset(holdout_manifest.sample_ids)
        self._holdout_digest_set: frozenset[str] = frozenset(holdout_manifest.content_digests)
        self._vault_seal_digest = self._compute_seal_digest()
        self._evaluation_count: int = 0

    def _compute_seal_digest(self) -> str:
        return domain_sha256_jcs(
            HOLDOUT_VAULT_SEAL_DOMAIN,
            {
                "holdout_split_digest": self._holdout_manifest.split_digest,
                "provenance_kind": self._provenance_kind.value,
                "train_split_digest": self._train_manifest.split_digest,
                "vault_id": self._vault_id,
            },
        )

    @property
    def vault_id(self) -> str:
        return self._vault_id

    @property
    def provenance_kind(self) -> DataProvenanceKind:
        return self._provenance_kind

    @property
    def train_manifest(self) -> SplitManifest:
        return self._train_manifest

    @property
    def holdout_manifest(self) -> SplitManifest:
        return self._holdout_manifest

    @property
    def vault_seal_digest(self) -> str:
        return self._vault_seal_digest

    @property
    def evaluation_count(self) -> int:
        return self._evaluation_count

    def training_samples(self) -> tuple[DataSample, ...]:
        """Retorna exclusivamente as amostras seladas do split de treino."""
        self.verify_seal()
        return self._train_samples

    def verify_seal(self) -> str:
        """Recomputa os digests de ambos os splits e do selo do cofre em modo fail-closed."""
        recomputed_train, _ = _build_split_manifest(
            split_id=self._train_manifest.split_id,
            role=SplitRole.TRAIN,
            provenance_kind=self._provenance_kind,
            samples=self._train_samples,
        )
        recomputed_holdout, _ = _build_split_manifest(
            split_id=self._holdout_manifest.split_id,
            role=SplitRole.HOLDOUT,
            provenance_kind=self._provenance_kind,
            samples=self._holdout_samples,
        )
        if not hmac.compare_digest(
            recomputed_train.split_digest, self._train_manifest.split_digest
        ):
            raise HoldoutLeakageError(
                "Selo violado: digest do split de treino diverge do manifesto selado.",
                code=RealityEvalErrorCode.HOLDOUT_SPLIT_TAMPERED,
            )
        if not hmac.compare_digest(
            recomputed_holdout.split_digest, self._holdout_manifest.split_digest
        ):
            raise HoldoutLeakageError(
                "Selo violado: digest do split holdout diverge do manifesto selado.",
                code=RealityEvalErrorCode.HOLDOUT_SPLIT_TAMPERED,
            )
        expected_seal = self._compute_seal_digest()
        if not hmac.compare_digest(expected_seal, self._vault_seal_digest):
            raise HoldoutLeakageError(
                "Selo criptográfico do HoldoutVault adulterado.",
                code=RealityEvalErrorCode.HOLDOUT_SPLIT_TAMPERED,
            )
        return self._vault_seal_digest

    def assert_no_leakage(self, candidate_samples: Sequence[DataSample]) -> None:
        """Verifica que nenhuma amostra candidata de treino vaza do split holdout."""
        self.verify_seal()
        for sample in candidate_samples:
            if not isinstance(sample, DataSample):
                raise HoldoutLeakageError(
                    f"Amostra inválida na verificação de vazamento: {type(sample).__name__}.",
                    code=RealityEvalErrorCode.INVALID_CONTRACT,
                )
            if sample.sample_id in self._holdout_id_set:
                raise HoldoutLeakageError(
                    f"Vazamento bloqueado: amostra '{sample.sample_id}' pertence ao split holdout.",
                    code=RealityEvalErrorCode.HOLDOUT_LEAKAGE_SAMPLE_ID,
                )
            digest = sample.content_digest()
            if digest in self._holdout_digest_set:
                raise HoldoutLeakageError(
                    f"Vazamento bloqueado: conteúdo da amostra '{sample.sample_id}' "
                    f"(digest {digest[:16]}...) coincide com amostra selada no holdout.",
                    code=RealityEvalErrorCode.HOLDOUT_LEAKAGE_CONTENT_DIGEST,
                )

    def assert_split_digest_isolated(self, candidate_train_digest: str) -> None:
        """Bloqueia qualquer tentativa de usar o digest do split holdout como split de treino."""
        self.verify_seal()
        if not is_strict_sha256_hex(candidate_train_digest):
            raise HoldoutLeakageError(
                "Digest de split de treino inválido.",
                code=RealityEvalErrorCode.INVALID_DIGEST,
            )
        if hmac.compare_digest(candidate_train_digest, self._holdout_manifest.split_digest):
            raise HoldoutLeakageError(
                "Vazamento bloqueado: digest do split de treino é idêntico ao digest do holdout.",
                code=RealityEvalErrorCode.HOLDOUT_ACCESS_VIOLATION,
            )
        if not hmac.compare_digest(candidate_train_digest, self._train_manifest.split_digest):
            raise HoldoutLeakageError(
                "Digest de split de treino não corresponde ao split de treino selado no cofre.",
                code=RealityEvalErrorCode.HOLDOUT_SPLIT_TAMPERED,
            )

    def evaluate_on_holdout(
        self,
        *,
        predictor: Callable[[Mapping[str, float]], float],
        used_train_split_digest: str,
    ) -> float:
        """Avalia preditor no split holdout selado e retorna RMSE sem expor as amostras."""
        self.assert_split_digest_isolated(used_train_split_digest)
        sq_errors: list[float] = []
        for sample in self._holdout_samples:
            pred = require_finite_float(
                predictor(sample.feature_map()),
                field_name=f"holdout_prediction[{sample.sample_id}]",
                error_cls=HoldoutLeakageError,
            )
            diff = pred - sample.target
            sq_errors.append(diff * diff)
        self._evaluation_count += 1
        return math.sqrt(sum(sq_errors) / len(sq_errors))


# =============================================================================
# NegativeEvidenceLedger — Append-Only Criptograficamente Encadeado
# =============================================================================


class NegativeEvidenceLedger:
    """Ledger append-only de evidências negativas e refutações encadeado por SHA-256 JCS.

    Invariantes fail-closed:
    - Exclusão, remoção, truncamento, sobrescrita ou rebaixamento de status de qualquer
      refutação são explicitamente proibidos e lançam `NegativeEvidenceTamperError`;
    - Cada entrada referencia o digest da entrada anterior (`prev_entry_digest`),
      permitindo detecção imediata de qualquer adulteração via `verify_chain()`.
    """

    def __init__(self, *, ledger_id: str) -> None:
        self._ledger_id = require_non_empty_text(
            ledger_id,
            field_name="negative_ledger.ledger_id",
            error_cls=NegativeEvidenceTamperError,
        )
        self._entries: tuple[NegativeEvidenceEntry, ...] = ()
        self._entry_ids: frozenset[str] = frozenset()
        self._head_digest: str = GENESIS_CHAIN_DIGEST

    @property
    def ledger_id(self) -> str:
        return self._ledger_id

    @property
    def head_digest(self) -> str:
        return self._head_digest

    def __len__(self) -> int:
        return len(self._entries)

    def entries(self) -> tuple[NegativeEvidenceEntry, ...]:
        """Retorna tupla imutável de todas as refutações registradas."""
        return self._entries

    def append_refutation(
        self,
        *,
        entry_id: str,
        hypothesis_id: str,
        hypothesis_expression: str,
        refutation_reason: str,
        observed_error: float,
        falsification_threshold: float,
        holdout_split_digest: str,
        provenance_kind: DataProvenanceKind,
        recorded_at_utc: str,
    ) -> NegativeEvidenceEntry:
        """Acrescenta uma refutação imutável ao ledger após validar a cadeia atual."""
        self.verify_chain()
        cleaned_entry_id = require_non_empty_text(
            entry_id,
            field_name="negative_entry.entry_id",
            error_cls=NegativeEvidenceTamperError,
        )
        if cleaned_entry_id in self._entry_ids:
            raise NegativeEvidenceTamperError(
                f"Entrada de refutação duplicada '{cleaned_entry_id}' não pode sobrescrever registro existente.",
                code=RealityEvalErrorCode.NEGATIVE_EVIDENCE_DUPLICATE_REFUTATION,
            )

        seq = len(self._entries)
        prev_digest = self._head_digest
        obs_err = require_finite_float(
            observed_error,
            field_name="negative_entry.observed_error",
            error_cls=NegativeEvidenceTamperError,
        )
        threshold = require_finite_float(
            falsification_threshold,
            field_name="negative_entry.falsification_threshold",
            error_cls=NegativeEvidenceTamperError,
        )
        cleaned_hypothesis_id = require_non_empty_text(
            hypothesis_id,
            field_name="negative_entry.hypothesis_id",
            error_cls=NegativeEvidenceTamperError,
        )
        cleaned_expression = require_non_empty_text(
            hypothesis_expression,
            field_name="negative_entry.hypothesis_expression",
            error_cls=NegativeEvidenceTamperError,
        )
        cleaned_reason = require_non_empty_text(
            refutation_reason,
            field_name="negative_entry.refutation_reason",
            error_cls=NegativeEvidenceTamperError,
        )
        cleaned_ts = require_utc_timestamp(
            recorded_at_utc,
            field_name="negative_entry.recorded_at_utc",
            error_cls=NegativeEvidenceTamperError,
        )
        payload: dict[str, Any] = {
            "entry_id": cleaned_entry_id,
            "falsification_threshold": threshold,
            "holdout_split_digest": holdout_split_digest,
            "hypothesis_expression": cleaned_expression,
            "hypothesis_id": cleaned_hypothesis_id,
            "observed_error": obs_err,
            "prev_entry_digest": prev_digest,
            "provenance_kind": provenance_kind.value,
            "recorded_at_utc": cleaned_ts,
            "refutation_reason": cleaned_reason,
            "sequence_index": seq,
            "status": HypothesisStatus.REFUTED.value,
        }
        entry_digest = domain_sha256_jcs(NEGATIVE_LEDGER_ENTRY_DOMAIN, payload)
        entry = NegativeEvidenceEntry(
            sequence_index=seq,
            entry_id=cleaned_entry_id,
            hypothesis_id=cleaned_hypothesis_id,
            hypothesis_expression=cleaned_expression,
            refutation_reason=cleaned_reason,
            observed_error=obs_err,
            falsification_threshold=threshold,
            holdout_split_digest=holdout_split_digest,
            provenance_kind=provenance_kind,
            recorded_at_utc=cleaned_ts,
            prev_entry_digest=prev_digest,
            entry_digest=entry_digest,
            status=HypothesisStatus.REFUTED,
        )
        self._entries = (*self._entries, entry)
        self._entry_ids = self._entry_ids | {entry.entry_id}
        self._head_digest = entry.entry_digest
        return entry

    def delete_entry(self, entry_id: str) -> None:
        """Operação explicitamente bloqueada: refutações nunca podem ser excluídas."""
        raise NegativeEvidenceTamperError(
            f"Exclusão de evidência negativa proibida (entry_id={entry_id!r}): "
            "NegativeEvidenceLedger é estritamente append-only.",
            code=RealityEvalErrorCode.NEGATIVE_EVIDENCE_DELETION_FORBIDDEN,
        )

    def clear(self) -> None:
        """Operação explicitamente bloqueada: o ledger nunca pode ser limpo."""
        raise NegativeEvidenceTamperError(
            "Limpeza do NegativeEvidenceLedger proibida: registro é estritamente append-only.",
            code=RealityEvalErrorCode.NEGATIVE_EVIDENCE_DELETION_FORBIDDEN,
        )

    def downgrade_entry(self, entry_id: str, new_status: HypothesisStatus) -> None:
        """Operação explicitamente bloqueada: refutações nunca podem ser rebaixadas silenciosamente."""
        raise NegativeEvidenceTamperError(
            f"Rebaixamento silencioso de refutação proibido (entry_id={entry_id!r}, "
            f"new_status={new_status!r}): refutações são irrevogáveis no ledger.",
            code=RealityEvalErrorCode.NEGATIVE_EVIDENCE_DOWNGRADE_FORBIDDEN,
        )

    def verify_chain(self) -> str:
        """Verifica integralmente o encadeamento SHA-256 e a monotonicidade do ledger."""
        expected_prev = GENESIS_CHAIN_DIGEST
        seen_ids: set[str] = set()
        for idx, entry in enumerate(self._entries):
            if not isinstance(entry, NegativeEvidenceEntry):
                raise NegativeEvidenceTamperError(
                    f"Entrada inválida na posição {idx} do ledger.",
                    code=RealityEvalErrorCode.NEGATIVE_EVIDENCE_CHAIN_BROKEN,
                )
            if entry.sequence_index != idx:
                raise NegativeEvidenceTamperError(
                    f"Quebra de sequência no ledger na posição {idx}: sequence_index={entry.sequence_index}.",
                    code=RealityEvalErrorCode.NEGATIVE_EVIDENCE_CHAIN_BROKEN,
                )
            if entry.status is not HypothesisStatus.REFUTED:
                raise NegativeEvidenceTamperError(
                    f"Rebaixamento detectado na entrada '{entry.entry_id}': status={entry.status}.",
                    code=RealityEvalErrorCode.NEGATIVE_EVIDENCE_DOWNGRADE_FORBIDDEN,
                )
            if entry.entry_id in seen_ids:
                raise NegativeEvidenceTamperError(
                    f"Identificador duplicado na cadeia do ledger: '{entry.entry_id}'.",
                    code=RealityEvalErrorCode.NEGATIVE_EVIDENCE_CHAIN_BROKEN,
                )
            seen_ids.add(entry.entry_id)
            if not hmac.compare_digest(entry.prev_entry_digest, expected_prev):
                raise NegativeEvidenceTamperError(
                    f"Encadeamento criptográfico quebrado em '{entry.entry_id}'.",
                    code=RealityEvalErrorCode.NEGATIVE_EVIDENCE_CHAIN_BROKEN,
                )
            recomputed = entry.expected_digest()
            if not hmac.compare_digest(recomputed, entry.entry_digest):
                raise NegativeEvidenceTamperError(
                    f"Digest adulterado na entrada '{entry.entry_id}'.",
                    code=RealityEvalErrorCode.NEGATIVE_EVIDENCE_CHAIN_BROKEN,
                )
            expected_prev = entry.entry_digest

        if not hmac.compare_digest(expected_prev, self._head_digest):
            raise NegativeEvidenceTamperError(
                "Digest de cabeça (head_digest) do NegativeEvidenceLedger diverge da cadeia.",
                code=RealityEvalErrorCode.NEGATIVE_EVIDENCE_CHAIN_BROKEN,
            )
        if seen_ids != set(self._entry_ids):
            raise NegativeEvidenceTamperError(
                "Índice interno do NegativeEvidenceLedger diverge das entradas encadeadas.",
                code=RealityEvalErrorCode.NEGATIVE_EVIDENCE_CHAIN_BROKEN,
            )
        return self._head_digest


# =============================================================================
# PROV-DM / RO-Crate 1.3 + Integração EvidenceGraph (.gai)
# =============================================================================


def export_prov_bundle_to_evidence_graph(
    *,
    bundle_id: str,
    provenance_kind: DataProvenanceKind,
    nodes: Sequence[ProvNodeRecord],
    relations: Sequence[ProvRelationRecord],
    manifest_digest: str,
) -> EvidenceGraph:
    """Converte nós e relações `PROV-DM` em `EvidenceGraph` canônico (F0.4)."""
    ev_nodes: list[EvidenceNode] = []
    for node in nodes:
        attrs: dict[str, str | int | float | bool] = dict(node.attributes)
        attrs["prov_kind"] = node.prov_kind.value
        attrs["schema_type"] = node.schema_type
        ev_nodes.append(
            EvidenceNode.create(
                node_id=node.node_id,
                kind=f"prov:{node.prov_kind.value}",
                label=node.name,
                epistemic_state=provenance_kind.value,
                content_digest=node.content_digest,
                attributes=attrs,
            )
        )

    ev_edges: list[EvidenceEdge] = [
        EvidenceEdge.create(
            edge_id=rel.relation_id,
            source=rel.source_id,
            target=rel.target_id,
            relation=f"prov:{rel.relation.value}",
        )
        for rel in relations
    ]

    return EvidenceGraph.create(
        graph_id=bundle_id,
        nodes=ev_nodes,
        edges=ev_edges,
        directed=True,
        metadata={
            "provenance_kind": provenance_kind.value,
            "ro_crate_conforms_to": RO_CRATE_13_CONFORMS_TO,
            "ro_crate_manifest_digest": manifest_digest,
            "schema_version": REALITY_EVAL_SCHEMA_VERSION,
        },
    )


def build_ro_crate_13_prov_bundle(
    *,
    bundle_id: str,
    crate_name: str,
    crate_description: str,
    provenance_kind: DataProvenanceKind,
    created_at_utc: str,
    nodes: Sequence[ProvNodeRecord],
    relations: Sequence[ProvRelationRecord],
) -> RoCrate13ProvBundle:
    """Constrói e verifica pacote `RO-Crate 1.3` (`ro-crate-metadata.json`) + `PROV-DM` + `.gai`."""
    cleaned_bundle_id = require_non_empty_text(
        bundle_id,
        field_name="ro_crate.bundle_id",
        error_cls=ProvRoCrateIntegrityError,
    )
    cleaned_name = require_non_empty_text(
        crate_name,
        field_name="ro_crate.crate_name",
        error_cls=ProvRoCrateIntegrityError,
    )
    cleaned_desc = require_non_empty_text(
        crate_description,
        field_name="ro_crate.crate_description",
        error_cls=ProvRoCrateIntegrityError,
    )
    cleaned_ts = require_utc_timestamp(
        created_at_utc,
        field_name="ro_crate.created_at_utc",
        error_cls=ProvRoCrateIntegrityError,
    )

    ordered_nodes = tuple(sorted(nodes, key=lambda n: n.node_id))
    ordered_relations = tuple(
        sorted(relations, key=lambda r: (r.relation_id, r.relation.value, r.source_id, r.target_id))
    )

    node_by_id: dict[str, ProvNodeRecord] = {}
    for node in ordered_nodes:
        if node.node_id in node_by_id:
            raise ProvRoCrateIntegrityError(
                f"Nó PROV-DM duplicado: '{node.node_id}'.",
                code=RealityEvalErrorCode.RO_CRATE_INVALID_STRUCTURE,
            )
        node_by_id[node.node_id] = node

    # Exigir cobertura completa de Entity, Activity e Agent.
    present_kinds = {node.prov_kind for node in ordered_nodes}
    missing_kinds = {ProvNodeKind.ENTITY, ProvNodeKind.ACTIVITY, ProvNodeKind.AGENT} - present_kinds
    if missing_kinds:
        raise ProvRoCrateIntegrityError(
            f"Pacote PROV-DM incompleto: faltam tipos de nó {sorted(k.value for k in missing_kinds)}.",
            code=RealityEvalErrorCode.RO_CRATE_INVALID_STRUCTURE,
        )

    # Validar integridade referencial das relações e presença de wasGeneratedBy/used/wasDerivedFrom.
    seen_rel_ids: set[str] = set()
    present_relations: set[ProvRelationKind] = set()
    relations_by_source: dict[str, dict[str, list[dict[str, str]]]] = {}
    for rel in ordered_relations:
        if rel.relation_id in seen_rel_ids:
            raise ProvRoCrateIntegrityError(
                f"Relação PROV-DM duplicada: '{rel.relation_id}'.",
                code=RealityEvalErrorCode.RO_CRATE_INVALID_STRUCTURE,
            )
        seen_rel_ids.add(rel.relation_id)
        if rel.source_id not in node_by_id or rel.target_id not in node_by_id:
            raise ProvRoCrateIntegrityError(
                f"Relação PROV-DM '{rel.relation_id}' referencia nó inexistente "
                f"(source={rel.source_id!r}, target={rel.target_id!r}).",
                code=RealityEvalErrorCode.RO_CRATE_DANGLING_REFERENCE,
            )
        present_relations.add(rel.relation)
        prop_name = f"prov:{rel.relation.value}"
        relations_by_source.setdefault(rel.source_id, {}).setdefault(prop_name, []).append(
            {"@id": rel.target_id}
        )

    missing_rels = REQUIRED_PROV_DM_RELATIONS - present_relations
    if missing_rels:
        raise ProvRoCrateIntegrityError(
            "Pacote PROV-DM exige as relações canônicas wasGeneratedBy, used e wasDerivedFrom; "
            f"ausentes={sorted(r.value for r in missing_rels)}.",
            code=RealityEvalErrorCode.PROV_DM_MISSING_CORE_RELATIONS,
        )

    # Montar @graph canônico do RO-Crate 1.3.
    graph_entries: list[dict[str, Any]] = [
        {
            "@id": RO_CRATE_METADATA_FILENAME,
            "@type": "CreativeWork",
            "about": {"@id": "./"},
            "conformsTo": {"@id": RO_CRATE_13_CONFORMS_TO},
        },
        {
            "@id": "./",
            "@type": "Dataset",
            "arkheBundleId": cleaned_bundle_id,
            "arkheProvenanceKind": provenance_kind.value,
            "arkheSchemaVersion": REALITY_EVAL_SCHEMA_VERSION,
            "conformsTo": {"@id": RO_CRATE_13_CONFORMS_TO},
            "datePublished": cleaned_ts,
            "description": cleaned_desc,
            "hasPart": [{"@id": node.node_id} for node in ordered_nodes],
            "name": cleaned_name,
        },
    ]

    for node in ordered_nodes:
        entry = node.to_ro_crate_entity()
        for prop_name, targets in sorted(relations_by_source.get(node.node_id, {}).items()):
            entry[prop_name] = targets
        graph_entries.append(entry)

    ro_crate_metadata: dict[str, Any] = {
        "@context": [RO_CRATE_13_CONTEXT, {"prov": PROV_DM_NAMESPACE}],
        "@graph": graph_entries,
    }
    manifest_digest = domain_sha256_jcs(RO_CRATE_PROV_BUNDLE_DOMAIN, ro_crate_metadata)

    evidence_graph = export_prov_bundle_to_evidence_graph(
        bundle_id=cleaned_bundle_id,
        provenance_kind=provenance_kind,
        nodes=ordered_nodes,
        relations=ordered_relations,
        manifest_digest=manifest_digest,
    )
    gai_payload = encode_gai(evidence_graph)
    decoded_graph = decode_gai(gai_payload)
    graph_digest = decoded_graph.canonical_digest()

    bundle = RoCrate13ProvBundle(
        bundle_id=cleaned_bundle_id,
        crate_name=cleaned_name,
        crate_description=cleaned_desc,
        provenance_kind=provenance_kind,
        created_at_utc=cleaned_ts,
        nodes=ordered_nodes,
        relations=ordered_relations,
        ro_crate_metadata=ro_crate_metadata,
        manifest_digest=manifest_digest,
        evidence_graph_gai=gai_payload,
        evidence_graph_digest=graph_digest,
    )
    verify_ro_crate_13_prov_bundle(bundle)
    return bundle


def verify_ro_crate_13_prov_bundle(
    bundle: RoCrate13ProvBundle,
    *,
    raw_metadata_json: str | None = None,
) -> str:
    """Audita integridade estrutural, semântica PROV-DM, digest JCS e roundtrip `.gai`."""
    if not isinstance(bundle, RoCrate13ProvBundle):
        raise ProvRoCrateIntegrityError(
            f"Esperado RoCrate13ProvBundle, recebido {type(bundle).__name__}.",
            code=RealityEvalErrorCode.RO_CRATE_INVALID_STRUCTURE,
        )

    if raw_metadata_json is not None:
        try:
            metadata = strict_json_loads(raw_metadata_json)
        except F01JcsCanonicalizationError as exc:
            raise ProvRoCrateIntegrityError(
                f"ro-crate-metadata.json inválido sob disciplina JSON estrita F0.1: {exc}",
                code=RealityEvalErrorCode.RO_CRATE_INVALID_STRUCTURE,
            ) from exc
    else:
        metadata = bundle.ro_crate_metadata

    if not isinstance(metadata, Mapping):
        raise ProvRoCrateIntegrityError(
            "Manifesto RO-Crate 1.3 deve ser um objeto JSON.",
            code=RealityEvalErrorCode.RO_CRATE_INVALID_STRUCTURE,
        )

    context = metadata.get("@context")
    has_13_context = context == RO_CRATE_13_CONTEXT or (
        isinstance(context, list) and RO_CRATE_13_CONTEXT in context
    )
    if not has_13_context:
        raise ProvRoCrateIntegrityError(
            f"Contexto RO-Crate inválido: esperado '{RO_CRATE_13_CONTEXT}'.",
            code=RealityEvalErrorCode.RO_CRATE_INVALID_VERSION,
        )

    graph = metadata.get("@graph")
    if not isinstance(graph, list) or len(graph) < 3:
        raise ProvRoCrateIntegrityError(
            "Manifesto RO-Crate 1.3 deve conter '@graph' com descritor, dataset raiz e nós PROV-DM.",
            code=RealityEvalErrorCode.RO_CRATE_INVALID_STRUCTURE,
        )

    entries_by_id: dict[str, Mapping[str, Any]] = {}
    for idx, item in enumerate(graph):
        if not isinstance(item, Mapping):
            raise ProvRoCrateIntegrityError(
                f"Entrada '@graph[{idx}]' deve ser um objeto JSON.",
                code=RealityEvalErrorCode.RO_CRATE_INVALID_STRUCTURE,
            )
        item_id = item.get("@id")
        if not isinstance(item_id, str) or not item_id.strip():
            raise ProvRoCrateIntegrityError(
                f"Entrada '@graph[{idx}]' sem '@id' válido.",
                code=RealityEvalErrorCode.RO_CRATE_INVALID_STRUCTURE,
            )
        if item_id in entries_by_id:
            raise ProvRoCrateIntegrityError(
                f"Identificador '@id' duplicado em '@graph': {item_id!r}.",
                code=RealityEvalErrorCode.RO_CRATE_INVALID_STRUCTURE,
            )
        entries_by_id[item_id] = item

    # Validar descritor ro-crate-metadata.json e dataset raiz ./.
    descriptor = entries_by_id.get(RO_CRATE_METADATA_FILENAME)
    root_dataset = entries_by_id.get("./")
    if descriptor is None or root_dataset is None:
        raise ProvRoCrateIntegrityError(
            "Manifesto RO-Crate 1.3 deve declarar 'ro-crate-metadata.json' e './'.",
            code=RealityEvalErrorCode.RO_CRATE_INVALID_STRUCTURE,
        )
    if descriptor.get("about") != {"@id": "./"}:
        raise ProvRoCrateIntegrityError(
            "Descritor ro-crate-metadata.json deve apontar 'about' para './'.",
            code=RealityEvalErrorCode.RO_CRATE_INVALID_STRUCTURE,
        )
    if descriptor.get("conformsTo") != {"@id": RO_CRATE_13_CONFORMS_TO}:
        raise ProvRoCrateIntegrityError(
            f"Descritor RO-Crate deve conformar com '{RO_CRATE_13_CONFORMS_TO}'.",
            code=RealityEvalErrorCode.RO_CRATE_INVALID_VERSION,
        )

    # Verificar integridade referencial de todas as relações PROV-DM e hasPart.
    has_part = root_dataset.get("hasPart")
    if not isinstance(has_part, list) or not has_part:
        raise ProvRoCrateIntegrityError(
            "Dataset raiz './' deve listar nós PROV-DM em 'hasPart'.",
            code=RealityEvalErrorCode.RO_CRATE_INVALID_STRUCTURE,
        )
    for part_ref in has_part:
        if not isinstance(part_ref, Mapping) or part_ref.get("@id") not in entries_by_id:
            raise ProvRoCrateIntegrityError(
                f"Referência órfã em './.hasPart': {part_ref!r}.",
                code=RealityEvalErrorCode.RO_CRATE_DANGLING_REFERENCE,
            )

    found_prov_kinds: set[str] = set()
    found_prov_rels: set[str] = set()
    prov_rel_props = {f"prov:{rel.value}" for rel in ProvRelationKind}

    for item_id, item in entries_by_id.items():
        if item_id in {RO_CRATE_METADATA_FILENAME, "./"}:
            continue
        raw_types = item.get("@type")
        type_list = raw_types if isinstance(raw_types, list) else [raw_types]
        for prov_kind in (ProvNodeKind.ENTITY, ProvNodeKind.ACTIVITY, ProvNodeKind.AGENT):
            if f"prov:{prov_kind.value}" in type_list:
                found_prov_kinds.add(prov_kind.value)
        for rel_prop in prov_rel_props:
            if rel_prop not in item:
                continue
            targets = item[rel_prop]
            if not isinstance(targets, list) or not targets:
                raise ProvRoCrateIntegrityError(
                    f"Propriedade '{rel_prop}' em '{item_id}' deve ser lista não vazia de referências.",
                    code=RealityEvalErrorCode.RO_CRATE_INVALID_STRUCTURE,
                )
            for target_ref in targets:
                if (
                    not isinstance(target_ref, Mapping)
                    or target_ref.get("@id") not in entries_by_id
                ):
                    raise ProvRoCrateIntegrityError(
                        f"Referência PROV-DM órfã em '{item_id}.{rel_prop}': {target_ref!r}.",
                        code=RealityEvalErrorCode.RO_CRATE_DANGLING_REFERENCE,
                    )
            found_prov_rels.add(rel_prop.removeprefix("prov:"))

    required_kinds = {
        k.value for k in (ProvNodeKind.ENTITY, ProvNodeKind.ACTIVITY, ProvNodeKind.AGENT)
    }
    if not required_kinds.issubset(found_prov_kinds):
        raise ProvRoCrateIntegrityError(
            f"Tipos PROV-DM obrigatórios ausentes em '@graph': {sorted(required_kinds - found_prov_kinds)}.",
            code=RealityEvalErrorCode.RO_CRATE_INVALID_STRUCTURE,
        )

    required_rel_names = {r.value for r in REQUIRED_PROV_DM_RELATIONS}
    if not required_rel_names.issubset(found_prov_rels):
        raise ProvRoCrateIntegrityError(
            f"Relações PROV-DM obrigatórias ausentes: {sorted(required_rel_names - found_prov_rels)}.",
            code=RealityEvalErrorCode.PROV_DM_MISSING_CORE_RELATIONS,
        )

    computed_digest = domain_sha256_jcs(RO_CRATE_PROV_BUNDLE_DOMAIN, metadata)
    if not hmac.compare_digest(computed_digest, bundle.manifest_digest):
        raise ProvRoCrateIntegrityError(
            "Digest SHA-256 JCS do manifesto RO-Crate 1.3 diverge do valor declarado (adulteração detectada).",
            code=RealityEvalErrorCode.RO_CRATE_DIGEST_MISMATCH,
        )

    if bundle.evidence_graph_gai is not None:
        decoded_graph = decode_gai(bundle.evidence_graph_gai)
        if bundle.evidence_graph_digest is not None and not hmac.compare_digest(
            decoded_graph.canonical_digest(), bundle.evidence_graph_digest
        ):
            raise ProvRoCrateIntegrityError(
                "Digest do EvidenceGraph (.gai) diverge do valor declarado no pacote RO-Crate.",
                code=RealityEvalErrorCode.RO_CRATE_DIGEST_MISMATCH,
            )

    return computed_digest


# =============================================================================
# ConsciousnessResearchExtension — Validador Epistêmico Estrito
# =============================================================================


def validate_consciousness_research_extension(
    extension: ConsciousnessResearchExtension,
) -> str:
    """Valida disciplina epistêmica estrita e retorna digest canônico da extensão."""
    if not isinstance(extension, ConsciousnessResearchExtension):
        raise PhenomenalClaimBlockedError(
            f"Esperado ConsciousnessResearchExtension, recebido {type(extension).__name__}.",
            code=RealityEvalErrorCode.INVALID_CONTRACT,
        )
    if extension.phenomenal_claim_asserted:
        raise PhenomenalClaimBlockedError(
            "Afirmações fenomenais são estritamente bloqueadas.",
            code=RealityEvalErrorCode.PHENOMENAL_CLAIM_BLOCKED,
        )
    combined_fields = (
        extension.research_question,
        extension.operational_hypothesis,
        extension.falsifiable_prediction,
        extension.ablation_or_test_protocol,
        extension.notes,
    )
    for text in combined_fields:
        markers = detect_phenomenal_markers(text)
        if markers:
            raise PhenomenalClaimBlockedError(
                f"Marcadores fenomenais proibidos detectados: {list(markers)}.",
                code=RealityEvalErrorCode.PHENOMENAL_CLAIM_BLOCKED,
            )
    if extension.epistemic_label not in {
        EpistemicDisciplineLabel.HIPOTESE,
        EpistemicDisciplineLabel.DERIVADO,
        EpistemicDisciplineLabel.SIMULATED_BENCHMARK,
        EpistemicDisciplineLabel.REFUTADO,
        EpistemicDisciplineLabel.NAO_DEMONSTRADO,
    }:
        raise PhenomenalClaimBlockedError(
            f"Rótulo epistêmico não permitido: {extension.epistemic_label!r}.",
            code=RealityEvalErrorCode.UNFALSIFIABLE_CLAIM_BLOCKED,
        )
    return extension.canonical_digest()


# =============================================================================
# Solucionador Determinístico OLS (Stdlib Pura) e Laboratório RC-LAB-001
# =============================================================================


def _solve_linear_system_3x3(
    matrix: list[list[float]],
    rhs: list[float],
) -> tuple[float, float, float]:
    """Resolve sistema linear 3x3 por eliminação de Gauss com pivoteamento parcial."""
    a = [row[:] + [rhs[idx]] for idx, row in enumerate(matrix)]
    n = 3
    for col in range(n):
        pivot_row = max(range(col, n), key=lambda r: abs(a[r][col]))
        if abs(a[pivot_row][col]) < 1e-12:
            raise RealityEvalContractError(
                "Sistema linear singular durante ajuste simbólico OLS.",
                code=RealityEvalErrorCode.INVALID_CONTRACT,
            )
        if pivot_row != col:
            a[col], a[pivot_row] = a[pivot_row], a[col]
        pivot = a[col][col]
        for j in range(col, n + 1):
            a[col][j] /= pivot
        for r in range(n):
            if r == col:
                continue
            factor = a[r][col]
            for j in range(col, n + 1):
                a[r][j] -= factor * a[col][j]
    return (a[0][3], a[1][3], a[2][3])


def _fit_constant_model(
    samples: Sequence[DataSample],
) -> tuple[float, Callable[[Mapping[str, float]], float]]:
    mean_y = sum(s.target for s in samples) / len(samples)
    return mean_y, lambda _features: mean_y


def _fit_linear_model(
    samples: Sequence[DataSample],
) -> tuple[float, float, Callable[[Mapping[str, float]], float]]:
    n = float(len(samples))
    sum_t = sum(s.feature_map()["t"] for s in samples)
    sum_y = sum(s.target for s in samples)
    sum_tt = sum(s.feature_map()["t"] ** 2 for s in samples)
    sum_ty = sum(s.feature_map()["t"] * s.target for s in samples)
    denom = n * sum_tt - sum_t * sum_t
    if abs(denom) < 1e-12:
        raise RealityEvalContractError(
            "Variância nula no tempo t impede ajuste linear.",
            code=RealityEvalErrorCode.INVALID_CONTRACT,
        )
    slope = (n * sum_ty - sum_t * sum_y) / denom
    intercept = (sum_y - slope * sum_t) / n
    return intercept, slope, lambda features: intercept + slope * features["t"]


def _fit_quadratic_free_fall_model(
    samples: Sequence[DataSample],
) -> tuple[float, float, float, Callable[[Mapping[str, float]], float]]:
    """Ajusta `y(t) = y0 + v0*t + 0.5*g*t^2` via OLS determinístico sobre o split de treino."""
    n = float(len(samples))
    s_t = 0.0
    s_t2 = 0.0
    s_t3 = 0.0
    s_t4 = 0.0
    s_y = 0.0
    s_ty = 0.0
    s_t2y = 0.0
    for sample in samples:
        t = sample.feature_map()["t"]
        t2 = t * t
        y = sample.target
        s_t += t
        s_t2 += t2
        s_t3 += t2 * t
        s_t4 += t2 * t2
        s_y += y
        s_ty += t * y
        s_t2y += t2 * y

    c0, c1, c2 = _solve_linear_system_3x3(
        [
            [n, s_t, s_t2],
            [s_t, s_t2, s_t3],
            [s_t2, s_t3, s_t4],
        ],
        [s_y, s_ty, s_t2y],
    )
    y0 = c0
    v0 = c1
    g_est = 2.0 * c2
    return (
        y0,
        v0,
        g_est,
        lambda features: y0 + v0 * features["t"] + 0.5 * g_est * (features["t"] ** 2),
    )


def _compute_rmse(
    samples: Sequence[DataSample],
    predictor: Callable[[Mapping[str, float]], float],
) -> float:
    sq_err = 0.0
    for sample in samples:
        diff = predictor(sample.feature_map()) - sample.target
        sq_err += diff * diff
    return math.sqrt(sq_err / len(samples))


def generate_rc_lab_001_synthetic_splits(
    *,
    seed: int = 20260401,
    train_size: int = 36,
    holdout_size: int = 18,
    noise_std: float = 0.05,
    y0_true: float = 100.0,
    v0_true: float = 2.5,
    g_true: float = -9.81,
) -> tuple[tuple[DataSample, ...], tuple[DataSample, ...]]:
    """Gera splits sintéticos disjuntos de queda livre estritamente marcados como `SIMULATED_BENCHMARK`."""
    if train_size < 6 or holdout_size < 4:
        raise RealityEvalContractError(
            "RC-LAB-001 exige ao menos 6 amostras de treino e 4 amostras de holdout.",
            code=RealityEvalErrorCode.INVALID_CONTRACT,
        )
    rng = random.Random(seed)
    total = train_size + holdout_size
    indices = list(range(total))
    rng.shuffle(indices)
    train_idx_set = set(indices[:train_size])

    train_samples: list[DataSample] = []
    holdout_samples: list[DataSample] = []
    for idx in range(total):
        t = round(0.15 * (idx + 1), 6)
        noise = rng.gauss(0.0, noise_std)
        y = round(y0_true + v0_true * t + 0.5 * g_true * (t * t) + noise, 8)
        sample = DataSample.create(
            sample_id=f"rc-lab-001-sample-{idx:03d}",
            features={"t": t},
            target=y,
            provenance_kind=DataProvenanceKind.SIMULATED_BENCHMARK,
        )
        if idx in train_idx_set:
            train_samples.append(sample)
        else:
            holdout_samples.append(sample)
    return tuple(train_samples), tuple(holdout_samples)


def run_rc_lab_001_symbolic_law_discovery(
    *,
    seed: int = 20260401,
    noise_std: float = 0.05,
    falsification_rmse_threshold: float = 0.50,
    recorded_at_utc: str = "2026-12-29T12:00:00Z",
) -> RcLab001Report:
    """Executa o laboratório inicial `RC-LAB-001` (*Symbolic Law Discovery*) em ciclo `RD-01..RD-04`.

    Garantias:
    - Todos os dados são estritamente marcados como `SIMULATED_BENCHMARK` (nunca `OBSERVATION`);
    - O split holdout é isolado criptograficamente em `HoldoutVault`;
    - Todas as hipóteses refutadas são gravadas no `NegativeEvidenceLedger` append-only;
    - Emite `RoCrate13ProvBundle` (`ro-crate-metadata.json` v1.3 + `PROV-DM`) e grafo `.gai`
      verificável via `encode_gai`/`decode_gai`.
    """
    timestamp = require_utc_timestamp(
        recorded_at_utc,
        field_name="rc_lab_001.recorded_at_utc",
    )
    threshold = require_finite_float(
        falsification_rmse_threshold,
        field_name="rc_lab_001.falsification_rmse_threshold",
    )
    if threshold <= 0.0:
        raise RealityEvalContractError(
            "Limiar de falsificação (falsification_rmse_threshold) deve ser positivo.",
            code=RealityEvalErrorCode.INVALID_CONTRACT,
        )

    provenance = DataProvenanceKind.SIMULATED_BENCHMARK
    train_samples, holdout_samples = generate_rc_lab_001_synthetic_splits(
        seed=seed,
        noise_std=noise_std,
    )
    vault = HoldoutVault(
        vault_id=f"{RC_LAB_001_ID}-vault-seed-{seed}",
        provenance_kind=provenance,
        train_samples=train_samples,
        holdout_samples=holdout_samples,
    )
    ledger = NegativeEvidenceLedger(ledger_id=f"{RC_LAB_001_ID}-negative-ledger-seed-{seed}")

    # RD-01: Formulação e ajuste de hipóteses simbólicas exclusivamente no split de treino.
    sealed_train = vault.training_samples()
    vault.assert_no_leakage(sealed_train)
    train_digest = vault.train_manifest.split_digest
    holdout_digest = vault.holdout_manifest.split_digest

    c_mean, const_pred = _fit_constant_model(sealed_train)
    l_a, l_b, linear_pred = _fit_linear_model(sealed_train)
    q_y0, q_v0, q_g, quad_pred = _fit_quadratic_free_fall_model(sealed_train)

    candidates: list[
        tuple[str, str, str, tuple[tuple[str, float], ...], Callable[[Mapping[str, float]], float]]
    ] = [
        (
            "H-CONST-01",
            "constant",
            f"y(t) = {c_mean:.4f}",
            (("c0", round(c_mean, 6)),),
            const_pred,
        ),
        (
            "H-LINEAR-02",
            "linear",
            f"y(t) = {l_a:.4f} + ({l_b:.4f})*t",
            (("a", round(l_a, 6)), ("b", round(l_b, 6))),
            linear_pred,
        ),
        (
            "H-FREEFALL-QUAD-03",
            "quadratic_free_fall",
            f"y(t) = {q_y0:.4f} + ({q_v0:.4f})*t + 0.5*({q_g:.4f})*t^2",
            (("g", round(q_g, 6)), ("v0", round(q_v0, 6)), ("y0", round(q_y0, 6))),
            quad_pred,
        ),
    ]

    rd01_record = TheoryRevisionRecord(
        revision_id=f"{RC_LAB_001_ID}-rd01-seed-{seed}",
        lab_id=RC_LAB_001_ID,
        phase=RevisionPhase.RD_01_HYPOTHESIS_FORMULATION,
        hypothesis_id="H-SUITE-01..03",
        hypothesis_expression="Família candidata: constante, linear e queda livre quadrática",
        status=HypothesisStatus.PROPOSED,
        provenance_kind=provenance,
        train_split_digest=train_digest,
        holdout_split_digest=holdout_digest,
        holdout_rmse=None,
        refuted_entry_ids=(),
        parent_revision_id=None,
        recorded_at_utc=timestamp,
        notes="Ajuste simbólico restrito ao split de treino selado (SIMULATED_BENCHMARK).",
    )

    # RD-02: Avaliação independente contra o HoldoutVault selado.
    evaluated: list[CandidateHypothesisEvaluation] = []
    for hyp_id, family, expr, params, predictor in candidates:
        train_rmse = _compute_rmse(sealed_train, predictor)
        holdout_rmse = vault.evaluate_on_holdout(
            predictor=predictor,
            used_train_split_digest=train_digest,
        )
        status = (
            HypothesisStatus.CORROBORATED_IN_SIMULATION
            if holdout_rmse <= threshold
            else HypothesisStatus.REFUTED
        )
        evaluated.append(
            CandidateHypothesisEvaluation(
                hypothesis_id=hyp_id,
                family=family,
                expression=expr,
                parameters=params,
                train_rmse=round(train_rmse, 8),
                holdout_rmse=round(holdout_rmse, 8),
                falsification_threshold=threshold,
                status=status,
                provenance_kind=provenance,
            )
        )

    best_candidate = min(evaluated, key=lambda item: item.holdout_rmse)
    rd02_record = TheoryRevisionRecord(
        revision_id=f"{RC_LAB_001_ID}-rd02-seed-{seed}",
        lab_id=RC_LAB_001_ID,
        phase=RevisionPhase.RD_02_INDEPENDENT_EVALUATION,
        hypothesis_id=best_candidate.hypothesis_id,
        hypothesis_expression=best_candidate.expression,
        status=best_candidate.status,
        provenance_kind=provenance,
        train_split_digest=train_digest,
        holdout_split_digest=holdout_digest,
        holdout_rmse=best_candidate.holdout_rmse,
        refuted_entry_ids=(),
        parent_revision_id=rd01_record.revision_id,
        recorded_at_utc=timestamp,
        notes="Avaliação independente no HoldoutVault selado concluída sem vazamento.",
    )

    # RD-03: Registro obrigatório e irrevogável de hipóteses refutadas no NegativeEvidenceLedger.
    refuted_ids: list[str] = []
    for idx, item in enumerate(evaluated):
        if item.status is HypothesisStatus.REFUTED:
            entry = ledger.append_refutation(
                entry_id=f"{RC_LAB_001_ID}-neg-{idx:02d}-{item.hypothesis_id}",
                hypothesis_id=item.hypothesis_id,
                hypothesis_expression=item.expression,
                refutation_reason=(
                    f"Holdout RMSE ({item.holdout_rmse:.6f}) excedeu limiar de falsificação "
                    f"({item.falsification_threshold:.6f})."
                ),
                observed_error=item.holdout_rmse,
                falsification_threshold=item.falsification_threshold,
                holdout_split_digest=holdout_digest,
                provenance_kind=provenance,
                recorded_at_utc=timestamp,
            )
            refuted_ids.append(entry.entry_id)

    ledger_head = ledger.verify_chain()
    rd03_record = TheoryRevisionRecord(
        revision_id=f"{RC_LAB_001_ID}-rd03-seed-{seed}",
        lab_id=RC_LAB_001_ID,
        phase=RevisionPhase.RD_03_REFUTATION_RECORDING,
        hypothesis_id=best_candidate.hypothesis_id,
        hypothesis_expression=best_candidate.expression,
        status=best_candidate.status,
        provenance_kind=provenance,
        train_split_digest=train_digest,
        holdout_split_digest=holdout_digest,
        holdout_rmse=best_candidate.holdout_rmse,
        refuted_entry_ids=tuple(refuted_ids),
        parent_revision_id=rd02_record.revision_id,
        recorded_at_utc=timestamp,
        notes=f"{len(refuted_ids)} hipóteses refutadas preservadas no NegativeEvidenceLedger.",
    )

    # RD-04: Revisão teórica final e emissão do pacote PROV-DM / RO-Crate 1.3 + .gai.
    rd04_record = TheoryRevisionRecord(
        revision_id=f"{RC_LAB_001_ID}-rd04-seed-{seed}",
        lab_id=RC_LAB_001_ID,
        phase=RevisionPhase.RD_04_THEORY_REVISION,
        hypothesis_id=best_candidate.hypothesis_id,
        hypothesis_expression=best_candidate.expression,
        status=best_candidate.status,
        provenance_kind=provenance,
        train_split_digest=train_digest,
        holdout_split_digest=holdout_digest,
        holdout_rmse=best_candidate.holdout_rmse,
        refuted_entry_ids=tuple(refuted_ids),
        parent_revision_id=rd03_record.revision_id,
        recorded_at_utc=timestamp,
        notes=(
            "Lei simbólica corroborada apenas em SIMULATED_BENCHMARK; "
            "não promovida a OBSERVATION empírica."
        ),
    )

    revision_records = (rd01_record, rd02_record, rd03_record, rd04_record)

    prov_nodes = (
        ProvNodeRecord(
            node_id="#agent-arkhe-reality-eval",
            prov_kind=ProvNodeKind.AGENT,
            name="Arkhe Reality Evaluation Engine (RC-LAB-001)",
            schema_type="SoftwareApplication",
            attributes=(("lab_id", RC_LAB_001_ID), ("seed", seed)),
        ),
        ProvNodeRecord(
            node_id="#entity-train-split",
            prov_kind=ProvNodeKind.ENTITY,
            name="RC-LAB-001 Synthetic Train Split (SIMULATED_BENCHMARK)",
            schema_type="Dataset",
            content_digest=train_digest,
            attributes=(
                ("provenance_kind", provenance.value),
                ("sample_count", vault.train_manifest.sample_count),
            ),
        ),
        ProvNodeRecord(
            node_id="#entity-holdout-split",
            prov_kind=ProvNodeKind.ENTITY,
            name="RC-LAB-001 Sealed Holdout Split (SIMULATED_BENCHMARK)",
            schema_type="Dataset",
            content_digest=holdout_digest,
            attributes=(
                ("provenance_kind", provenance.value),
                ("sample_count", vault.holdout_manifest.sample_count),
            ),
        ),
        ProvNodeRecord(
            node_id="#activity-rd01-rd04-cycle",
            prov_kind=ProvNodeKind.ACTIVITY,
            name="Symbolic Law Discovery Cycle RD-01..RD-04",
            schema_type="CreateAction",
            attributes=(
                ("phases", "RD-01,RD-02,RD-03,RD-04"),
                ("vault_seal_digest", vault.vault_seal_digest),
            ),
        ),
        ProvNodeRecord(
            node_id="#entity-negative-evidence-ledger",
            prov_kind=ProvNodeKind.ENTITY,
            name="Append-Only Negative Evidence Ledger",
            schema_type="Dataset",
            content_digest=ledger_head,
            attributes=(("refuted_count", len(refuted_ids)),),
        ),
        ProvNodeRecord(
            node_id="#entity-revised-symbolic-law",
            prov_kind=ProvNodeKind.ENTITY,
            name=f"Revised Symbolic Law: {best_candidate.expression}",
            schema_type="CreativeWork",
            content_digest=rd04_record.canonical_digest(),
            attributes=(
                ("holdout_rmse", best_candidate.holdout_rmse),
                ("hypothesis_id", best_candidate.hypothesis_id),
                ("provenance_kind", provenance.value),
                ("status", best_candidate.status.value),
            ),
        ),
    )

    prov_relations = (
        ProvRelationRecord(
            relation_id="rel-01-used-train",
            relation=ProvRelationKind.USED,
            source_id="#activity-rd01-rd04-cycle",
            target_id="#entity-train-split",
        ),
        ProvRelationRecord(
            relation_id="rel-02-used-holdout",
            relation=ProvRelationKind.USED,
            source_id="#activity-rd01-rd04-cycle",
            target_id="#entity-holdout-split",
        ),
        ProvRelationRecord(
            relation_id="rel-03-associated-agent",
            relation=ProvRelationKind.WAS_ASSOCIATED_WITH,
            source_id="#activity-rd01-rd04-cycle",
            target_id="#agent-arkhe-reality-eval",
        ),
        ProvRelationRecord(
            relation_id="rel-04-generated-ledger",
            relation=ProvRelationKind.WAS_GENERATED_BY,
            source_id="#entity-negative-evidence-ledger",
            target_id="#activity-rd01-rd04-cycle",
        ),
        ProvRelationRecord(
            relation_id="rel-05-generated-law",
            relation=ProvRelationKind.WAS_GENERATED_BY,
            source_id="#entity-revised-symbolic-law",
            target_id="#activity-rd01-rd04-cycle",
        ),
        ProvRelationRecord(
            relation_id="rel-06-derived-from-train",
            relation=ProvRelationKind.WAS_DERIVED_FROM,
            source_id="#entity-revised-symbolic-law",
            target_id="#entity-train-split",
        ),
        ProvRelationRecord(
            relation_id="rel-07-derived-from-ledger",
            relation=ProvRelationKind.WAS_DERIVED_FROM,
            source_id="#entity-revised-symbolic-law",
            target_id="#entity-negative-evidence-ledger",
        ),
    )

    bundle = build_ro_crate_13_prov_bundle(
        bundle_id=f"{RC_LAB_001_ID}-prov-bundle-seed-{seed}",
        crate_name=f"{RC_LAB_001_ID}: {RC_LAB_001_NAME}",
        crate_description=(
            "Pacote PROV-DM / RO-Crate 1.3 do laboratório RC-LAB-001 executado sobre "
            "dados sintéticos SIMULATED_BENCHMARK com holdout selado e ledger append-only."
        ),
        provenance_kind=provenance,
        created_at_utc=timestamp,
        nodes=prov_nodes,
        relations=prov_relations,
    )

    if bundle.evidence_graph_gai is None or bundle.evidence_graph_digest is None:
        raise ProvRoCrateIntegrityError(
            "Pacote RO-Crate 1.3 não emitiu grafo EvidenceGraph (.gai) verificável.",
            code=RealityEvalErrorCode.RO_CRATE_INVALID_STRUCTURE,
        )

    return RcLab001Report(
        lab_id=RC_LAB_001_ID,
        seed=seed,
        provenance_kind=provenance,
        vault_seal_digest=vault.verify_seal(),
        train_split_digest=train_digest,
        holdout_split_digest=holdout_digest,
        discovered_hypothesis=best_candidate,
        evaluated_hypotheses=tuple(evaluated),
        revision_records=revision_records,
        negative_evidence_entries=ledger.entries(),
        negative_ledger_head_digest=ledger_head,
        ro_crate_bundle=bundle,
        evidence_graph_gai=bundle.evidence_graph_gai,
        evidence_graph_digest=bundle.evidence_graph_digest,
    )


__all__ = [
    "HoldoutVault",
    "NegativeEvidenceLedger",
    "build_ro_crate_13_prov_bundle",
    "export_prov_bundle_to_evidence_graph",
    "generate_rc_lab_001_synthetic_splits",
    "run_rc_lab_001_symbolic_law_discovery",
    "validate_consciousness_research_extension",
    "verify_ro_crate_13_prov_bundle",
]
