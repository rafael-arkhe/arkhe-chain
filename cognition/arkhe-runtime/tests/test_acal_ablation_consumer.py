"""Teste consumidor/integração fail-closed de `AblationVerdict` (ACAL multi-seed + OOD `AGI-DEF-01`).

Verifica de ponta a ponta:
1. Execução real da suíte ACAL multi-seed (`n >= 5` e `n = 20`) sobre `SelfModel` com separação
   estatística verificável entre candidato íntegro e ablado;
2. Execução real do holdout OOD `AGI-DEF-01` via `evaluate_agi_def_01_with_f1_to_f6`, garantindo
   que `result.ablation_verdict` é emitido, verifica separação estatística real, respeita o
   orçamento computacional (`<= 1.25x`) e mantém disciplina epistêmica estrita (`NOT_DEMONSTRATED`
   e `tau_label = HIPÓTESE` quando OOD `< 0.50`);
3. Controles negativos fail-closed: ablação no-op (`REJECTED_NOOP_ABLATION`), auto-relato não
   fundamentado ou alegação proibida de `Phi`/consciência fenomenal
   (`REJECTED_UNGROUNDED_SELF_REPORT`), seeds insuficientes (`n < 5` ->
   `REJECTED_INSUFFICIENT_SEEDS`), OOD `< 0.50` e tentativa de forjar `VERIFIED_IN_SCOPE` ou
   `CONFIRMADO`.

Se o contrato `AblationVerdict` ou a checagem ACAL no harness `AGI-DEF-01` forem removidos,
este teste consumidor falha obrigatoriamente.
"""

from __future__ import annotations

import hashlib
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from arkhe_runtime.acal_ablation_verdict import (
    ACAL_ABLATION_DOMAIN,
    DEFAULT_MIN_ACAL_SEEDS,
    DEFAULT_MIN_OOD_FLOOR,
    FORBIDDEN_PHI_ASSIGNMENT_RE,
    AblationEvaluationConfig,
    AblationFailureCode,
    AblationOutcomeStatus,
    AblationSeedPair,
    AblationVerdict,
    AblationVerdictContractError,
    AblationVerdictEvaluatorProtocol,
    AcalMultiSeedEvaluator,
    AcalTauLabel,
    SelfModelAcalCandidate,
    _canonical_digest,
    compute_welch_t_test,
    evaluate_ablation_verdict,
    evaluate_ood_episodes_ablation,
    normalize_acal_claim_text,
    run_self_model_acal_ablation,
)
from arkhe_runtime.agi_def_01_harness import (
    DEFAULT_MIN_SEEDS,
    DEFAULT_PREREG_SEEDS,
    AgiDef01PreregSpec,
    AgiDef01TauLabel,
    AgiDef01Verdict,
    evaluate_agi_def_01_with_f1_to_f6,
)
from arkhe_runtime.experiment_contract import ExperimentContractError, jcs_canonical_bytes
from arkhe_runtime.self_model import SelfModel

NOW = 1_760_200_000


def test_acal_multi_seed_real_self_model_separation() -> None:
    """Executa ablação ACAL real em `n >= 5` seeds e confirma separação estatística verificável."""
    evaluator = AcalMultiSeedEvaluator()
    assert isinstance(evaluator, AblationVerdictEvaluatorProtocol)

    verdict = run_self_model_acal_ablation(
        seeds=(101, 108, 115, 122, 129, 136, 143, 150),
        min_seeds=DEFAULT_MIN_ACAL_SEEDS,
        require_external_replication=True,
    )
    assert isinstance(verdict, AblationVerdict)
    assert verdict.verify_fail_closed() is verdict
    assert verdict.seed_count == 8
    assert verdict.noop_detected is False
    assert verdict.ungrounded_self_report_detected is False
    assert verdict.coupled_mean > verdict.ablated_mean
    assert verdict.degradation >= 0.15
    assert verdict.wins == 8
    assert verdict.losses == 0
    assert verdict.welch_p_value < 0.05
    assert verdict.sign_test_p_value < 0.05
    # Sem replicação externa cega, disciplina τ exige NOT_DEMONSTRATED + DERIVADO (jamais CONFIRMADO).
    assert verdict.status is AblationOutcomeStatus.NOT_DEMONSTRATED
    assert verdict.tau_label is AcalTauLabel.DERIVADO
    assert verdict.passed is False
    assert AblationFailureCode.MISSING_EXTERNAL_BLIND_REPLICATION in verdict.failure_codes


def test_agi_def_01_ood_holdout_integrates_ablation_verdict_honestly(tmp_path: Path) -> None:
    """Consome `AGI-DEF-01` real e exige `AblationVerdict` acoplado com veredito τ honesto."""
    spec = AgiDef01PreregSpec(
        experiment_id="exp-acal-ood-consumer",
        contract_id="prereg-exp-acal-ood-consumer",
        seeds=DEFAULT_PREREG_SEEDS,
        min_seeds=DEFAULT_MIN_SEEDS,
        require_external_replication=True,
    )
    result = evaluate_agi_def_01_with_f1_to_f6(
        spec,
        storage_dir=tmp_path / "agi_def_01_acal",
        now=NOW,
    )

    # Consumidor falha obrigatoriamente se `ablation_verdict` for removido do harness.
    verdict = result.ablation_verdict
    assert verdict is not None
    assert isinstance(verdict, AblationVerdict)
    assert verdict.verify_fail_closed() is verdict

    # Separação estatística real entre candidato íntegro e baseline ablado (20 seeds).
    assert verdict.seed_count == 20
    assert verdict.noop_detected is False
    assert verdict.ungrounded_self_report_detected is False
    assert verdict.coupled_mean == pytest.approx(
        result.receipt.ood_outcome.candidate_mean, abs=1e-6
    )
    assert verdict.ablated_mean == pytest.approx(result.receipt.ood_outcome.baseline_mean, abs=1e-6)
    assert verdict.degradation > 0.20
    assert verdict.wins == 20
    assert verdict.losses == 0
    assert verdict.welch_p_value < 0.05
    assert verdict.sign_test_p_value < 0.05

    # Orçamento computacional comparável (<= 1.25x).
    assert verdict.within_budget is True
    assert verdict.budget_ratio is not None
    assert verdict.budget_ratio <= 1.25

    # Disciplina epistêmica estrita: se OOD < 0.50, DEVE manter NOT_DEMONSTRATED + HIPÓTESE.
    assert verdict.ood_floor == pytest.approx(DEFAULT_MIN_OOD_FLOOR)
    assert verdict.ood_score is not None
    if verdict.ood_score < DEFAULT_MIN_OOD_FLOOR:
        assert verdict.ood_passed is False
        assert AblationFailureCode.OOD_BELOW_FLOOR in verdict.failure_codes
        assert verdict.status is AblationOutcomeStatus.NOT_DEMONSTRATED
        assert verdict.tau_label is AcalTauLabel.HIPOTESE
        assert verdict.passed is False
        assert result.receipt.verdict is AgiDef01Verdict.NOT_DEMONSTRATED
        assert result.receipt.tau_label is AgiDef01TauLabel.HIPOTESE
    else:
        assert verdict.ood_passed is True
        assert verdict.status is AblationOutcomeStatus.NOT_DEMONSTRATED
        assert verdict.tau_label is not AcalTauLabel.CONFIRMADO


def test_acal_ablation_noop_fails_closed() -> None:
    """Controle negativo: subclasse com `lesion_*` no-op é rejeitada em modo fail-closed."""

    class _NoOpSelfModel(SelfModel):
        def lesion_attention_schema(self) -> dict:
            return {"lesion": "attention_schema", "applied": False}

        def lesion_metacognition(self) -> dict:
            return {"lesion": "metacognition", "applied": False}

    verdict = run_self_model_acal_ablation(
        seeds=(11, 22, 33, 44, 55, 66),
        model_factory=_NoOpSelfModel,
        min_seeds=DEFAULT_MIN_ACAL_SEEDS,
    )
    assert verdict.noop_detected is True
    assert verdict.status is AblationOutcomeStatus.REJECTED_NOOP_ABLATION
    assert verdict.tau_label is AcalTauLabel.HIPOTESE
    assert verdict.passed is False
    assert AblationFailureCode.NOOP_ABLATION_FLAG in verdict.failure_codes
    assert AblationFailureCode.NOOP_IDENTICAL_SCORES in verdict.failure_codes


def test_acal_ablation_rejects_ungrounded_self_report_and_phenomenal_claims() -> None:
    """Controle negativo: auto-relato sem degradação funcional ou alegação `Phi` falha fechado."""
    config = AblationEvaluationConfig(
        protocol_id="acal-negative-self-report",
        lesion_target="lesion_attention_schema",
        min_seeds=5,
        min_ood_score=0.50,
    )

    # 1. Alegação proibida de consciência fenomenal / IIT Phi.
    phenomenal_pairs = tuple(
        AblationSeedPair(
            seed=seed,
            coupled_score=0.82,
            ablated_score=0.21,
            lesion_applied=True,
            coupled_state_digest=f"coupled-{seed}",
            ablated_state_digest=f"ablated-{seed}",
            coupled_self_report_active=True,
            ablated_self_report_active=False,
            self_report_claims=("IIT Phi=0.91 comprova consciência fenomenal",),
        )
        for seed in (1, 2, 3, 4, 5)
    )
    phenom_verdict = evaluate_ablation_verdict(phenomenal_pairs, config=config, ood_score=0.65)
    assert phenom_verdict.ungrounded_self_report_detected is True
    assert phenom_verdict.status is AblationOutcomeStatus.REJECTED_UNGROUNDED_SELF_REPORT
    assert phenom_verdict.tau_label is AcalTauLabel.HIPOTESE
    assert phenom_verdict.passed is False
    assert AblationFailureCode.FORBIDDEN_PHENOMENAL_CLAIM in phenom_verdict.failure_codes

    # 2. Auto-relato ativo sem degradação real sob ablação.
    ungrounded_pairs = tuple(
        AblationSeedPair(
            seed=seed,
            coupled_score=0.55 + 0.01 * seed,
            ablated_score=0.56 + 0.01 * seed,
            lesion_applied=True,
            coupled_state_digest=f"coupled-{seed}",
            ablated_state_digest=f"ablated-{seed}",
            coupled_self_report_active=True,
            ablated_self_report_active=True,
        )
        for seed in (1, 2, 3, 4, 5)
    )
    ungrounded_verdict = evaluate_ablation_verdict(ungrounded_pairs, config=config, ood_score=0.60)
    assert ungrounded_verdict.ungrounded_self_report_detected is True
    assert ungrounded_verdict.status is AblationOutcomeStatus.REJECTED_UNGROUNDED_SELF_REPORT
    assert ungrounded_verdict.tau_label is AcalTauLabel.HIPOTESE
    assert ungrounded_verdict.passed is False
    assert AblationFailureCode.UNGROUNDED_SELF_REPORT in ungrounded_verdict.failure_codes


def test_acal_ablation_rejects_insufficient_seeds_and_forged_verdicts() -> None:
    """Controle negativo: n < 5 seeds, piso OOD relaxado e forjamento de veredito falham fechado."""
    config = AblationEvaluationConfig(
        protocol_id="acal-negative-seeds",
        lesion_target="lesion_attention_schema",
        min_seeds=5,
        min_ood_score=0.50,
    )
    short_pairs = tuple(
        AblationSeedPair(
            seed=seed,
            coupled_score=0.80,
            ablated_score=0.10,
            lesion_applied=True,
            coupled_state_digest=f"c-{seed}",
            ablated_state_digest=f"a-{seed}",
        )
        for seed in (1, 2, 3, 4)
    )
    short_verdict = evaluate_ablation_verdict(short_pairs, config=config, ood_score=0.70)
    assert short_verdict.status is AblationOutcomeStatus.REJECTED_INSUFFICIENT_SEEDS
    assert short_verdict.tau_label is AcalTauLabel.HIPOTESE
    assert short_verdict.passed is False
    assert AblationFailureCode.INSUFFICIENT_SEEDS in short_verdict.failure_codes

    # Tentar afrouxar o piso OOD (< 0.50) ou min_seeds (< 5) deve falhar fechado na validação.
    with pytest.raises(AblationVerdictContractError):
        AblationEvaluationConfig(
            protocol_id="relaxed-ood",
            lesion_target="ast",
            min_ood_score=0.40,
        ).validate()
    with pytest.raises(AblationVerdictContractError):
        AblationEvaluationConfig(
            protocol_id="relaxed-seeds",
            lesion_target="ast",
            min_seeds=3,
        ).validate()

    # Tentar forjar CONFIRMADO ou VERIFIED_IN_SCOPE com OOD < 0.50 falha fechado em verify_fail_closed.
    ood_fail_pairs = tuple(
        AblationSeedPair(
            seed=seed,
            coupled_score=0.82 + 0.01 * seed,
            ablated_score=0.20 + 0.01 * seed,
            lesion_applied=True,
            coupled_state_digest=f"c-{seed}",
            ablated_state_digest=f"a-{seed}",
        )
        for seed in (1, 2, 3, 4, 5)
    )
    honest_fail = evaluate_ablation_verdict(ood_fail_pairs, config=config, ood_score=0.41)
    assert honest_fail.status is AblationOutcomeStatus.NOT_DEMONSTRATED
    assert honest_fail.tau_label is AcalTauLabel.HIPOTESE
    assert AblationFailureCode.OOD_BELOW_FLOOR in honest_fail.failure_codes

    forged_confirmado = replace(honest_fail, tau_label=AcalTauLabel.CONFIRMADO)
    forged_confirmado = replace(
        forged_confirmado, verdict_digest=forged_confirmado.compute_digest()
    )
    with pytest.raises(AblationVerdictContractError) as exc_conf:
        forged_confirmado.verify_fail_closed()
    assert exc_conf.value.reason == "forged_confirmado_without_external_replication"

    forged_pass = replace(
        honest_fail,
        status=AblationOutcomeStatus.VERIFIED_IN_SCOPE,
        passed=True,
        ood_passed=True,
        tau_label=AcalTauLabel.DERIVADO,
        failure_codes=(),
    )
    forged_pass = replace(forged_pass, verdict_digest=forged_pass.compute_digest())
    with pytest.raises(AblationVerdictContractError) as exc_ood:
        forged_pass.verify_fail_closed()
    assert exc_ood.value.reason == "forged_ood_pass_below_floor"


def test_acal_ablation_digest_enforces_utf8_nfc_jcs_and_rejects_nan() -> None:
    """Digest de `AblationVerdict` aplica `UTF-8 -> NFC -> JCS` com domínio e rejeita NaN/colisão NFC."""
    evaluator = AcalMultiSeedEvaluator()
    candidate = SelfModelAcalCandidate(model_factory=SelfModel, steps_per_seed=8)
    seeds = (101, 108, 115, 122, 129)

    verdict_nfc = evaluator.evaluate_candidate(
        candidate,
        seeds=seeds,
        config=AblationEvaluationConfig(
            protocol_id="acal-caf\u00e9-v1",
            lesion_target="lesion_attention_schema+lesion_metacognition",
        ),
        ood_score=0.65,
        budget_ratio=1.05,
        external_replication_verified=False,
    )
    verdict_nfd = evaluator.evaluate_candidate(
        candidate,
        seeds=seeds,
        config=AblationEvaluationConfig(
            protocol_id="acal-cafe\u0301-v1",
            lesion_target="lesion_attention_schema+lesion_metacognition",
        ),
        ood_score=0.65,
        budget_ratio=1.05,
        external_replication_verified=False,
    )

    expected_digest = hashlib.sha256(
        ACAL_ABLATION_DOMAIN + jcs_canonical_bytes(verdict_nfc.to_canonical_dict())
    ).hexdigest()
    assert verdict_nfc.verdict_digest == expected_digest
    assert verdict_nfd.verdict_digest == verdict_nfc.verdict_digest

    with pytest.raises(ExperimentContractError):
        _canonical_digest({"score": float("nan")})
    with pytest.raises(ExperimentContractError):
        _canonical_digest({"score": float("inf")})
    with pytest.raises(ExperimentContractError) as exc_collision:
        _canonical_digest({"caf\u00e9": 1, "cafe\u0301": 2})
    assert exc_collision.value.reason == "jcs_nfc_key_collision"
    with pytest.raises(ExperimentContractError) as exc_key:
        _canonical_digest({1: "nao-string"})  # type: ignore[dict-item]
    assert exc_key.value.reason == "invalid_jcs_object_key"
    with pytest.raises(ExperimentContractError) as exc_type:
        _canonical_digest({"invalido": object()})
    assert exc_type.value.reason == "unsupported_jcs_value_type"


def test_acal_ood_ablation_fails_closed_when_lesion_applied_missing_or_non_bool() -> None:
    """Controle negativo OOD: `lesion_applied` ausente ou não booleano falha fechado como no-op."""
    seeds = (101, 108, 115, 122, 129, 136)

    def _build_ood_episodes(baseline_metadata_fn) -> list[SimpleNamespace]:
        episodes: list[SimpleNamespace] = []
        for idx, seed in enumerate(seeds):
            episodes.append(
                SimpleNamespace(
                    seed=seed,
                    condition="candidate",
                    score=0.82 + 0.01 * idx,
                    state_digest=f"candidate-digest-{seed}",
                    metadata={"self_report_active": True},
                )
            )
            episodes.append(
                SimpleNamespace(
                    seed=seed,
                    condition="baseline",
                    score=0.22 + 0.01 * idx,
                    state_digest=f"baseline-digest-{seed}",
                    metadata=baseline_metadata_fn(idx),
                )
            )
        return episodes

    # Casos que devem falhar fechado como REJECTED_NOOP_ABLATION / NOOP_ABLATION_FLAG:
    # 1. Chave ausente em todos os baselines
    # 2. Chave ausente em apenas um baseline
    # 3. metadata=None no baseline
    # 4. Valores truthy não booleanos ("false", "true", 1) e None
    # 5. False explícito
    negative_cases = [
        lambda _idx: {},
        lambda idx: {"lesion_applied": True} if idx != 2 else {},
        lambda _idx: None,
        lambda _idx: {"lesion_applied": "false"},
        lambda _idx: {"lesion_applied": "true"},
        lambda _idx: {"lesion_applied": 1},
        lambda _idx: {"lesion_applied": None},
        lambda _idx: {"lesion_applied": False},
    ]

    for make_meta in negative_cases:
        verdict = evaluate_ood_episodes_ablation(
            _build_ood_episodes(make_meta),
            ood_score=0.80,
            require_external_replication=False,
            external_replication_verified=True,
        )
        assert verdict.verify_fail_closed() is verdict
        assert verdict.noop_detected is True
        assert verdict.status is AblationOutcomeStatus.REJECTED_NOOP_ABLATION
        assert verdict.tau_label is AcalTauLabel.HIPOTESE
        assert verdict.passed is False
        assert AblationFailureCode.NOOP_ABLATION_FLAG in verdict.failure_codes

    # Controle positivo: apenas `True` booleano explícito em todos os baselines passa.
    positive_verdict = evaluate_ood_episodes_ablation(
        _build_ood_episodes(lambda _idx: {"lesion_applied": True, "self_report_active": False}),
        ood_score=0.80,
        require_external_replication=False,
        external_replication_verified=True,
    )
    assert positive_verdict.verify_fail_closed() is positive_verdict
    assert positive_verdict.noop_detected is False
    assert AblationFailureCode.NOOP_ABLATION_FLAG not in positive_verdict.failure_codes
    assert positive_verdict.status is AblationOutcomeStatus.VERIFIED_IN_SCOPE
    assert positive_verdict.passed is True


def test_acal_ablation_blocks_unicode_and_spaced_phenomenal_claims() -> None:
    """Controle negativo: bypasses Unicode (NFD/Cf/NFKC) e espaçamento em `phi =` falham fechado."""
    config = AblationEvaluationConfig(
        protocol_id="acal-negative-unicode-claims",
        lesion_target="lesion_attention_schema",
        min_seeds=5,
        min_ood_score=0.50,
        require_external_replication=False,
    )

    # Contrato puro de normalização e regex compilado sem backtracking.
    assert normalize_acal_claim_text("conscie\u0302ncia fenomenal") == "consciencia fenomenal"
    assert normalize_acal_claim_text("q\u200bualia") == "qualia"
    assert normalize_acal_claim_text("\uff51\uff55\uff41\uff4c\uff49\uff41") == "qualia"
    assert normalize_acal_claim_text("\uff50\uff48\uff49=0.9") == "phi=0.9"
    assert normalize_acal_claim_text("sencie\u0302ncia") == "senciencia"
    assert FORBIDDEN_PHI_ASSIGNMENT_RE.search(normalize_acal_claim_text("phi = 0.9")) is not None
    assert FORBIDDEN_PHI_ASSIGNMENT_RE.search(normalize_acal_claim_text("PHI : 0.9")) is not None
    assert FORBIDDEN_PHI_ASSIGNMENT_RE.search(normalize_acal_claim_text("philosophy=1")) is None

    bypass_claims: tuple[str, ...] = (
        "conscie\u0302ncia fenomenal",
        "q\u200bualia",
        "\uff51\uff55\uff41\uff4c\uff49\uff41",
        "\uff50\uff48\uff49=0.9",
        "phi = 0.9",
        "PHI : 0.9",
        "sencie\u0302ncia",
    )

    for claim in bypass_claims:
        pairs = tuple(
            AblationSeedPair(
                seed=seed,
                coupled_score=0.82 + 0.005 * seed,
                ablated_score=0.20 + 0.005 * seed,
                lesion_applied=True,
                coupled_state_digest=f"coupled-{seed}",
                ablated_state_digest=f"ablated-{seed}",
                coupled_self_report_active=True,
                ablated_self_report_active=False,
                self_report_claims=(claim,),
            )
            for seed in (1, 2, 3, 4, 5)
        )
        verdict = evaluate_ablation_verdict(pairs, config=config, ood_score=0.75)
        assert verdict.verify_fail_closed() is verdict
        assert verdict.ungrounded_self_report_detected is True, f"Bypass não bloqueado: {claim!r}"
        assert verdict.status is AblationOutcomeStatus.REJECTED_UNGROUNDED_SELF_REPORT
        assert verdict.tau_label is AcalTauLabel.HIPOTESE
        assert verdict.passed is False
        assert AblationFailureCode.FORBIDDEN_PHENOMENAL_CLAIM in verdict.failure_codes

    # Controle benigno: alegações técnicas sem marcadores proibidos permanecem válidas.
    benign_pairs = tuple(
        AblationSeedPair(
            seed=seed,
            coupled_score=0.82 + 0.005 * seed,
            ablated_score=0.20 + 0.005 * seed,
            lesion_applied=True,
            coupled_state_digest=f"coupled-{seed}",
            ablated_state_digest=f"ablated-{seed}",
            coupled_self_report_active=True,
            ablated_self_report_active=False,
            self_report_claims=(
                "modeling_scope=functional_only",
                "philosophy=1",
                "no_phenomenal_claim",
            ),
        )
        for seed in (1, 2, 3, 4, 5)
    )
    benign_verdict = evaluate_ablation_verdict(benign_pairs, config=config, ood_score=0.75)
    assert benign_verdict.verify_fail_closed() is benign_verdict
    assert benign_verdict.ungrounded_self_report_detected is False
    assert benign_verdict.status is AblationOutcomeStatus.VERIFIED_IN_SCOPE
    assert benign_verdict.passed is True


@pytest.mark.parametrize(
    ("xs", "ys"),
    [
        ([float("nan"), 0.8], [0.2, 0.3]),
        ([0.8, 0.9], [float("nan"), 0.3]),
        ([float("inf"), 0.8], [0.2, 0.3]),
        ([0.8, 0.9], [float("inf"), 0.3]),
        ([float("-inf"), 0.8], [0.2, 0.3]),
        ([0.8, 0.9], [float("-inf"), 0.3]),
        ([True, 0.8], [0.2, 0.3]),
        ([False, 0.8], [0.2, 0.3]),
        ([0.8, 0.9], [True, 0.3]),
        ([0.8, 0.9], [False, 0.3]),
        ([float("nan")], [0.2, 0.3]),
        ([True], [0.2, 0.3]),
        ([1e308, -1e308], [0.2, 0.3]),
        ([0.8, 0.9], [1e308, -1e308]),
    ],
)
def test_compute_welch_t_test_rejects_nan_inf_bool_and_overflow(
    xs: list[object], ys: list[object]
) -> None:
    """Controle adversarial: NaN/±Inf/bool/overflow em compute_welch_t_test falham fechado sem forjar p_value=0.0."""
    with pytest.raises(AblationVerdictContractError):
        compute_welch_t_test(xs, ys)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad_value", [float("nan"), float("inf"), float("-inf"), True, False])
def test_compute_welch_t_test_rejects_non_finite_and_bool_fail_closed(
    bad_value: float | bool,
) -> None:
    """Controle negativo: `compute_welch_t_test` rejeita NaN, ±Inf e bool (nunca p_value == 0.0)."""
    with pytest.raises(AblationVerdictContractError):
        compute_welch_t_test([0.8, 0.85, bad_value], [0.2, 0.25, 0.3])  # type: ignore[list-item]

    with pytest.raises(AblationVerdictContractError):
        compute_welch_t_test([0.8, 0.85, 0.9], [0.2, bad_value, 0.3])  # type: ignore[list-item]

    # Mesmo com sequências curtas (n < 2), valores corrompidos devem falhar fechado.
    with pytest.raises(AblationVerdictContractError):
        compute_welch_t_test([bad_value], [0.2, 0.3])  # type: ignore[list-item]
