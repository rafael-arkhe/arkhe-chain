import pytest
from arkhe_runtime.eval_harness.decomposition import DecompositionInstrument, TaskResult
from arkhe_runtime.eval_harness.harness_ratio import HarnessRatioCalculator
from arkhe_runtime.eval_harness.instrument import EvaluatorInstrument


def test_decomposition():
    instrument = DecompositionInstrument()
    result = TaskResult(task_name="test", bare_model_score=0.4, scaffolded_model_score=0.9)

    decomp = instrument.decompose(result)
    assert decomp["model_capacity"] == 0.4
    assert decomp["scaffold_contribution"] == 0.5
    assert decomp["total_score"] == 0.9


def test_harness_ratio():
    calc = HarnessRatioCalculator()

    # H = (0.9 - 0.4) / 0.4 = 0.5 / 0.4 = 1.25
    result1 = TaskResult(task_name="test", bare_model_score=0.4, scaffolded_model_score=0.9)
    assert abs(calc.calculate_ratio(result1) - 1.25) < 1e-6

    # Division by zero case
    result2 = TaskResult(task_name="test", bare_model_score=0.0, scaffolded_model_score=0.5)
    assert calc.calculate_ratio(result2) == float("inf")


def test_evaluator_instrument():
    def bare_runner(x):
        return 0.5

    def scaffolded_runner(x):
        return 0.8

    instrument = EvaluatorInstrument(bare_runner, scaffolded_runner)
    result = instrument.evaluate_task("task1", "input")

    assert result.task_name == "task1"
    assert result.bare_model_score == 0.5
    assert result.scaffolded_model_score == 0.8


def test_sha256_canonical_reexport():
    from arkhe_runtime.eval_harness.instrument import sha256_canonical as instrument_sha256
    from arkhe_runtime.eval_receipt import sha256_canonical as receipt_sha256

    assert instrument_sha256 is receipt_sha256
    digest_a = instrument_sha256({"b": 2, "a": 1})
    digest_b = receipt_sha256({"a": 1, "b": 2})
    assert digest_a == digest_b
    assert len(digest_a) == 64


@pytest.mark.parametrize(
    "bad_hex64",
    [
        "aa" + (" " * 60) + "bb",
        "aa" + ("\t" * 60) + "bb",
        "aa" + ("\n" * 60) + "bb",
        "0xaa" + (" " * 60) + "bb",
        "A" * 64,
    ],
)
def test_generic_harness_policy_digest_rejects_whitespace_and_uppercase(bad_hex64: str) -> None:
    """GenericHarnessPolicy.validate deve rejeitar policy_digest com whitespace interno e maiúsculas."""
    from arkhe_runtime.eval_harness.decomposition import GenericHarnessPolicy
    from arkhe_runtime.experiment_contract import ExperimentContractError

    with pytest.raises(ExperimentContractError) as exc_info:
        GenericHarnessPolicy(harness_id="harness-strict-hex", policy_digest=bad_hex64)
    assert exc_info.value.reason == "invalid_policy_digest"
