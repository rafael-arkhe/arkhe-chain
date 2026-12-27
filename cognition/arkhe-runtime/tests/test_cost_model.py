import pytest
from arkhe_runtime.cost_model import CostModel, Plan


def test_cost_model_evaluation():
    model = CostModel(energy_budget_twh=100.0, min_mfu=0.1)

    # Valid plan
    plan1 = Plan(name="plan1", operations=1000, energy_cost=50.0, expected_mfu=0.2)
    assert model.evaluate_plan(plan1) is True

    # Invalid MFU
    plan2 = Plan(name="plan2", operations=1000, energy_cost=10.0, expected_mfu=0.05)
    assert model.evaluate_plan(plan2) is False

    # Invalid energy (exceeds total budget alone)
    plan3 = Plan(name="plan3", operations=1000, energy_cost=150.0, expected_mfu=0.2)
    assert model.evaluate_plan(plan3) is False


def test_cost_model_commit():
    model = CostModel(energy_budget_twh=100.0, min_mfu=0.1)

    plan1 = Plan(name="plan1", operations=1000, energy_cost=60.0, expected_mfu=0.2)
    model.commit_plan(plan1)
    assert model.current_energy_usage_twh == 60.0

    # Second plan will exceed budget (60 + 50 = 110 > 100)
    plan2 = Plan(name="plan2", operations=1000, energy_cost=50.0, expected_mfu=0.2)
    with pytest.raises(ValueError):
        model.commit_plan(plan2)


def test_cost_model_rejects_non_finite_and_negative_plans():
    model = CostModel(energy_budget_twh=100.0, min_mfu=0.1)

    baseline = Plan(name="baseline", operations=1000, energy_cost=25.0, expected_mfu=0.2)
    model.commit_plan(baseline)
    assert model.current_energy_usage_twh == 25.0

    # Construção direta de Plan deve rejeitar NaN, ±inf, negativos e domínio inválido
    invalid_plan_kwargs = [
        {"name": "nan_cost", "operations": 1000, "energy_cost": float("nan"), "expected_mfu": 0.2},
        {
            "name": "pos_inf_cost",
            "operations": 1000,
            "energy_cost": float("inf"),
            "expected_mfu": 0.2,
        },
        {
            "name": "neg_inf_cost",
            "operations": 1000,
            "energy_cost": float("-inf"),
            "expected_mfu": 0.2,
        },
        {"name": "neg_cost", "operations": 1000, "energy_cost": -100.0, "expected_mfu": 0.2},
        {"name": "nan_mfu", "operations": 1000, "energy_cost": 10.0, "expected_mfu": float("nan")},
        {
            "name": "pos_inf_mfu",
            "operations": 1000,
            "energy_cost": 10.0,
            "expected_mfu": float("inf"),
        },
        {
            "name": "neg_inf_mfu",
            "operations": 1000,
            "energy_cost": 10.0,
            "expected_mfu": float("-inf"),
        },
        {"name": "neg_mfu", "operations": 1000, "energy_cost": 10.0, "expected_mfu": -0.1},
        {"name": "gt_one_mfu", "operations": 1000, "energy_cost": 10.0, "expected_mfu": 1.01},
        {"name": "zero_ops", "operations": 0, "energy_cost": 10.0, "expected_mfu": 0.2},
        {"name": "neg_ops", "operations": -5, "energy_cost": 10.0, "expected_mfu": 0.2},
        {"name": "bool_ops", "operations": True, "energy_cost": 10.0, "expected_mfu": 0.2},
    ]
    for kwargs in invalid_plan_kwargs:
        with pytest.raises(ValueError):
            Plan(**kwargs)

    # Mesmo que um Plan seja mutado após a construção, evaluate_plan e commit_plan
    # devem falhar fechado sem envenenar current_energy_usage_twh.
    mutated_cases = [
        ("energy_cost", float("nan")),
        ("energy_cost", float("inf")),
        ("energy_cost", float("-inf")),
        ("energy_cost", -100.0),
        ("expected_mfu", float("nan")),
        ("expected_mfu", float("inf")),
        ("expected_mfu", float("-inf")),
        ("expected_mfu", -0.1),
        ("expected_mfu", 1.5),
        ("operations", 0),
        ("operations", -10),
    ]
    for attr, bad_value in mutated_cases:
        tampered = Plan(
            name=f"tampered_{attr}", operations=1000, energy_cost=10.0, expected_mfu=0.2
        )
        setattr(tampered, attr, bad_value)

        assert model.evaluate_plan(tampered) is False
        with pytest.raises(ValueError):
            model.commit_plan(tampered)
        assert model.current_energy_usage_twh == 25.0

    # Plano subsequente acima do orçamento continua sendo rejeitado (sem envenenamento por NaN ou crédito negativo)
    over_budget = Plan(name="over_budget", operations=1000, energy_cost=999999.0, expected_mfu=0.5)
    assert model.evaluate_plan(over_budget) is False
    with pytest.raises(ValueError):
        model.commit_plan(over_budget)
    assert model.current_energy_usage_twh == 25.0


@pytest.mark.parametrize(
    ("energy_budget_twh", "min_mfu"),
    [
        (0.0, 0.1),
        (-10.0, 0.1),
        (float("nan"), 0.1),
        (float("inf"), 0.1),
        (float("-inf"), 0.1),
        (True, 0.1),
        (100.0, 0.0),
        (100.0, -0.1),
        (100.0, 1.01),
        (100.0, float("nan")),
        (100.0, float("inf")),
        (100.0, float("-inf")),
        (100.0, True),
    ],
)
def test_cost_model_constructor_rejects_invalid_budget_and_mfu(energy_budget_twh, min_mfu):
    with pytest.raises(ValueError):
        CostModel(energy_budget_twh=energy_budget_twh, min_mfu=min_mfu)
