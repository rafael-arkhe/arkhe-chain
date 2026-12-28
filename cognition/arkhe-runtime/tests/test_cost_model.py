import math

import pytest
from arkhe_runtime.cost_model import CostModel, EnergyReservation, Plan, ReservationStatus


def _assert_budget_conserved(model: CostModel) -> None:
    total = model.available_energy_twh + model.reserved_energy_twh + model.committed_energy_twh
    assert math.isfinite(model.available_energy_twh)
    assert math.isfinite(model.reserved_energy_twh)
    assert math.isfinite(model.committed_energy_twh)
    assert model.available_energy_twh >= 0.0
    assert model.reserved_energy_twh >= 0.0
    assert model.committed_energy_twh >= 0.0
    assert math.isclose(total, model.energy_budget_twh, rel_tol=0.0, abs_tol=1e-12)
    assert model.current_energy_usage_twh == model.committed_energy_twh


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


def test_cost_model_reservation_commit_and_rollback_ledger():
    # Construtor fail-closed para orçamento e min_mfu inválidos
    for bad_budget in (0.0, float("nan"), float("inf"), float("-inf"), -1.0, True):
        with pytest.raises(ValueError):
            CostModel(energy_budget_twh=bad_budget, min_mfu=0.1)
    for bad_mfu in (0.0, float("nan"), float("inf"), -0.1, 1.1, False):
        with pytest.raises(ValueError):
            CostModel(energy_budget_twh=100.0, min_mfu=bad_mfu)

    model = CostModel(energy_budget_twh=100.0, min_mfu=0.1)
    _assert_budget_conserved(model)
    assert model.available_energy_twh == 100.0
    assert model.reserved_energy_twh == 0.0
    assert model.committed_energy_twh == 0.0

    # Reprodução fail-closed: NaN, +/-inf e negativos são bloqueados tanto em Plan quanto
    # se o objeto for adulterado após a construção, sem envenenar o ledger.
    poison_mutations = [
        ("nan_both", {"energy_cost": float("nan"), "expected_mfu": float("nan")}),
        ("nan_energy", {"energy_cost": float("nan")}),
        ("nan_mfu", {"expected_mfu": float("nan")}),
        ("inf_energy", {"energy_cost": float("inf")}),
        ("neg_inf_energy", {"energy_cost": float("-inf")}),
        ("neg_energy", {"energy_cost": -100.0}),
        ("mfu_above_one", {"expected_mfu": 1.5}),
        ("neg_ops", {"operations": -10}),
        ("zero_ops", {"operations": 0}),
    ]
    for name, overrides in poison_mutations:
        bad_kwargs = {"name": name, "operations": 1000, "energy_cost": 10.0, "expected_mfu": 0.5}
        bad_kwargs.update(overrides)
        with pytest.raises(ValueError):
            Plan(**bad_kwargs)

        tampered = Plan(name=name, operations=1000, energy_cost=10.0, expected_mfu=0.5)
        for attr, bad_val in overrides.items():
            setattr(tampered, attr, bad_val)

        assert model.evaluate_plan(tampered) is False
        with pytest.raises(ValueError):
            model.reserve_plan(tampered)
        with pytest.raises(ValueError):
            model.commit_plan(tampered)
        _assert_budget_conserved(model)

    # Após tentativas de envenenamento, plano gigante continua rejeitado
    huge_plan = Plan(name="huge", operations=1000, energy_cost=999999.0, expected_mfu=0.5)
    assert model.evaluate_plan(huge_plan) is False

    # 1. Reserva pré-execução de 40 TWh
    plan_a = Plan(name="plan_a", operations=4000, energy_cost=40.0, expected_mfu=0.25)
    res_a = model.reserve_plan(plan_a)
    assert isinstance(res_a, EnergyReservation)
    assert res_a.status is ReservationStatus.RESERVED
    assert res_a.energy_cost_twh == 40.0
    assert model.available_energy_twh == 60.0
    assert model.reserved_energy_twh == 40.0
    assert model.committed_energy_twh == 0.0
    _assert_budget_conserved(model)

    # 2. Segunda reserva simultânea de 35 TWh
    plan_b = Plan(name="plan_b", operations=3500, energy_cost=35.0, expected_mfu=0.3)
    res_b = model.reserve_plan(plan_b)
    assert model.available_energy_twh == 25.0
    assert model.reserved_energy_twh == 75.0
    assert model.committed_energy_twh == 0.0
    _assert_budget_conserved(model)

    # 3. Plano que excede o saldo disponível (25 TWh) é rejeitado mesmo com committed == 0
    plan_overflow = Plan(name="overflow", operations=3000, energy_cost=30.0, expected_mfu=0.4)
    assert model.evaluate_plan(plan_overflow) is False
    with pytest.raises(ValueError):
        model.reserve_plan(plan_overflow)
    _assert_budget_conserved(model)

    # 4. Estorno (rollback) da reserva B devolve 35 TWh ao saldo disponível
    released_b = model.release_reservation(res_b.reservation_id)
    assert released_b.status is ReservationStatus.RELEASED
    assert released_b.committed_energy_twh == 0.0
    assert model.available_energy_twh == 60.0
    assert model.reserved_energy_twh == 40.0
    assert model.committed_energy_twh == 0.0
    _assert_budget_conserved(model)

    # Estorno duplo ou confirmação após estorno falham fechados
    with pytest.raises(ValueError):
        model.release_reservation(res_b.reservation_id)
    with pytest.raises(ValueError):
        model.commit_reservation(res_b.reservation_id)

    # 5. Confirmação parcial da reserva A (30 TWh usados de 40 TWh reservados -> 10 TWh estornados)
    with pytest.raises(ValueError):
        model.commit_reservation(res_a, actual_energy_cost=45.0)
    with pytest.raises(ValueError):
        model.commit_reservation(res_a, actual_energy_cost=-5.0)
    with pytest.raises(ValueError):
        model.commit_reservation(res_a, actual_energy_cost=float("nan"))

    committed_a = model.commit_reservation(res_a, actual_energy_cost=30.0)
    assert committed_a.status is ReservationStatus.COMMITTED
    assert committed_a.committed_energy_twh == 30.0
    assert model.available_energy_twh == 70.0
    assert model.reserved_energy_twh == 0.0
    assert model.committed_energy_twh == 30.0
    _assert_budget_conserved(model)

    # Confirmação dupla ou estorno após confirmação falham fechados
    with pytest.raises(ValueError):
        model.commit_reservation(res_a.reservation_id)
    with pytest.raises(ValueError):
        model.release_reservation(res_a.reservation_id)

    # Reserva desconhecida falha fechada
    with pytest.raises(ValueError):
        model.commit_reservation("res-inexistente")
    with pytest.raises(ValueError):
        model.release_reservation("res-inexistente")

    # Trilha contábil auditável registra todas as transições
    assert len(model.reservations) == 2
    assert len(model.active_reservations) == 0
    assert [entry.status for entry in model.ledger_entries] == [
        ReservationStatus.RESERVED,
        ReservationStatus.RESERVED,
        ReservationStatus.RELEASED,
        ReservationStatus.COMMITTED,
    ]
    _assert_budget_conserved(model)


def test_cost_model_marginal_efficiency_ranking():
    model = CostModel(energy_budget_twh=50.0, min_mfu=0.2)

    low_eff = Plan(
        name="low_eff", operations=1000, energy_cost=25.0, expected_mfu=0.3
    )  # 40 ops/TWh
    high_eff = Plan(name="high_eff", operations=4000, energy_cost=20.0, expected_mfu=0.3)  # 200
    mid_eff = Plan(name="mid_eff", operations=3000, energy_cost=30.0, expected_mfu=0.3)  # 100
    tie_b = Plan(name="tie_b", operations=2000, energy_cost=20.0, expected_mfu=0.3)  # 100
    over_budget = Plan(name="over_budget", operations=50000, energy_cost=60.0, expected_mfu=0.5)
    low_mfu = Plan(name="low_mfu", operations=9000, energy_cost=10.0, expected_mfu=0.1)

    assert model.marginal_efficiency(high_eff) == pytest.approx(200.0)
    assert model.marginal_efficiency(low_eff) == pytest.approx(40.0)

    # Custo zero é válido em Plan, mas eficiência marginal falha fechada (divisão por zero)
    zero_cost = Plan(name="zero_cost", operations=100, energy_cost=0.0, expected_mfu=0.3)
    with pytest.raises(ValueError):
        model.marginal_efficiency(zero_cost)

    # Planos adulterados após construção também falham fechados em marginal_efficiency
    for bad_cost in (-5.0, float("nan"), float("inf")):
        tampered = Plan(name="tampered_eff", operations=100, energy_cost=10.0, expected_mfu=0.3)
        tampered.energy_cost = bad_cost
        with pytest.raises(ValueError):
            model.marginal_efficiency(tampered)

    candidates = [low_eff, mid_eff, over_budget, low_mfu, high_eff, tie_b]

    # Ranqueamento apenas dos planos factíveis: exclui over_budget e low_mfu
    feasible_ranked = model.rank_plans_by_marginal_efficiency(candidates, only_feasible=True)
    assert [plan.name for plan in feasible_ranked] == ["high_eff", "tie_b", "mid_eff", "low_eff"]

    # Ranqueamento completo explicita custo de oportunidade dos planos bloqueados por orçamento/MFU
    all_ranked = model.rank_plans_by_marginal_efficiency(candidates, only_feasible=False)
    assert [plan.name for plan in all_ranked] == [
        "low_mfu",
        "over_budget",
        "high_eff",
        "tie_b",
        "mid_eff",
        "low_eff",
    ]

    # Após reservar 25 TWh, mid_eff (30 TWh) deixa de ser factível
    model.reserve_plan(low_eff)
    remaining_ranked = model.rank_plans_by_marginal_efficiency(candidates, only_feasible=True)
    assert [plan.name for plan in remaining_ranked] == ["high_eff", "tie_b", "low_eff"]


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
