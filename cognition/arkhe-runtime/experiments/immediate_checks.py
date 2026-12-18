"""Two pre-registered checks. Results are not criteria for the other milestones.

Item 0. Same critical states, same derangements, same decider. Curiosity is
zero, so the action depends on the encoder weights and the telemetry. The
comparison is the initial encoder against the encoder after the trajectory.

Transition. Whole trajectories: telemetry seeds 0-19 train, 20-29 evaluate.
Order inside a trajectory stays intact. The target is the next observed raw
vector. Horizon is one step. Error is the mean square over the four channels.
Every model may use the current raw vector and the action just chosen.
Persistence predicts the current vector. Linear regression is fit on the
train transitions only. The learned predictor is the cycle's next-state head
after training, then reloaded from disk.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import numpy as np
from arkhe_runtime.coupling import _ANCHORS, _WARMUP, _telemetry
from arkhe_runtime.embodiment import SimulatedBody
from arkhe_runtime.orchestrator import AgenticCognitiveCycle
from arkhe_runtime.permutation_protocol import assign_donors
from arkhe_runtime.transition import MOTOR_ACTIONS

ZERO = {action: 0.0 for action in MOTOR_ACTIONS}
ENCODER = ("W1", "b1", "W2", "b2", "W_x", "b_x")
CHECKPOINT = Path(__file__).resolve().parents[1] / "output" / "transition-next-head.npz"
TRAIN_SEEDS = range(20)
EVAL_SEEDS = range(20, 30)
LATENT_DIM = 2
# Non-inferiority stays closed. A float is not a justification, and the
# same-step oracle frequency was withdrawn as a way to set this margin.
# The 1.84% gap on seeds 20-29 is diagnostic only.
NONINFERIORITY_MARGIN: float | None = None
NONINFERIORITY_OPEN = False
# An estimative run would report paired Δ and would not be a verdict.
ESTIMATE_OPEN = False


def derive(domain: str, index: int) -> int:
    payload = f"20261204|{domain}|{index}".encode()
    return int.from_bytes(hashlib.sha256(payload).digest()[:4], "big")


def snapshot(projector) -> dict:
    return {name: getattr(projector, name).copy() for name in ENCODER}


def restore(projector, weights: dict) -> None:
    for name, value in weights.items():
        setattr(projector, name, value.copy())


def critical_states(seed: int) -> tuple[AgenticCognitiveCycle, dict, list[tuple[dict, np.ndarray]]]:
    rng = np.random.RandomState(seed)
    cycle = AgenticCognitiveCycle(body=SimulatedBody())
    initial = snapshot(cycle.projector)
    past = 0
    rows: list[tuple[dict, np.ndarray]] = []
    for _ in range(120):
        for kind in _ANCHORS:
            telemetry = _telemetry(rng, kind)
            if past >= _WARMUP:
                decision = cycle.decide(telemetry, mutate=False)
                if decision["anchor"] == "CRITICAL_STRESS":
                    rows.append((dict(telemetry), decision["raw"].copy()))
            past += 1
            cycle.step(telemetry)
    return cycle, initial, rows


def flip_rate(
    cycle: AgenticCognitiveCycle,
    rows: list[tuple[dict, np.ndarray]],
    channel: int,
    seed: int,
    name: str,
) -> float:
    base = [
        cycle.decide(telemetry, raw=raw, bonuses=ZERO, mutate=False)["action"]
        for telemetry, raw in rows
    ]
    values = [float(raw[channel]) for _telemetry, raw in rows]
    rates = []
    for rep in range(20):
        draw = np.random.RandomState(derive(f"item0/permutation/{name}/{seed}", rep))
        assigned = assign_donors(values, draw, max_attempts=32)
        if assigned["status"] != "ok":
            raise RuntimeError(f"{name} seed {seed} rep {rep} {assigned['status']}")
        perm = assigned["perm"]
        changed = 0
        for index, (telemetry, raw) in enumerate(rows):
            swapped = raw.copy()
            swapped[channel] = rows[perm[index]][1][channel]
            action = cycle.decide(telemetry, raw=swapped, bonuses=ZERO, mutate=False)["action"]
            changed += int(action != base[index])
        rates.append(changed / len(rows))
    return float(np.mean(rates))


def sensitivity() -> None:
    print("=== ITEM 0 PAIRED SENSITIVITY ===")
    print("states: critical after warmup; perms: 20; curiosity: 0; channels: connections, memory")
    summary = {2: [], 3: []}
    for seed in range(30):
        cycle, initial, rows = critical_states(seed)
        trained = snapshot(cycle.projector)
        for channel, name in ((2, "connections"), (3, "memory")):
            restore(cycle.projector, initial)
            before = flip_rate(cycle, rows, channel, seed, name)
            restore(cycle.projector, trained)
            after = flip_rate(cycle, rows, channel, seed, name)
            summary[channel].append(after - before)
        print(
            f"seed {seed:02d}  connections {summary[2][-1]:+.4f}  memory {summary[3][-1]:+.4f}",
            flush=True,
        )
    for channel, name in ((2, "connections"), (3, "memory")):
        delta = np.array(summary[channel])
        print(
            f"{name}: mean {delta.mean():+.4f}  "
            f"decreased {int(np.sum(delta < 0))}  "
            f"tied {int(np.sum(delta == 0))}  "
            f"increased {int(np.sum(delta > 0))}"
        )


def walk(
    seeds: range, cycle: AgenticCognitiveCycle, train: bool
) -> tuple[np.ndarray, np.ndarray, np.ndarray, set[str]]:
    currents, actions, targets = [], [], []
    seen: set[str] = set()
    for seed in seeds:
        rng = np.random.RandomState(seed)
        previous = None
        previous_action = None
        for _ in range(120):
            for kind in _ANCHORS:
                telemetry = _telemetry(rng, kind)
                decision = cycle.decide(telemetry, mutate=False)
                if previous is not None:
                    currents.append(previous)
                    actions.append(previous_action)
                    targets.append(decision["raw"].copy())
                previous = decision["raw"].copy()
                previous_action = decision["action"]
                seen.add(decision["action"])
                if train:
                    cycle.step(telemetry)
    return np.stack(currents), np.array(actions), np.stack(targets), seen


def save_head(cycle: AgenticCognitiveCycle) -> None:
    CHECKPOINT.parent.mkdir(parents=True, exist_ok=True)
    weights = snapshot(cycle.projector)
    np.savez(CHECKPOINT, **weights)


def load_head() -> AgenticCognitiveCycle:
    cycle = AgenticCognitiveCycle(body=SimulatedBody())
    data = np.load(CHECKPOINT)
    restore(cycle.projector, {name: data[name] for name in ENCODER})
    return cycle


def one_hot(actions: np.ndarray) -> np.ndarray:
    index = {name: pos for pos, name in enumerate(MOTOR_ACTIONS)}
    coded = np.zeros((len(actions), len(MOTOR_ACTIONS)))
    for row, action in enumerate(actions):
        coded[row, index[str(action)]] = 1.0
    return coded


def mse(predicted: np.ndarray, target: np.ndarray) -> float:
    return float(np.mean((predicted - target) ** 2))


def transition() -> None:
    print("=== TRANSITION ONE-STEP ===")
    print("target: next observed raw; horizon: 1; error: mean square over 4 channels")
    print("train seeds: 0-19; eval seeds: 20-29; features: current raw and chosen action")
    cycle = AgenticCognitiveCycle(body=SimulatedBody())
    train_x, train_a, train_y, train_actions = walk(TRAIN_SEEDS, cycle, train=True)
    save_head(cycle)
    eval_cycle = load_head()
    eval_x, eval_a, eval_y, eval_actions = walk(EVAL_SEEDS, eval_cycle, train=False)
    design_train = np.concatenate([train_x, one_hot(train_a), np.ones((len(train_x), 1))], axis=1)
    design_eval = np.concatenate([eval_x, one_hot(eval_a), np.ones((len(eval_x), 1))], axis=1)
    coef, *_ = np.linalg.lstsq(design_train, train_y, rcond=None)
    learned = np.stack([eval_cycle.projector._forward(row)["next"] for row in eval_x])
    print(f"actions train: {sorted(train_actions)}")
    print(f"actions eval:  {sorted(eval_actions)}")
    print(f"persistence:   {mse(eval_x, eval_y):.6f}")
    print(f"linear:        {mse(design_eval @ coef, eval_y):.6f}")
    print(f"learned head:  {mse(learned, eval_y):.6f}")
    reloaded = load_head()
    reloaded_pred = np.stack([reloaded.projector._forward(row)["next"] for row in eval_x])
    print(f"reloaded head: {mse(reloaded_pred, eval_y):.6f}")


def action_factor() -> None:
    """Diagnostic only. Same target, same trajectories, current latent size.

    Seeds 20-29 were already inspected. All four readouts are least squares
    on the next observed raw vector. The stored head remains the one trained
    inside the cycle, which does not receive the action.
    """
    print("=== ACTION FACTOR, DIAGNOSTIC ===")
    print("target: next observed raw; train 0-19; eval 20-29; latent dim: 2")
    cycle = AgenticCognitiveCycle(body=SimulatedBody())
    train_x, train_a, train_y, train_actions = walk(TRAIN_SEEDS, cycle, train=True)
    save_head(cycle)
    held = load_head()
    eval_x, eval_a, eval_y, eval_actions = walk(EVAL_SEEDS, held, train=False)
    train_code = np.stack([held.projector._forward(row)["features"] for row in train_x])
    eval_code = np.stack([held.projector._forward(row)["features"] for row in eval_x])
    train_hot = one_hot(train_a)
    eval_hot = one_hot(eval_a)
    ones_train = np.ones((len(train_x), 1))
    ones_eval = np.ones((len(eval_x), 1))
    cells = {
        "regression without action": (
            np.concatenate([train_x, ones_train], axis=1),
            np.concatenate([eval_x, ones_eval], axis=1),
        ),
        "regression with action": (
            np.concatenate([train_x, train_hot, ones_train], axis=1),
            np.concatenate([eval_x, eval_hot, ones_eval], axis=1),
        ),
        "head without action": (
            np.concatenate([train_code, ones_train], axis=1),
            np.concatenate([eval_code, ones_eval], axis=1),
        ),
        "head with action": (
            np.concatenate([train_code, train_hot, ones_train], axis=1),
            np.concatenate([eval_code, eval_hot, ones_eval], axis=1),
        ),
    }
    print(f"actions train: {sorted(train_actions)}")
    print(f"actions eval:  {sorted(eval_actions)}")
    stored = np.stack([held.projector._forward(row)["next"] for row in eval_x])
    print(f"stored head, no action: {mse(stored, eval_y):.6f}")
    scores = {}
    for name, (train_design, eval_design) in cells.items():
        coef, *_ = np.linalg.lstsq(train_design, train_y, rcond=None)
        scores[name] = mse(eval_design @ coef, eval_y)
        print(f"{name}: {scores[name]:.6f}")


def walk_targets(seeds: range, cycle: AgenticCognitiveCycle, train: bool):
    from arkhe_runtime.perception import raw_vector

    currents, observed, bodies = [], [], []
    seen: set[str] = set()
    for seed in seeds:
        rng = np.random.RandomState(seed)
        previous = None
        previous_body = None
        for _ in range(120):
            for kind in _ANCHORS:
                telemetry = _telemetry(rng, kind)
                decision = cycle.decide(telemetry, mutate=False)
                action = decision["action"]
                body = raw_vector(cycle.body.apply(telemetry, action))
                if previous is not None:
                    currents.append(previous)
                    observed.append(decision["raw"].copy())
                    bodies.append(previous_body)
                previous = decision["raw"].copy()
                previous_body = body.copy()
                seen.add(action)
                if train:
                    cycle.step(telemetry)
    return np.stack(currents), np.stack(observed), np.stack(bodies), seen


def target_factor() -> None:
    """Same rows, same frozen code, same least squares. Only the training target changes.

    Both fits are scored on the next observed vector. Seeds 20-29 stay diagnostic.
    """
    print("=== TRAINING TARGET, SAME FIT ===")
    print("rows: transition pairs; features: frozen 2D code; solver: least squares")
    print("score: next observed raw on seeds 20-29")
    cycle = AgenticCognitiveCycle(body=SimulatedBody())
    train_x, train_obs, train_body, train_actions = walk_targets(TRAIN_SEEDS, cycle, train=True)
    save_head(cycle)
    held = load_head()
    eval_x, eval_obs, _eval_body, eval_actions = walk_targets(EVAL_SEEDS, held, train=False)
    train_code = np.stack([held.projector._forward(row)["features"] for row in train_x])
    eval_code = np.stack([held.projector._forward(row)["features"] for row in eval_x])
    train_design = np.concatenate([train_code, np.ones((len(train_code), 1))], axis=1)
    eval_design = np.concatenate([eval_code, np.ones((len(eval_code), 1))], axis=1)
    stored = np.stack([held.projector._forward(row)["next"] for row in eval_x])
    scores = {}
    for name, train_y in (("observed target", train_obs), ("body target", train_body)):
        coef, *_ = np.linalg.lstsq(train_design, train_y, rcond=None)
        scores[name] = mse(eval_design @ coef, eval_obs)
    print(f"actions train: {sorted(train_actions)}")
    print(f"actions eval:  {sorted(eval_actions)}")
    print(f"stored head:      {mse(stored, eval_obs):.6f}")
    print(f"observed target:  {scores['observed target']:.6f}")
    print(f"body target:      {scores['body target']:.6f}")
    print(f"body / observed:  {scores['body target'] / scores['observed target']:.6f}")
    print(f"stored / observed:{mse(stored, eval_obs) / scores['observed target']:.6f}")


def confirm() -> None:
    """Non-inferiority stays closed.

    If an estimative evaluation is opened later, both readouts receive the
    action, the observed target, and the same least squares fit. Per
    trajectory, Δ = MSE of the 2D code minus MSE of the raw vector. That
    result is a paired interval, not a verdict. A six-action claim also
    requires COLLECT_METRICS. The indirect effect of the next-head update on
    later decisions is unmeasured and needs its own paired training contrast.
    """
    if not NONINFERIORITY_OPEN or NONINFERIORITY_MARGIN is None:
        raise RuntimeError("non-inferiority stays closed until the margin is justified")


def estimate() -> None:
    """Paired error difference only. This does not open a non-inferiority verdict."""
    if not ESTIMATE_OPEN:
        raise RuntimeError("estimative trajectories stay closed")


def main() -> None:
    sensitivity()
    transition()


if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1 and sys.argv[1] == "action":
        action_factor()
    elif len(sys.argv) > 1 and sys.argv[1] == "target":
        target_factor()
    elif len(sys.argv) > 1 and sys.argv[1] == "confirm":
        confirm()
    elif len(sys.argv) > 1 and sys.argv[1] == "estimate":
        estimate()
    else:
        main()
