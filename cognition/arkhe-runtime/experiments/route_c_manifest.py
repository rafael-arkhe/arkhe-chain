"""Route C manifest. The retained set stays closed.

Intervention. On an encoder step with lambda_inv > 0, the penalty is
lambda_inv * ||z(x) - z(x^(c))||^2.
x^(c) copies x and replaces raw[2] with one Uniform(0, 1) draw. The draw
comes from RandomState(encoder_seed + 10007), which is not the telemetry
generator and is not the stream that initialized W1, W2, w_r, and W_x.
raw[3] is left unchanged. The term is connections only. lambda_inv = 0 adds
nothing and does not draw. The heads stay outside the term. The elastic
accumulator stores the task gradient only. The gate sees the full encoder
step. There is no factor of 1/2: a grid value is the coefficient above.

Scale. The grid is (0, 0.01, 0.05, 0.1, 0.5, 1.0). Those numbers are the
coefficients in the penalty as written. It was not executed.

Diagnostic screen. Telemetry seeds 0 through 29 and encoder initialization
42 are excluded from the pre-registered calibration. The six means below
are a diagnostic screen of the linear probe on z, on those excluded seeds.
They are not the official calibration gate. That gate was not evaluated,
because no admissible seed list was registered before a run.

Safeguard metric. code_z_channel_r2: the code_channel_r2 split, on z.
Linear probe with an intercept, fit on the first half, scored on the second.
Channels 0 (CPU) and 1 (latency). Rows are the critical raw vectors of one
subtype, in visit order, re-encoded by that seed's final encoder.
Subtypes: cpu-only (cpu > 85 and latency <= 400), latency-only (latency > 400
and cpu <= 85), both (cpu > 85 and latency > 400). A seed with fewer than
four states in a subtype is excluded from that cell. The cell value is the
unweighted mean of the remaining per-seed scores. Six cells.

Order, as registered for this probe. The screen was measured at lambda 0
before any positive lambda. A cell mean below 0.30 would stop selection
on an admissible seed list. That list was never opened.

Diagnostic screen result, lambda 0, excluded seeds, all 30 eligible:
    cpu / cpu-only         mean -0.20384723842519287
    cpu / latency-only     mean  0.1272950926492399
    cpu / both             mean -1.1790433509435354
    latency / cpu-only     mean  0.1031195741319889
    latency / latency-only mean -0.26727839001530146
    latency / both         mean -1.8005118280409675
Every mean is below 0.30. The largest is 0.1272950926492399. No positive
lambda was trained or scored. Route C, with this safeguard, is closed as
infeasible: a linear probe of a unit z can only fit a sinusoid of the
angle, and decide does not read CPU or latency from that angle. The
replacement safeguard is experiments/route_c_safeguard_preregistration.py.
Admissible telemetry seeds are 30 through 59. Encoder initialization is 60.
Official population N is 3120. The effective n of the rate is measured
after dropping vetoed_first and is not 3120 by definition. McNemar
justifies n >= 1000; it is not the decision. The decision is
r_cand >= max(0.85 * r_base, r_base - 0.05), and only when r_base >= 0.20.
Below 1000 eligible states the route stops and records no result. Below
r_base 0.20 the registered result is inconclusive, a lack of signal, not
a candidate failure. The variance cell passes only if
Var_cand >= 0.5 * Var_base, which allows the standard deviation to fall
by about 29 percent. Both cells must pass. A pass does not claim that
CPU or latency content was preserved. Lambda-0 on seeds 30-59 with
encoder 60 scored population 3120, effective n 3120, r_base
0.7150641025641026, and Var(intensity) 0.0025310799770987408. The arm
cleared the stop, the inconclusive floor, and the variance denominator.
The positive grid has been scored. See
experiments/route_c_safeguard_preregistration.py. The smallest lambda that
passes the three gates is 0.01. The confirmatory holdout is telemetry 60-89 and encoder 90, lambda fixed
at 0.01. Its gates are the calibration formulas applied to that holdout's
own lambda-0 arm. All three pass. The flip change is 601 to 599, not the
calibration's 218 to 187. Encoder 90 at lambda 0 has code_r2_connections
0.830, against 0.188 for encoder 60. The retained set stays closed. The
next question is replication under encoder 60. Its seeds are unset.

Gate, if a later baseline were to pass. The paired mean of
critical_rank_flips(lambda=0) minus critical_rank_flips(lambda) must be
strictly positive. The contrast is the connections removal in coupling.py,
on CRITICAL_STRESS, excluding a pair when either state has vetoed_first.
The magnitude of that mean and the number of pairs left after the veto
exclusion, and after dropping seeds with fewer than four states in a
subtype cell, are reported. They are not a second threshold.

Selection under the closed probe. The smallest positive grid value that
passes the flip gate and all six cells at or above 85 percent of its
paired baseline and at or above 0.30 absolute. That rule is not reopened.
The replacement safeguard does not inherit 0.85 or 0.30.

Reported, not gating: relief regret, code_r2_connections, the subtype
contrasts, and critical_veto_flips.

The unit tests of the term check the wiring only. They are not a result
about invariance.

Scope. The measurement is the SimulatedBody in this runtime. It does not
validate a broker, a live service, or any executor outside that body.
"""

RETAINED_SET_OPEN = False
DIAGNOSTIC_SCREEN_SEEDS = tuple(range(30))
DIAGNOSTIC_SCREEN_ENCODER_SEED = 42
ADMISSIBLE_SEEDS = tuple(range(30, 60))
ADMISSIBLE_ENCODER_SEED = 60
OFFICIAL_N = 3120
RETAINED_SEEDS = None
LAMBDA_GRID = (0.0, 0.01, 0.05, 0.1, 0.5, 1.0)
GRID_HAS_ONE_HALF_FACTOR = False
SIGNAL_RATIO = 0.85
SIGNAL_FLOOR = 0.30
OFFICIAL_GATE_EVALUATED = False
LAMBDA0_EFFECTIVE_N = 3120
LAMBDA0_R_BASE = 2231 / 3120
LAMBDA0_VAR_INTENSITY = 0.0025310799770987408
POSITIVE_GRID_OPEN = True
ROUTE_C_SAFEGUARD_CLOSED = True
BASELINE_PASSED = False
BASELINE_CELLS = {
    "cpu-cpu-only": -0.20384723842519287,
    "cpu-latency-only": 0.1272950926492399,
    "cpu-both": -1.1790433509435354,
    "latency-cpu-only": 0.1031195741319889,
    "latency-latency-only": -0.26727839001530146,
    "latency-both": -1.8005118280409675,
}
