"""Replacement safeguard. Written before any lambda of this route is run.

The registered linear probe on z is closed. Its diagnostic screen, on the
excluded telemetry seeds 0-29 and encoder initialization 42, is in
route_c_manifest.py. The largest cell mean was 0.127, below the registered
floor of 0.30. The floor, the probe, and the split stay as registered.
They are not lowered and not reused. The official gate on admissible seeds
was not evaluated. No positive lambda was trained.

Why that probe cannot be the safeguard.

z is the L2 normalization of features, so in two dimensions it is
(cos theta, sin theta). A linear probe with an intercept represents only
a*cos theta + b*sin theta + c. CPU and latency are not that sinusoid.
A negative holdout R-squared, as in the both cells, is what that probe does
when the first-half direction reverses on the second half. It does not show
that z is anti-correlated with CPU.

decide does not read CPU or latency from that angle. In
HierarchicalPlanner.plan the score of a legal action is

    utility(action) + 80 * (saturation_now - saturation_next)
    + alpha * curiosity_bonus(action) - ethics_penalty.

estimate_probabilities reads cpu_usage and network_latency and does not
read z. The utility term is the only matrix term. PlanningCore sets

    intensity = clip(mean(abs(z)), 0, 1)
    utility = intensity * matrix[0] + (1 - intensity) * matrix[1].

On a unit z, mean(abs(z)) lies in [0.5, sqrt(2) / 2], about [0.5, 0.707].
The matrix term can vary by at most that span. A low baseline rate is then
a structural limit of the scalar, not evidence that the encoder is poor.
The angle enters the matrix term only through that scalar. Curiosity also
reads z, and it is not part of this contrast.

What B does not catch. If the penalty collapses z to a constant, intensity
is constant and each action's utility is a fixed offset. Zeroing those
offsets can still change the selected action on many states, because the
critical matrices are [120, -50], [90, -10], and [60, 20]. The derivative
of utility with respect to intensity is matrix[0] - matrix[1], not
matrix[0]: the slopes are 170, 100, and 40. At a constant intensity inside
[0.5, 0.707] those offsets remain tens of points, while relief moves by
80 times a saturation gap. The rate stays high, B passes, and z has
collapsed. B catches "the matrix term stopped mattering." It does not
catch "the matrix term no longer depends on the state." A large lambda_inv
can cause the second.

Intensity is not the angle. mean(abs(z)) = (|cos theta| + |sin theta|) / 2
has period pi/2, so two different angles can share one intensity. The
variance cell can fall to zero while z is still moving, if that motion
leaves mean(abs(z)) fixed. A positive variance proves that the projection
decide uses is still varying. It does not prove that z itself kept
information.

Choice. B is the safeguard. A, C, and D are not.

A, a linear probe of features with the same split, measures the code the
heads use. decide reads z, not features. A stays available as a readout
diagnostic and is not the gate.

C, perturbing CPU and latency and counting decision changes, is dominated
by the saturation term. It can pass after z has lost every trace of those
channels. It is not the gate.

D, no safeguard, leaves a drop in connection flips ambiguous. It is not
acceptable.

B, the matrix-term contrast. On one state, score the action twice with the
same telemetry, the same z, the same curiosity bonuses, the same alpha, and
the same ethics. The second score sets utility(action) to 0 for every
action and keeps relief, curiosity, and the ethics penalty. The state
counts when the selected action changes. A state with vetoed_first on
either score is excluded: that change is not a rank change from the matrix
term. The primary flip gate is unchanged and still excludes vetoed_first.
Subtypes and the minimum of four states per seed per cell stay as already
registered. The gate rate is the pooled count on states eligible in that arm, not the
unweighted mean of per-seed rates. Per-seed rates are descriptive.

This contrast asks whether the candidate still lets the matrix term move
the action as often as the baseline. The safeguard passes only if this
cell and the variance cell both pass. A failure of either ends the route.

What a pass does not mean. A pass on B and on the variance cell means the
matrix term still changes the decision and its intensity still varies
across states. It does not mean the encoder preserved the CPU or latency
content the baseline carried. A moving intensity can be empty of those
channels. That claim stays closed. The same class of overclaim is what
retired the regret confirmatory.

Collapse cell. On every CRITICAL_STRESS state after warmup, compute
intensity as above. The cell is the variance of that intensity across
those states, within one arm. One variance is enough:
Var(utility) = (matrix[0] - matrix[1]) ** 2 * Var(intensity), with the
squared slopes 170**2, 100**2, and 40**2. Measuring each utility would
need three thresholds. The population is not restricted to states that
enter the rate, and it does not use the veto exclusion. The arms share
telemetry seeds, so the states are paired. The rule, written before any
lambda-0 scoring of this safeguard, is Var_cand >= 0.5 * Var_base.
That floor allows the standard deviation to fall to sqrt(0.5), about
0.707 of the baseline, a reduction of about 29 percent. A partial
collapse that halves the standard deviation gives variance ratio 0.25
and fails. Total collapse gives 0 and fails. The floor is this generous
on purpose: it is aimed at partial collapse, not at equality. No
confidence interval is required. If Var_base is 0, the ratio has no
denominator and the route stops before any positive lambda.
At n = 1000 the independent standard error of a variance ratio is
sqrt(2/1000 + 2/1000), about 0.063, and 0.5 sits about 8 standard errors
below 1. The official population below is 3120, where that standard error
is about 0.036.

Seeds, then n, then delta, then the rule. Admissible telemetry seeds are
30 through 59. Encoder initialization is 60. Telemetry 0-29 and encoder
initialization 42 stay the excluded screen. They are not reused. On this
list the coupling schedule scores 104 CRITICAL_STRESS states per seed
after the 48-step warmup, and every CRITICAL_STRESS draw is cognitively
critical. Official population N = 3120. That count does not train and
does not score the safeguard.

Rate rule. The decision is the retention rule below. It compares point
estimates. It is not a hypothesis test and it has no alpha. McNemar only
justifies the requirement of at least 1000 eligible states. The two rates
are paired on the same states, so that justification uses the paired
difference, not the standard error of an independent proportion. For a
baseline rate near 0.3 and a 5-point drop, with discordant mass about
0.15*n, the standard error of the paired difference is about 0.387/sqrt(n).
At n = 1000 that is about 0.012, and 5 points is about 4 standard errors.
At the population 3120 it is about 0.0069, and 5 points is about 7
standard errors.

Population and effective n are different counts. The population is 3120.
Within one arm, a state drops out of the rate if either of its two scores
has vetoed_first. The effective n of the lambda-0 arm is what remains, and
it is measured on the run. If that effective n is below 1000, the route
stops before any positive lambda. A stop produces no route result. If the
later intersection of the two arms is below 1000, the comparison stops
the same way. Stopping is not the inconclusive result below.

The comparison is the same at every baseline rate. It is not refit after
seeing the rate. With r_min = 0.20, and only after the effective n has
cleared 1000,
    if r_base < 0.20: the registered result is inconclusive. The route
    fails for lack of signal. The candidate has not violated the
    safeguard. This is a result, not a stop with no result, and not a
    candidate failure.
    otherwise: this cell passes only if
    r_cand >= max(0.85 * r_base, r_base - 0.05).
The 0.85 and the 0.05 are chosen here for this paired rate. They are not
the closed probe's 0.30 floor and they are not inherited from it. Delta
0.05 is the absolute arm, justified by the McNemar calculation at
n >= 1000. The factor 0.85 is the relative arm.

Lambda-0 scoring, seeds 30-59, encoder 60. Population 3120. Effective n
3120, so the route does not stop. r_base = 2231/3120 = 0.7150641025641026,
which clears 0.20, so the rate cell is not inconclusive.
Var(intensity) = 0.0025310799770987408, population divisor, so the variance
cell has a denominator. The bars for a candidate are therefore
r_cand >= 0.6650641025641026 and Var(intensity) >= 0.0012655399885493704,
together with a strictly positive paired mean of per-seed
critical_rank_flips.

Grid, scored in full before selection. Thirty seed pairs, 3120 rank-eligible
states in every arm, no vetoed_first. Lambda 0 reproduced the registered
rate and variance. Per-seed mean of flip(0) - flip(lambda), rate, variance,
mean code_channel_r2 on features channel 2, and mean relief regret:

    0.01  1.0333333333333334  0.7105769230769231  0.0024933464453186283
          code_r2 0.11403463837694974  regret 0.022028359428457666
    0.05  1.8                 0.6673076923076923  0.002633701328362651
          code_r2 0.030590089227768014  regret 0.02177610708834097
    0.1   3.033333333333333   0.6256410256410256  0.002728776360397998
          code_r2 0.02043117749257145   regret 0.02172281675590959
    0.5   4.833333333333333   0.5849358974358975  0.0018403563860560572
          code_r2 0.004762135111829243  regret 0.023771206538933595
    1.0   4.7                 0.5798076923076924  0.001968127271703026
          code_r2 0.06758367287262695   regret 0.024480374425066904

Rank flips at lambda 0 were 218. The five candidates had 187, 164, 127, 73,
and 77. The flip reduction and the variance are not monotonic: reduction
falls from 4.833 to 4.7 between 0.5 and 1.0, and variance rises through 0.1,
falls at 0.5, and rises at 1.0. That is a training-stability diagnostic.
It sits on lambdas that already fail the rate bar. The rate itself falls
at every step. After that diagnostic, the smallest lambda that passes the
flip gate, the rate bar, and the variance bar is 0.01. Lambda 0.05 also
passes. 0.1, 0.5, and 1.0 fail the rate bar. The retained seed list is
still unset, so the retained run has not started.

Separate, not a gate. A kernel-ridge probe of z can ask whether CPU or
latency is present nonlinearly in the angle, including in the both cells.
That question does not reopen the closed probe and does not select lambda.
If that diagnostic is run and z is constant, the route fails. If z varies
and CPU and latency are absent from it, the finding is reported and
interpreted. It does not by itself bar the route. The variance cell does
not replace that reading: variance can pass while the angle carries no
CPU or latency.
"""

SAFEGUARD = "matrix_term_action_change"
COLLAPSE_CELL = "variance_of_intensity"
PROBE_ON_Z_CLOSED = True
OFFICIAL_GATE_EVALUATED = False
LAMBDA0_EFFECTIVE_N = 3120
LAMBDA0_R_BASE = 2231 / 3120
LAMBDA0_VAR_INTENSITY = 0.0025310799770987408
LAMBDA0_OUTCOME = "baseline_cleared"
POSITIVE_GRID_OPEN = True
ADMISSIBLE_SEEDS = tuple(range(30, 60))
ADMISSIBLE_ENCODER_SEED = 60
EXCLUDED_SCREEN_IS_NOT_THE_OFFICIAL_LIST = True
OFFICIAL_N = 3120
RATE_N_MINIMUM = 1000
COMPARISON_FORM = "max_of_both"
ALPHA = 0.85
DELTA = 0.05
R_MIN = 0.20
VARIANCE_RATIO_FLOOR = 0.5
RETENTION_RULE = "r_cand >= max(0.85 * r_base, r_base - 0.05)"
RETAINED_SET_OPEN = False
POSITIVE_GRID_EXECUTED = True
SELECTED_LAMBDA = 0.01
