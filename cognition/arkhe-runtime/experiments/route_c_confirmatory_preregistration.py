"""Holdout for Route C. Written before the run. Lambda is not re-selected.

Calibration on telemetry 30-59 and encoder 60 selected lambda 0.01. That
selection is not evidence that the effect replicates. This file fixes the
holdout before any of its states are scored.

Seeds. Telemetry 60 through 89. Encoder initialization 90. These were not
used in the excluded screen (0-29, encoder 42) or in the calibration
(30-59, encoder 60). The scheduled population is 30 seeds times 104
CRITICAL_STRESS states, 3120. If the lambda-0.01 arm has fewer than 1000
states eligible for the rate, the run stops and records no confirmation.

Lambda. Fixed at 0.01. The holdout does not choose the smallest lambda
that passes on these seeds. Lambda 0.05 is not an alternative: on the
calibration set its rate cleared the bar by about 0.0022, inside sampling
noise.

Gates. The same formulas as the calibration, applied to this holdout's
own lambda-0 arm. The calibration cutoffs 0.6650641025641026 and
0.0012655399885493704 are not transported. An earlier scoring did transport
them; that application is withdrawn.
    paired mean of per-seed critical_rank_flips(0) minus
    critical_rank_flips(0.01) is strictly positive.
    r at lambda 0.01 is at least max(0.85 * r0, r0 - 0.05),
    where r0 is the rate of the lambda-0 arm on these seeds.
    Var(intensity) at lambda 0.01 is at least 0.5 * v0,
    where v0 is the intensity variance of that same arm.
Both safeguard cells and the flip gate must pass. McNemar is not the
decision. A drop in code_r2_connections is not a success. A strictly
positive flip mean of negligible size is not, by itself, evidence that
sensitivity to connections fell. Relief regret is reported and is not a gate.

Power, registered as moderate and not as a fourth gate. The calibration
flip reduction was 31 states, 218 to 187, about 14 percent, and the
per-seed mean difference was 1.033. If the paired difference has standard
deviation about 2, thirty seeds give a standard error near 0.37 and the
observed mean is about 2.8 standard errors. If the standard deviation is
about 2.5, the standard error is near 0.46 and the mean is about 2.2
standard errors. Sixty seeds would tighten that. This holdout uses thirty.
The assumed standard deviations are not retuned after the run.

Reading. If all three gates pass, the mechanism is established in this
SimulatedBody. It is not a result about a broker or any executor outside
that body. If the flip mean is not strictly positive, the calibration
selected a lambda that does not replicate. If the rate or the variance
fails, the selected lambda does not keep the decision structure on fresh
states.

Holdout result, from the arms already measured. No new run. Population
3120. Effective n 3120. Lambda-0 rate r0 = 0.6054487179487179, so the rate
floor is max(0.85 * r0, r0 - 0.05) = 0.5554487179487179. The candidate
rate is 0.6 and clears it. Lambda-0 variance v0 = 0.0006379957339183759,
so the variance floor is 0.00031899786695918795. The candidate variance
is 0.0006235540518843833 and clears it. The paired flip mean is
0.06666666666666667, from 601 rank flips to 599, and the sign gate passes.
All three gates pass. The calibration reduction was 31 flips, 218 to 187.
This holdout moves 2. That sign pass does not establish a reduction in
sensitivity to connections. code_r2_connections goes from 0.8297506324628819
to 0.8215422363350325. On the calibration encoder 60 the same diagnostic
at lambda 0 was 0.1881040506714964. Encoder 90 already carries connections
strongly, and the penalty barely moves that readout. The two runs differ
in telemetry seeds and in encoder initialization, so this holdout does not
separate those axes. Mean relief regret is 0.009509928749892692 against
0.00973466795978934. The measurement is this SimulatedBody. Lambda 0.05
stays closed. The retained set stays closed. The next question, not yet
seeded and not run, is replication under encoder 60 with fresh telemetry
seeds. Generalization across initializations is a different question and
is not opened here.
"""

CONFIRMATORY_SEEDS = tuple(range(60, 90))
CONFIRMATORY_ENCODER_SEED = 90
FIXED_LAMBDA = 0.01
HOLDOUT_R0 = 0.6054487179487179
HOLDOUT_V0 = 0.0006379957339183759
RATE_FLOOR = max(0.85 * HOLDOUT_R0, HOLDOUT_R0 - 0.05)
VARIANCE_FLOOR = 0.5 * HOLDOUT_V0
CONFIRMATORY_RUN = True
CONFIRMATORY_OUTCOME = "gates_pass_flip_effect_does_not_replicate"
RETAINED_SET_OPEN = False
NEXT_QUESTION = "replicate_under_encoder_60"
NEXT_SEEDS = None
