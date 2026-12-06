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

Gates, frozen from the calibration point estimates, not recomputed here.
    paired mean of per-seed critical_rank_flips(0) minus
    critical_rank_flips(0.01) is strictly positive.
    r at lambda 0.01 is at least max(0.85 * (2231/3120), 2231/3120 - 0.05),
    which is 0.6650641025641026.
    Var(intensity) at lambda 0.01 is at least
    0.5 * 0.0025310799770987408, which is 0.0012655399885493704.
The lambda-0 arm on these seeds supplies the paired flip count. Its own
rate and variance are reported and do not move the two floors. Both
safeguard cells and the flip gate must pass. McNemar is not the decision.
A drop in code_r2_connections is not a success. Relief regret is reported
and is not a gate.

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

Not run yet.
"""

CONFIRMATORY_SEEDS = tuple(range(60, 90))
CONFIRMATORY_ENCODER_SEED = 90
FIXED_LAMBDA = 0.01
RATE_FLOOR = max(0.85 * (2231 / 3120), 2231 / 3120 - 0.05)
VARIANCE_FLOOR = 0.5 * 0.0025310799770987408
CONFIRMATORY_RUN = False
RETAINED_SET_OPEN = False
