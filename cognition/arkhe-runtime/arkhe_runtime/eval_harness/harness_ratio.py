from arkhe_runtime.f01_jcs_core import require_finite_float, require_finite_non_neg_float

from .decomposition import DecompositionInstrument, TaskResult


class HarnessRatioCalculator:
    """
    Calculates the Harness Ratio (H) = f(scaffold) / f(model).
    Used to quantify how much of the performance relies on the scaffold
    rather than intrinsic model capability.
    """

    def __init__(self):
        self.instrument = DecompositionInstrument()

    def calculate_ratio(self, result: TaskResult) -> float:
        """
        Calculates the harness ratio H for a given task result.
        H = scaffold_contribution / bare_model_score

        Returns a float ratio. If bare_model_score is 0, returns float('inf').
        """
        decomposition = self.instrument.decompose(result)

        bare_score = require_finite_non_neg_float(decomposition["model_capacity"], "bare_score")
        scaffold_score = require_finite_float(
            decomposition["scaffold_contribution"], "scaffold_score"
        )

        if bare_score == 0.0:
            return float("inf") if scaffold_score > 0.0 else 0.0

        return scaffold_score / bare_score
