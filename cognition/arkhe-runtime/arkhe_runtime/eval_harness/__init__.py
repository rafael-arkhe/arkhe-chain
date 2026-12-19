"""Superfície `eval_harness` conectada ao Contrato Canônico F1."""

from arkhe_runtime.experiment_contract import (
    DependencyGraph,
    ExperimentManifest,
    ForecastRecord,
    MeasurementRecord,
    TaskRecord,
    TaskState,
    VerdictRecord,
    evaluate_task_completion,
    invalidate_on_dependency_change,
    transition_task_state,
)

from .decomposition import DecompositionInstrument, TaskResult
from .harness_ratio import HarnessRatioCalculator
from .instrument import EvaluatorInstrument

__all__ = [
    "DecompositionInstrument",
    "DependencyGraph",
    "EvaluatorInstrument",
    "ExperimentManifest",
    "ForecastRecord",
    "HarnessRatioCalculator",
    "MeasurementRecord",
    "TaskRecord",
    "TaskResult",
    "TaskState",
    "VerdictRecord",
    "evaluate_task_completion",
    "invalidate_on_dependency_change",
    "transition_task_state",
]
