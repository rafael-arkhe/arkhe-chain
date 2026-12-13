-- Additive migration: index cohort envelopes on wormgraph_records and allow
-- calibration payload objects in work_objects for restart-safe HostAdmission.
-- Original migrations remain immutable.

CREATE INDEX IF NOT EXISTS idx_wormgraph_records_tenant_kind_subject
  ON public.wormgraph_records (tenant_id, (envelope->>'kind'), (envelope->'subject'));

ALTER TABLE public.work_objects
  DROP CONSTRAINT IF EXISTS work_objects_object_type_check;
ALTER TABLE public.work_objects
  ADD CONSTRAINT work_objects_object_type_check
  CHECK (object_type IN (
    'WorkIntent',
    'WorkerExecutionRecord',
    'AuthenticatedPolicyRequest',
    'FormalProof',
    'CalibrationPrediction',
    'CalibrationOutcome'
  ));
