-- Additive migration: consolidate WormGraph writes into SECURITY INVOKER PL/pgSQL functions.
-- Original migrations remain immutable.

-- Allow all object types already written by PgWormGraph in work_objects.
ALTER TABLE public.work_objects
  DROP CONSTRAINT IF EXISTS work_objects_object_type_check;
ALTER TABLE public.work_objects
  ADD CONSTRAINT work_objects_object_type_check
  CHECK (object_type IN (
    'WorkIntent',
    'WorkerExecutionRecord',
    'AuthenticatedPolicyRequest',
    'FormalProof'
  ));

-- Internal helper: verify every distinct causal parent exists in wormgraph_records
-- for the active tenant (RLS and tenant_id filter both apply under SECURITY INVOKER).
CREATE OR REPLACE FUNCTION public.arkhe_wormgraph_require_parents(
  p_tenant_id text,
  p_parents bytea[]
) RETURNS void
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_unique_parents bytea[];
  v_found bigint;
BEGIN
  IF p_parents IS NULL OR cardinality(p_parents) = 0 THEN
    RETURN;
  END IF;

  IF EXISTS (SELECT 1 FROM unnest(p_parents) AS p WHERE p IS NULL) THEN
    RAISE EXCEPTION 'evidence parent is not readable in this tenant'
      USING ERRCODE = 'AK001', DETAIL = 'arkhe_missing_parent';
  END IF;

  SELECT ARRAY(SELECT DISTINCT p FROM unnest(p_parents) AS p)
    INTO v_unique_parents;

  SELECT count(*)
    INTO v_found
    FROM public.wormgraph_records
   WHERE tenant_id = p_tenant_id
     AND record_hash = ANY(v_unique_parents);

  IF v_found <> cardinality(v_unique_parents)::bigint THEN
    RAISE EXCEPTION 'evidence parent is not readable in this tenant'
      USING ERRCODE = 'AK001', DETAIL = 'arkhe_missing_parent';
  END IF;
END;
$$;

-- Internal helper: insert a work_objects row idempotently, comparing stored
-- canonical_bytes in-database only when ON CONFLICT DO NOTHING yields ROW_COUNT = 0.
CREATE OR REPLACE FUNCTION public.arkhe_wormgraph_insert_work_object(
  p_tenant_id text,
  p_object_type text,
  p_object_digest bytea,
  p_canonical_bytes bytea,
  p_conflict_code text DEFAULT 'AK002',
  p_conflict_detail text DEFAULT 'arkhe_object_conflict',
  p_conflict_message text DEFAULT 'object digest already bound to different canonical bytes'
) RETURNS void
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_inserted integer;
  v_stored bytea;
BEGIN
  INSERT INTO public.work_objects (
    tenant_id,
    object_type,
    object_digest,
    canonical_bytes
  )
  VALUES (
    p_tenant_id,
    p_object_type,
    p_object_digest,
    p_canonical_bytes
  )
  ON CONFLICT (tenant_id, object_type, object_digest) DO NOTHING;

  GET DIAGNOSTICS v_inserted = ROW_COUNT;
  IF v_inserted = 0 THEN
    SELECT canonical_bytes
      INTO v_stored
      FROM public.work_objects
     WHERE tenant_id = p_tenant_id
       AND object_type = p_object_type
       AND object_digest = p_object_digest;

    IF NOT FOUND OR v_stored IS DISTINCT FROM p_canonical_bytes THEN
      RAISE EXCEPTION '%', p_conflict_message
        USING ERRCODE = p_conflict_code, DETAIL = p_conflict_detail;
    END IF;
  END IF;
END;
$$;

-- Commit a single EvidenceEnvelope under the per-tenant advisory lock, checking
-- causal parents and verifying conflicting envelopes only when ROW_COUNT = 0.
CREATE OR REPLACE FUNCTION public.arkhe_wormgraph_commit_envelope(
  p_tenant_id text,
  p_record_hash bytea,
  p_envelope jsonb,
  p_causal_parents bytea[]
) RETURNS void
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_inserted integer;
  v_stored jsonb;
BEGIN
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended('arkhe:wormgraph:' || p_tenant_id, 0)
  );

  PERFORM public.arkhe_wormgraph_require_parents(p_tenant_id, p_causal_parents);

  INSERT INTO public.wormgraph_records (
    tenant_id,
    record_hash,
    envelope
  )
  VALUES (
    p_tenant_id,
    p_record_hash,
    p_envelope
  )
  ON CONFLICT (tenant_id, record_hash) DO NOTHING;

  GET DIAGNOSTICS v_inserted = ROW_COUNT;
  IF v_inserted = 0 THEN
    SELECT envelope
      INTO v_stored
      FROM public.wormgraph_records
     WHERE tenant_id = p_tenant_id
       AND record_hash = p_record_hash;

    IF NOT FOUND OR v_stored IS DISTINCT FROM p_envelope THEN
      RAISE EXCEPTION 'same record_hash bound to different envelope'
        USING ERRCODE = 'AK003', DETAIL = 'arkhe_envelope_conflict';
    END IF;
  END IF;
END;
$$;

-- Commit WorkIntent + WorkerExecutionRecord + EvidenceEnvelope in one call.
CREATE OR REPLACE FUNCTION public.arkhe_wormgraph_commit_work(
  p_tenant_id text,
  p_context_refs bytea[],
  p_intent_digest bytea,
  p_intent_bytes bytea,
  p_worker_digest bytea,
  p_worker_bytes bytea,
  p_record_hash bytea,
  p_envelope jsonb,
  p_causal_parents bytea[]
) RETURNS void
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
BEGIN
  PERFORM public.arkhe_wormgraph_require_parents(p_tenant_id, p_context_refs);
  PERFORM public.arkhe_wormgraph_insert_work_object(
    p_tenant_id,
    'WorkIntent',
    p_intent_digest,
    p_intent_bytes
  );
  PERFORM public.arkhe_wormgraph_insert_work_object(
    p_tenant_id,
    'WorkerExecutionRecord',
    p_worker_digest,
    p_worker_bytes
  );
  PERFORM public.arkhe_wormgraph_commit_envelope(
    p_tenant_id,
    p_record_hash,
    p_envelope,
    p_causal_parents
  );
END;
$$;

-- Commit protected WorkIntent + authorization EvidenceEnvelope in one call.
CREATE OR REPLACE FUNCTION public.arkhe_wormgraph_commit_protected_work(
  p_tenant_id text,
  p_context_refs bytea[],
  p_intent_digest bytea,
  p_intent_bytes bytea,
  p_record_hash bytea,
  p_envelope jsonb,
  p_causal_parents bytea[]
) RETURNS void
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
BEGIN
  PERFORM public.arkhe_wormgraph_require_parents(p_tenant_id, p_context_refs);
  PERFORM public.arkhe_wormgraph_insert_work_object(
    p_tenant_id,
    'WorkIntent',
    p_intent_digest,
    p_intent_bytes
  );
  PERFORM public.arkhe_wormgraph_commit_envelope(
    p_tenant_id,
    p_record_hash,
    p_envelope,
    p_causal_parents
  );
END;
$$;

-- Commit verified WorkerExecutionRecord + EvidenceEnvelope in one call.
CREATE OR REPLACE FUNCTION public.arkhe_wormgraph_commit_verified_worker(
  p_tenant_id text,
  p_worker_digest bytea,
  p_worker_bytes bytea,
  p_record_hash bytea,
  p_envelope jsonb,
  p_causal_parents bytea[]
) RETURNS void
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
BEGIN
  PERFORM public.arkhe_wormgraph_insert_work_object(
    p_tenant_id,
    'WorkerExecutionRecord',
    p_worker_digest,
    p_worker_bytes
  );
  PERFORM public.arkhe_wormgraph_commit_envelope(
    p_tenant_id,
    p_record_hash,
    p_envelope,
    p_causal_parents
  );
END;
$$;

-- Commit FormalProof object + EvidenceEnvelope in one call.
CREATE OR REPLACE FUNCTION public.arkhe_wormgraph_commit_formal_proof(
  p_tenant_id text,
  p_worker_digest bytea,
  p_proof_bytes bytea,
  p_record_hash bytea,
  p_envelope jsonb,
  p_causal_parents bytea[]
) RETURNS void
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
BEGIN
  PERFORM public.arkhe_wormgraph_insert_work_object(
    p_tenant_id,
    'FormalProof',
    p_worker_digest,
    p_proof_bytes,
    'AK005',
    'arkhe_formal_proof_conflict',
    'formal proof already bound to different bytes'
  );
  PERFORM public.arkhe_wormgraph_commit_envelope(
    p_tenant_id,
    p_record_hash,
    p_envelope,
    p_causal_parents
  );
END;
$$;

-- Commit AuthenticatedPolicyRequest object in one call.
CREATE OR REPLACE FUNCTION public.arkhe_wormgraph_commit_authenticated_policy_request(
  p_tenant_id text,
  p_worker_digest bytea,
  p_request_json bytea
) RETURNS void
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
BEGIN
  PERFORM public.arkhe_wormgraph_insert_work_object(
    p_tenant_id,
    'AuthenticatedPolicyRequest',
    p_worker_digest,
    p_request_json,
    'AK004',
    'arkhe_policy_request_conflict',
    'authenticated policy request already bound to different bytes'
  );
END;
$$;

-- Strict least privilege: revoke PUBLIC and grant EXECUTE only to arkhe_append.
REVOKE ALL ON FUNCTION public.arkhe_wormgraph_require_parents(text, bytea[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.arkhe_wormgraph_require_parents(text, bytea[]) TO arkhe_append;

REVOKE ALL ON FUNCTION public.arkhe_wormgraph_insert_work_object(text, text, bytea, bytea, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.arkhe_wormgraph_insert_work_object(text, text, bytea, bytea, text, text, text) TO arkhe_append;

REVOKE ALL ON FUNCTION public.arkhe_wormgraph_commit_envelope(text, bytea, jsonb, bytea[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.arkhe_wormgraph_commit_envelope(text, bytea, jsonb, bytea[]) TO arkhe_append;

REVOKE ALL ON FUNCTION public.arkhe_wormgraph_commit_work(text, bytea[], bytea, bytea, bytea, bytea, bytea, jsonb, bytea[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.arkhe_wormgraph_commit_work(text, bytea[], bytea, bytea, bytea, bytea, bytea, jsonb, bytea[]) TO arkhe_append;

REVOKE ALL ON FUNCTION public.arkhe_wormgraph_commit_protected_work(text, bytea[], bytea, bytea, bytea, jsonb, bytea[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.arkhe_wormgraph_commit_protected_work(text, bytea[], bytea, bytea, bytea, jsonb, bytea[]) TO arkhe_append;

REVOKE ALL ON FUNCTION public.arkhe_wormgraph_commit_verified_worker(text, bytea, bytea, bytea, jsonb, bytea[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.arkhe_wormgraph_commit_verified_worker(text, bytea, bytea, bytea, jsonb, bytea[]) TO arkhe_append;

REVOKE ALL ON FUNCTION public.arkhe_wormgraph_commit_formal_proof(text, bytea, bytea, bytea, jsonb, bytea[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.arkhe_wormgraph_commit_formal_proof(text, bytea, bytea, bytea, jsonb, bytea[]) TO arkhe_append;

REVOKE ALL ON FUNCTION public.arkhe_wormgraph_commit_authenticated_policy_request(text, bytea, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.arkhe_wormgraph_commit_authenticated_policy_request(text, bytea, bytea) TO arkhe_append;
