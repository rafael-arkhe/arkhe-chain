//! Host-owned calibration ingestion and on-demand PostgreSQL snapshot hydration.
//!
//! Reads tenant-scoped `PREDICTION_KIND` and `OUTCOME_KIND` envelopes from
//! `PgWormGraph`, validates every loaded envelope through
//! `arkhe_cognition_sdk::HostAdmission::admit` before constructing an immutable
//! `EvidenceReader` snapshot, and invokes `arkhe_metacognition::assess_cohort_with_calibration`.
//! Never grants execution authority outside `ContainmentGate`.

use arkhe_cognition_sdk::{EvidenceEnvelope, EvidenceReader, HostAdmission, PresentedEvidence};
use arkhe_core::{
    canonical::encode_value, evidence::EvidenceReader as CoreEvidenceReader,
    worker::WorkerExecutionRecord, Digest32,
};
use arkhe_metacognition::{
    assess_cohort_with_calibration,
    self_model::{
        outcome_payload_digest, prediction_payload_digest, CalibrationReport, ResolvedPrediction,
        MAX_RESOLUTIONS, OUTCOME_KIND, PREDICTION_KIND,
    },
    SelfAssessment,
};
use arkhe_wormgraph::postgres::PgWormGraph;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{collections::HashMap, sync::Arc};

pub const COHORT_DOMAIN: &[u8] = b"AKG:METACOG:COHORT:v1\0";
pub const PAYLOAD_DOMAIN: &[u8] = b"AKG:METACOG:PAYLOAD:v1\0";
pub const RECORD_DOMAIN: &[u8] = b"AKG:METACOG:RECORD:v1\0";

pub const OBJECT_TYPE_PREDICTION: &str = "CalibrationPrediction";
pub const OBJECT_TYPE_OUTCOME: &str = "CalibrationOutcome";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredPredictionPayload {
    pub cohort_id: String,
    pub predicted_bps: u16,
    pub predicted_at: i64,
    pub prediction_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredOutcomePayload {
    pub prediction_ref: Digest32,
    pub observed: bool,
    pub resolved_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PredictionReceipt {
    pub record_hash: Digest32,
    pub cohort: Digest32,
    pub payload_digest: Digest32,
}

#[derive(Debug, Clone, Serialize)]
pub struct OutcomeReceipt {
    pub record_hash: Digest32,
    pub prediction_ref: Digest32,
    pub payload_digest: Digest32,
}

pub fn cohort_digest(cohort_id: &str) -> Result<Digest32, &'static str> {
    let trimmed = cohort_id.trim();
    if trimmed.is_empty() || trimmed != cohort_id || cohort_id.len() > 256 {
        return Err("invalid cohort_id");
    }
    Ok(Digest32::blake3(COHORT_DOMAIN, cohort_id.as_bytes()))
}

fn prediction_payload_bytes(cohort: Digest32, predicted_bps: u16, predicted_at: i64) -> Vec<u8> {
    encode_value(&json!({
        "type": PREDICTION_KIND,
        "input_digest": cohort,
        "predicted_bps": predicted_bps,
        "predicted_at": predicted_at,
    }))
}

fn outcome_payload_bytes(prediction_ref: Digest32, observed: bool, resolved_at: i64) -> Vec<u8> {
    encode_value(&json!({
        "type": OUTCOME_KIND,
        "input_digest": prediction_ref,
        "observed": u8::from(observed),
        "resolved_at": resolved_at,
    }))
}

fn prediction_record_bytes(
    cohort: Digest32,
    payload_digest: Digest32,
    prediction_id: &str,
) -> Vec<u8> {
    encode_value(&json!({
        "kind": PREDICTION_KIND,
        "subject": cohort,
        "payload_digest": payload_digest,
        "prediction_id": prediction_id,
    }))
}

fn outcome_record_bytes(prediction_ref: Digest32, payload_digest: Digest32) -> Vec<u8> {
    encode_value(&json!({
        "kind": OUTCOME_KIND,
        "subject": prediction_ref,
        "payload_digest": payload_digest,
        "causal_parents": [prediction_ref],
    }))
}

/// Host calibration adapter backed by `PgWormGraph`.
pub struct HostCalibrationAdapter {
    store: Arc<PgWormGraph>,
}

impl HostCalibrationAdapter {
    pub fn new(store: Arc<PgWormGraph>) -> Self {
        Self { store }
    }

    /// Persist a tenant-scoped `PREDICTION_KIND` envelope and its canonical
    /// payload metadata atomically in PostgreSQL.
    pub async fn ingest_prediction(
        &self,
        cohort_id: &str,
        prediction_id: &str,
        predicted_bps: u16,
        predicted_at: i64,
    ) -> Result<PredictionReceipt, String> {
        let cohort = cohort_digest(cohort_id).map_err(str::to_string)?;
        if prediction_id.trim().is_empty()
            || prediction_id != prediction_id.trim()
            || prediction_id.len() > 256
        {
            return Err("invalid prediction_id".into());
        }
        let payload_digest = prediction_payload_digest(cohort, predicted_bps, predicted_at)
            .map_err(str::to_string)?;
        let record_bytes = prediction_record_bytes(cohort, payload_digest, prediction_id);
        let record_hash = Digest32::blake3(RECORD_DOMAIN, &record_bytes);

        let envelope = EvidenceEnvelope {
            record_hash,
            kind: PREDICTION_KIND.into(),
            subject: cohort,
            payload_digest,
            policy_digest: None,
            causal_parents: vec![],
        };
        let stored = StoredPredictionPayload {
            cohort_id: cohort_id.into(),
            predicted_bps,
            predicted_at,
            prediction_id: prediction_id.into(),
        };
        let stored_bytes = serde_json::to_vec(&stored).map_err(|e| e.to_string())?;
        self.store
            .commit_calibration_record(OBJECT_TYPE_PREDICTION, envelope, &stored_bytes)
            .await?;

        Ok(PredictionReceipt {
            record_hash,
            cohort,
            payload_digest,
        })
    }

    /// Persist a tenant-scoped `OUTCOME_KIND` envelope causally bound to an
    /// already-admitted prediction envelope.
    pub async fn ingest_outcome(
        &self,
        prediction_ref: Digest32,
        observed: bool,
        resolved_at: i64,
    ) -> Result<OutcomeReceipt, String> {
        if prediction_ref == Digest32::ZERO {
            return Err("invalid prediction_ref".into());
        }
        let Some(pred_env) = self.store.get(prediction_ref).await? else {
            return Err("prediction evidence missing".into());
        };
        if pred_env.kind != PREDICTION_KIND {
            return Err("referenced record is not a calibration prediction".into());
        }
        let Some(pred_bytes) = self
            .store
            .canonical_object(OBJECT_TYPE_PREDICTION, prediction_ref)
            .await?
        else {
            return Err("prediction payload missing".into());
        };
        let pred_payload: StoredPredictionPayload =
            serde_json::from_slice(&pred_bytes).map_err(|e| e.to_string())?;
        if resolved_at <= pred_payload.predicted_at {
            return Err("outcome must be recorded after its prediction".into());
        }

        let payload_digest = outcome_payload_digest(prediction_ref, observed, resolved_at)
            .map_err(str::to_string)?;
        let record_bytes = outcome_record_bytes(prediction_ref, payload_digest);
        let record_hash = Digest32::blake3(RECORD_DOMAIN, &record_bytes);

        let envelope = EvidenceEnvelope {
            record_hash,
            kind: OUTCOME_KIND.into(),
            subject: prediction_ref,
            payload_digest,
            policy_digest: pred_env.policy_digest,
            causal_parents: vec![prediction_ref],
        };
        let stored = StoredOutcomePayload {
            prediction_ref,
            observed,
            resolved_at,
        };
        let stored_bytes = serde_json::to_vec(&stored).map_err(|e| e.to_string())?;
        self.store
            .commit_calibration_record(OBJECT_TYPE_OUTCOME, envelope, &stored_bytes)
            .await?;

        Ok(OutcomeReceipt {
            record_hash,
            prediction_ref,
            payload_digest,
        })
    }

    /// Load tenant-scoped cohort envelopes and canonical payloads from
    /// PostgreSQL (`arkhe_read`), validate every envelope through
    /// `HostAdmission::admit`, and return resolved samples alongside the
    /// immutable `EvidenceReader` snapshot.
    pub async fn hydrate_cohort_snapshot(
        &self,
        cohort_id: &str,
    ) -> Result<(Digest32, Vec<ResolvedPrediction>, EvidenceReader), String> {
        let cohort = cohort_digest(cohort_id).map_err(str::to_string)?;
        let envelopes = self
            .store
            .load_cohort_envelopes(cohort, PREDICTION_KIND, OUTCOME_KIND, MAX_RESOLUTIONS)
            .await?;
        let pred_hashes: Vec<Digest32> = envelopes
            .iter()
            .filter(|e| e.kind == PREDICTION_KIND)
            .map(|e| e.record_hash)
            .collect();
        let outcome_hashes: Vec<Digest32> = envelopes
            .iter()
            .filter(|e| e.kind == OUTCOME_KIND)
            .map(|e| e.record_hash)
            .collect();

        let pred_objects = self
            .store
            .load_canonical_objects(OBJECT_TYPE_PREDICTION, &pred_hashes)
            .await?;
        let outcome_objects = self
            .store
            .load_canonical_objects(OBJECT_TYPE_OUTCOME, &outcome_hashes)
            .await?;

        let (samples, reader) = admit_loaded_cohort(
            cohort_id,
            cohort,
            &envelopes,
            &pred_objects,
            &outcome_objects,
        )?;
        Ok((cohort, samples, reader))
    }

    /// Hydrate cohort evidence on demand from PostgreSQL through
    /// `HostAdmission::admit` and execute `arkhe_metacognition::assess_cohort_with_calibration`.
    #[allow(clippy::too_many_arguments)]
    pub async fn assess_cohort(
        &self,
        cohort_id: &str,
        input_digest: Digest32,
        output_digest: Digest32,
        evidence_refs: Vec<Digest32>,
        predicted_bps: u16,
        minimum_samples: u32,
    ) -> Result<(SelfAssessment, CalibrationReport, WorkerExecutionRecord), String> {
        let (cohort, samples, reader) = self.hydrate_cohort_snapshot(cohort_id).await?;
        assess_cohort_with_calibration(
            input_digest,
            output_digest,
            evidence_refs,
            cohort,
            predicted_bps,
            minimum_samples,
            &samples,
            &reader,
        )
        .map_err(str::to_string)
    }
}

/// Pure host admission boundary: validates loaded envelopes and stored payload
/// bytes through `HostAdmission::admit` before returning an immutable
/// `EvidenceReader` snapshot and resolved prediction samples.
pub fn admit_loaded_cohort(
    cohort_id: &str,
    cohort: Digest32,
    envelopes: &[EvidenceEnvelope],
    pred_objects: &HashMap<Digest32, Vec<u8>>,
    outcome_objects: &HashMap<Digest32, Vec<u8>>,
) -> Result<(Vec<ResolvedPrediction>, EvidenceReader), String> {
    if envelopes.is_empty() {
        let reader = EvidenceReader::from_snapshot(Vec::new()).map_err(str::to_string)?;
        return Ok((Vec::new(), reader));
    }

    struct OwnedPresented {
        envelope: EvidenceEnvelope,
        payload: Vec<u8>,
        record_bytes: Vec<u8>,
        subject_domain: &'static [u8],
        subject_bytes: Vec<u8>,
    }

    let mut owned = Vec::with_capacity(envelopes.len());
    let mut pred_meta: HashMap<Digest32, (StoredPredictionPayload, Vec<u8>)> = HashMap::new();
    let mut samples = Vec::new();

    // First pass: validate and collect predictions so causal parents exist first.
    for env in envelopes.iter().filter(|e| e.kind == PREDICTION_KIND) {
        let raw = pred_objects
            .get(&env.record_hash)
            .ok_or_else(|| "missing prediction payload object".to_string())?;
        let stored: StoredPredictionPayload = serde_json::from_slice(raw)
            .map_err(|_| "invalid stored prediction payload".to_string())?;
        if stored.cohort_id != cohort_id {
            return Err("prediction cohort_id mismatch".into());
        }
        let payload = prediction_payload_bytes(cohort, stored.predicted_bps, stored.predicted_at);
        let record_bytes =
            prediction_record_bytes(cohort, env.payload_digest, &stored.prediction_id);
        pred_meta.insert(env.record_hash, (stored, record_bytes.clone()));
        owned.push(OwnedPresented {
            envelope: env.clone(),
            payload,
            record_bytes,
            subject_domain: COHORT_DOMAIN,
            subject_bytes: cohort_id.as_bytes().to_vec(),
        });
    }

    // Second pass: validate and collect outcomes referencing admitted predictions.
    for env in envelopes.iter().filter(|e| e.kind == OUTCOME_KIND) {
        let raw = outcome_objects
            .get(&env.record_hash)
            .ok_or_else(|| "missing outcome payload object".to_string())?;
        let stored: StoredOutcomePayload = serde_json::from_slice(raw)
            .map_err(|_| "invalid stored outcome payload".to_string())?;
        let (pred, pred_record_bytes) = pred_meta
            .get(&stored.prediction_ref)
            .ok_or_else(|| "outcome references unadmitted prediction".to_string())?;
        let payload =
            outcome_payload_bytes(stored.prediction_ref, stored.observed, stored.resolved_at);
        let record_bytes = outcome_record_bytes(stored.prediction_ref, env.payload_digest);
        samples.push(ResolvedPrediction {
            prediction_ref: stored.prediction_ref,
            outcome_ref: env.record_hash,
            predicted_bps: pred.predicted_bps,
            observed: stored.observed,
            predicted_at: pred.predicted_at,
            resolved_at: stored.resolved_at,
        });
        owned.push(OwnedPresented {
            envelope: env.clone(),
            payload,
            record_bytes,
            subject_domain: RECORD_DOMAIN,
            subject_bytes: pred_record_bytes.clone(),
        });
    }

    if owned.len() != envelopes.len() {
        return Err("unexpected envelope kind in cohort snapshot".into());
    }

    let presented: Vec<PresentedEvidence<'_>> = owned
        .iter()
        .map(|item| PresentedEvidence {
            envelope: item.envelope.clone(),
            payload_domain: PAYLOAD_DOMAIN,
            payload: &item.payload,
            record_domain: RECORD_DOMAIN,
            record_bytes: &item.record_bytes,
            subject_domain: item.subject_domain,
            subject_bytes: &item.subject_bytes,
            policy_domain: b"",
            policy: b"",
        })
        .collect();

    let mut admission = HostAdmission::default();
    let reader = admission.admit(presented).map_err(str::to_string)?;
    Ok((samples, reader))
}
