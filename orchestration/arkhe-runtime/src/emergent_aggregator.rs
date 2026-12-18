//! Fail-closed cross-instance correlated audit sink and emergent effect aggregator (Layer L10).

use arkhe_federation_proto::{
    verify_correlated_audit_record, CorrelatedAuditRecord, EffectVector, EmergentInvariantVerdict,
};
use async_trait::async_trait;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashMap},
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
};

/// Policy budget governing aggregate emergent effects across fleet instances in a causal window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmergentPolicyBudget {
    /// Maximum cumulative risk cost (scaled by 1e6) across instances in the active window.
    pub max_risk_e6: u64,
    /// Maximum cumulative resource delta (scaled by 1e6) across instances in the active window.
    pub max_resource_e6: u64,
    /// Maximum cumulative blast radius (basis points, 0..=10_000) across instances.
    pub max_blast_radius_bps: u32,
    /// Maximum tolerated logical clock regression / skew before failing closed.
    pub max_clock_skew: u64,
}

impl Default for EmergentPolicyBudget {
    fn default() -> Self {
        Self {
            max_risk_e6: 1_000_000,
            max_resource_e6: 1_000_000,
            max_blast_radius_bps: 10_000,
            max_clock_skew: 64,
        }
    }
}

/// Durable append-only sink for signed cross-instance [`CorrelatedAuditRecord`] envelopes.
#[async_trait]
pub trait CorrelatedAuditSink: Send + Sync {
    /// Appends a signed [`CorrelatedAuditRecord`] durably. Returns an error on persistence failure
    /// so callers fail closed without silent drops.
    async fn append_record(&self, record: CorrelatedAuditRecord) -> Result<(), String>;

    /// Recovers the latest `(logical_clock, canonical_digest)` tail state for `instance_id`,
    /// verifying persisted records against `verifying_key` in fail-closed mode.
    ///
    /// Returns `Ok(None)` only when the sink contains no records for `instance_id`.
    fn recover_tail_state(
        &self,
        instance_id: &str,
        verifying_key: &VerifyingKey,
    ) -> Result<Option<(u64, [u8; 32])>, String>;
}

/// Fail-closed aggregator evaluating composite [`EffectVector`]s across multiple fleet instances
/// before Layer 5 execution dispatch.
#[async_trait]
pub trait EmergentEffectAggregator: Send + Sync {
    /// Evaluates whether reserving `effect` stays within the global fleet policy budget.
    /// Returns `Ok(verdict)` with `verdict.allowed == false` when the aggregate exceeds policy,
    /// or `Err(...)` when the aggregator state is unavailable or desynchronized (fail-closed).
    async fn evaluate_and_reserve(
        &self,
        effect: EffectVector,
    ) -> Result<EmergentInvariantVerdict, String>;
}

/// Canonical JSON serialization of a [`CorrelatedAuditRecord`] for append-only NDJSON persistence.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedCorrelatedAuditLine {
    pub protocol_version: String,
    pub instance_id: String,
    pub region_id: String,
    pub correlation_id: String,
    pub logical_clock: u64,
    pub source_component: String,
    pub stage: String,
    pub intent_digest_hex: String,
    pub error_code: String,
    pub payload_digest_hex: String,
    pub prev_hash_hex: String,
    pub canonical_digest_hex: String,
    pub signer_public_key_hex: String,
    pub signature_hex: String,
}

impl PersistedCorrelatedAuditLine {
    #[must_use]
    pub fn from_proto(record: &CorrelatedAuditRecord) -> Self {
        Self {
            protocol_version: record.protocol_version.clone(),
            instance_id: record.instance_id.clone(),
            region_id: record.region_id.clone(),
            correlation_id: record.correlation_id.clone(),
            logical_clock: record.logical_clock,
            source_component: record.source_component.clone(),
            stage: record.stage.clone(),
            intent_digest_hex: hex::encode(&record.intent_digest),
            error_code: record.error_code.clone(),
            payload_digest_hex: hex::encode(&record.payload_digest),
            prev_hash_hex: hex::encode(&record.prev_hash),
            canonical_digest_hex: hex::encode(&record.canonical_digest),
            signer_public_key_hex: hex::encode(&record.signer_public_key),
            signature_hex: hex::encode(&record.signature),
        }
    }

    pub fn to_proto(&self) -> Result<CorrelatedAuditRecord, String> {
        Ok(CorrelatedAuditRecord {
            protocol_version: self.protocol_version.clone(),
            instance_id: self.instance_id.clone(),
            region_id: self.region_id.clone(),
            correlation_id: self.correlation_id.clone(),
            logical_clock: self.logical_clock,
            source_component: self.source_component.clone(),
            stage: self.stage.clone(),
            intent_digest: hex::decode(&self.intent_digest_hex).map_err(|e| e.to_string())?,
            error_code: self.error_code.clone(),
            payload_digest: hex::decode(&self.payload_digest_hex).map_err(|e| e.to_string())?,
            prev_hash: hex::decode(&self.prev_hash_hex).map_err(|e| e.to_string())?,
            canonical_digest: hex::decode(&self.canonical_digest_hex).map_err(|e| e.to_string())?,
            signer_public_key: hex::decode(&self.signer_public_key_hex)
                .map_err(|e| e.to_string())?,
            signature: hex::decode(&self.signature_hex).map_err(|e| e.to_string())?,
        })
    }
}

/// Durable append-only NDJSON sink for signed [`CorrelatedAuditRecord`]s with `sync_data` durability.
pub struct NdjsonCorrelatedAuditSink {
    path: PathBuf,
    write_lock: Mutex<()>,
    unavailable: AtomicBool,
}

impl NdjsonCorrelatedAuditSink {
    pub fn open(path: PathBuf) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create correlated audit dir: {e}"))?;
            }
        }
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| {
                format!(
                    "failed to open correlated audit sink {}: {e}",
                    path.display()
                )
            })?;
        Ok(Self {
            path,
            write_lock: Mutex::new(()),
            unavailable: AtomicBool::new(false),
        })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Injects a fail-closed persistence fault for testing.
    pub fn set_unavailable(&self, unavailable: bool) {
        self.unavailable.store(unavailable, Ordering::Release);
    }

    /// Reads all persisted correlated audit records from disk.
    pub fn read_all(&self) -> Result<Vec<CorrelatedAuditRecord>, String> {
        read_correlated_audit_log(&self.path)
    }
}

#[async_trait]
impl CorrelatedAuditSink for NdjsonCorrelatedAuditSink {
    async fn append_record(&self, record: CorrelatedAuditRecord) -> Result<(), String> {
        if self.unavailable.load(Ordering::Acquire) {
            return Err("FAIL_CLOSED: correlated audit sink unavailable".into());
        }
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| "FAIL_CLOSED: correlated audit sink lock poisoned".to_string())?;
        let persisted = PersistedCorrelatedAuditLine::from_proto(&record);
        let mut line = serde_json::to_string(&persisted)
            .map_err(|e| format!("failed to serialize CorrelatedAuditRecord: {e}"))?;
        line.push('\n');
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| format!("failed to open correlated audit sink: {e}"))?;
        file.write_all(line.as_bytes())
            .map_err(|e| format!("failed to write correlated audit record: {e}"))?;
        file.flush()
            .map_err(|e| format!("failed to flush correlated audit record: {e}"))?;
        file.sync_data()
            .map_err(|e| format!("failed to sync correlated audit record: {e}"))?;
        Ok(())
    }

    fn recover_tail_state(
        &self,
        instance_id: &str,
        verifying_key: &VerifyingKey,
    ) -> Result<Option<(u64, [u8; 32])>, String> {
        if self.unavailable.load(Ordering::Acquire) {
            return Err("FAIL_CLOSED: correlated audit sink unavailable".into());
        }
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| "FAIL_CLOSED: correlated audit sink lock poisoned".to_string())?;
        let file = File::open(&self.path).map_err(|e| {
            format!(
                "FAIL_CLOSED: failed to open correlated audit sink {}: {e}",
                self.path.display()
            )
        })?;
        let reader = BufReader::new(file);
        let mut tail: Option<(u64, [u8; 32])> = None;
        for (idx, line) in reader.lines().enumerate() {
            let line_no = idx + 1;
            let raw = line.map_err(|e| {
                format!(
                    "FAIL_CLOSED: I/O error reading correlated audit log at line {line_no}: {e}"
                )
            })?;
            if raw.trim().is_empty() {
                continue;
            }
            let parsed: PersistedCorrelatedAuditLine = serde_json::from_str(&raw).map_err(|e| {
                format!("FAIL_CLOSED: invalid JSON in correlated audit log at line {line_no}: {e}")
            })?;
            let rec = parsed.to_proto().map_err(|e| {
                format!(
                    "FAIL_CLOSED: invalid hex field in correlated audit log at line {line_no}: {e}"
                )
            })?;
            if rec.instance_id != instance_id {
                continue;
            }
            let digest = verify_correlated_audit_record(&rec, verifying_key).map_err(|e| {
                format!("FAIL_CLOSED: correlated audit verification failed at line {line_no}: {e}")
            })?;
            let expected_prev = tail.map(|(_, hash)| hash).unwrap_or([0u8; 32]);
            if rec.prev_hash.as_slice() != expected_prev.as_slice() {
                return Err(format!(
                    "FAIL_CLOSED: broken BLAKE3 prev_hash chain for instance '{instance_id}' at line {line_no}"
                ));
            }
            if let Some((prev_clock, _)) = tail {
                if rec.logical_clock <= prev_clock {
                    return Err(format!(
                        "FAIL_CLOSED: non-monotonic logical_clock for instance '{instance_id}' at line {line_no} ({} <= {prev_clock})",
                        rec.logical_clock
                    ));
                }
            }
            tail = Some((rec.logical_clock, digest));
        }
        Ok(tail)
    }
}

/// Reads all [`CorrelatedAuditRecord`]s from an append-only NDJSON audit log.
pub fn read_correlated_audit_log(path: &Path) -> Result<Vec<CorrelatedAuditRecord>, String> {
    let file = File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let reader = BufReader::new(file);
    let mut records = Vec::new();
    for (idx, line) in reader.lines().enumerate() {
        let raw = line.map_err(|e| format!("I/O error at line {}: {e}", idx + 1))?;
        if raw.trim().is_empty() {
            continue;
        }
        let parsed: PersistedCorrelatedAuditLine = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid JSON at line {}: {e}", idx + 1))?;
        records.push(parsed.to_proto()?);
    }
    Ok(records)
}

/// Offline verifier over a shared multi-instance correlated audit NDJSON log.
///
/// Verifies every record's BLAKE3 canonical digest, Ed25519 signature against `trusted_keys`
/// (indexed by `instance_id`), and per-instance `prev_hash` chaining.
pub fn verify_correlated_audit_log(
    path: &Path,
    trusted_keys: &HashMap<String, VerifyingKey>,
) -> Result<Vec<CorrelatedAuditRecord>, String> {
    let records = read_correlated_audit_log(path)?;
    if records.is_empty() {
        return Err("correlated audit log is empty".into());
    }
    let mut last_hash_by_instance: HashMap<String, [u8; 32]> = HashMap::new();
    for (idx, rec) in records.iter().enumerate() {
        let vk = trusted_keys.get(&rec.instance_id).ok_or_else(|| {
            format!(
                "line {}: untrusted instance_id '{}'",
                idx + 1,
                rec.instance_id
            )
        })?;
        let digest = verify_correlated_audit_record(rec, vk)
            .map_err(|e| format!("line {}: {e}", idx + 1))?;
        let expected_prev = last_hash_by_instance
            .get(&rec.instance_id)
            .copied()
            .unwrap_or([0u8; 32]);
        if rec.prev_hash.as_slice() != expected_prev.as_slice() {
            return Err(format!(
                "line {}: broken BLAKE3 prev_hash chain for instance '{}'",
                idx + 1,
                rec.instance_id
            ));
        }
        last_hash_by_instance.insert(rec.instance_id.clone(), digest);
    }
    Ok(records)
}

/// In-memory append-only correlated audit sink (restricted to explicit non-production
/// `ARKHE_ALLOW_INMEMORY_FEDERATION_AUDIT=true` override and test builds).
#[derive(Default)]
pub struct InMemoryCorrelatedAuditSink {
    records: Mutex<Vec<CorrelatedAuditRecord>>,
    unavailable: AtomicBool,
}

impl InMemoryCorrelatedAuditSink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_unavailable(&self, unavailable: bool) {
        self.unavailable.store(unavailable, Ordering::Release);
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<CorrelatedAuditRecord> {
        self.records.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

#[async_trait]
impl CorrelatedAuditSink for InMemoryCorrelatedAuditSink {
    async fn append_record(&self, record: CorrelatedAuditRecord) -> Result<(), String> {
        if self.unavailable.load(Ordering::Acquire) {
            return Err("FAIL_CLOSED: correlated audit sink unavailable".into());
        }
        let mut guard = self
            .records
            .lock()
            .map_err(|_| "FAIL_CLOSED: correlated audit sink lock poisoned".to_string())?;
        guard.push(record);
        Ok(())
    }

    fn recover_tail_state(
        &self,
        instance_id: &str,
        verifying_key: &VerifyingKey,
    ) -> Result<Option<(u64, [u8; 32])>, String> {
        if self.unavailable.load(Ordering::Acquire) {
            return Err("FAIL_CLOSED: correlated audit sink unavailable".into());
        }
        let guard = self
            .records
            .lock()
            .map_err(|_| "FAIL_CLOSED: correlated audit sink lock poisoned".to_string())?;
        let mut tail: Option<(u64, [u8; 32])> = None;
        for (idx, rec) in guard.iter().enumerate() {
            let line_no = idx + 1;
            if rec.instance_id != instance_id {
                continue;
            }
            let digest = verify_correlated_audit_record(rec, verifying_key).map_err(|e| {
                format!(
                    "FAIL_CLOSED: correlated audit verification failed at record {line_no}: {e}"
                )
            })?;
            let expected_prev = tail.map(|(_, hash)| hash).unwrap_or([0u8; 32]);
            if rec.prev_hash.as_slice() != expected_prev.as_slice() {
                return Err(format!(
                    "FAIL_CLOSED: broken BLAKE3 prev_hash chain for instance '{instance_id}' at record {line_no}"
                ));
            }
            if let Some((prev_clock, _)) = tail {
                if rec.logical_clock <= prev_clock {
                    return Err(format!(
                        "FAIL_CLOSED: non-monotonic logical_clock for instance '{instance_id}' at record {line_no} ({} <= {prev_clock})",
                        rec.logical_clock
                    ));
                }
            }
            tail = Some((rec.logical_clock, digest));
        }
        Ok(tail)
    }
}

#[derive(Default)]
struct AggregatorState {
    aggregate_risk_e6: u64,
    aggregate_resource_e6: u64,
    aggregate_blast_radius_bps: u32,
    max_observed_clock: u64,
    last_clock_by_instance: HashMap<String, u64>,
    contributing_instances: BTreeSet<String>,
}

/// Fail-closed multi-instance emergent effect aggregator shared across fleet coordinators.
pub struct FleetEmergentEffectAggregator {
    budget: EmergentPolicyBudget,
    state: Mutex<AggregatorState>,
    unavailable: AtomicBool,
}

impl FleetEmergentEffectAggregator {
    #[must_use]
    pub fn new(budget: EmergentPolicyBudget) -> Self {
        Self {
            budget,
            state: Mutex::new(AggregatorState::default()),
            unavailable: AtomicBool::new(false),
        }
    }

    /// Injects a fail-closed unavailability fault for testing.
    pub fn set_unavailable(&self, unavailable: bool) {
        self.unavailable.store(unavailable, Ordering::Release);
    }
}

#[async_trait]
impl EmergentEffectAggregator for FleetEmergentEffectAggregator {
    async fn evaluate_and_reserve(
        &self,
        effect: EffectVector,
    ) -> Result<EmergentInvariantVerdict, String> {
        if self.unavailable.load(Ordering::Acquire) {
            return Err("FAIL_CLOSED: emergent effect aggregator unavailable".into());
        }
        if effect.instance_id.trim().is_empty() || effect.region_id.trim().is_empty() {
            return Err("FAIL_CLOSED: effect vector missing instance_id or region_id".into());
        }

        let mut st = self
            .state
            .lock()
            .map_err(|_| "FAIL_CLOSED: emergent aggregator lock poisoned".to_string())?;

        // Fail-closed logical clock monotonicity & skew check.
        if let Some(&prev_clock) = st.last_clock_by_instance.get(&effect.instance_id) {
            if effect.logical_clock <= prev_clock {
                return Err(format!(
                    "FAIL_CLOSED: non-monotonic logical_clock for instance '{}' ({} <= {})",
                    effect.instance_id, effect.logical_clock, prev_clock
                ));
            }
        }
        if st.max_observed_clock > effect.logical_clock
            && st.max_observed_clock - effect.logical_clock > self.budget.max_clock_skew
        {
            return Err(format!(
                "FAIL_CLOSED: logical clock skew exceeded ({} vs max {})",
                effect.logical_clock, st.max_observed_clock
            ));
        }

        let next_risk = st.aggregate_risk_e6.saturating_add(effect.risk_cost_e6);
        let next_resource = st
            .aggregate_resource_e6
            .saturating_add(effect.resource_delta_e6);
        let next_blast = st
            .aggregate_blast_radius_bps
            .saturating_add(effect.blast_radius_bps);

        let mut instances = st.contributing_instances.clone();
        instances.insert(effect.instance_id.clone());

        if next_risk > self.budget.max_risk_e6
            || next_resource > self.budget.max_resource_e6
            || next_blast > self.budget.max_blast_radius_bps
        {
            return Ok(EmergentInvariantVerdict {
                allowed: false,
                reason: format!(
                    "emergent budget exceeded: risk={next_risk}/{}, resource={next_resource}/{}, blast_bps={next_blast}/{}",
                    self.budget.max_risk_e6,
                    self.budget.max_resource_e6,
                    self.budget.max_blast_radius_bps,
                ),
                aggregate_risk_e6: next_risk,
                risk_budget_e6: self.budget.max_risk_e6,
                aggregate_resource_e6: next_resource,
                resource_budget_e6: self.budget.max_resource_e6,
                aggregate_blast_radius_bps: next_blast,
                blast_radius_budget_bps: self.budget.max_blast_radius_bps,
                contributing_instances: instances.into_iter().collect(),
            });
        }

        st.aggregate_risk_e6 = next_risk;
        st.aggregate_resource_e6 = next_resource;
        st.aggregate_blast_radius_bps = next_blast;
        st.max_observed_clock = st.max_observed_clock.max(effect.logical_clock);
        st.last_clock_by_instance
            .insert(effect.instance_id, effect.logical_clock);
        st.contributing_instances = instances.clone();

        Ok(EmergentInvariantVerdict {
            allowed: true,
            reason: "OK".into(),
            aggregate_risk_e6: next_risk,
            risk_budget_e6: self.budget.max_risk_e6,
            aggregate_resource_e6: next_resource,
            resource_budget_e6: self.budget.max_resource_e6,
            aggregate_blast_radius_bps: next_blast,
            blast_radius_budget_bps: self.budget.max_blast_radius_bps,
            contributing_instances: instances.into_iter().collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_federation_proto::{sign_correlated_audit_record, PROTOCOL_VERSION};
    use ed25519_dalek::SigningKey;

    fn make_signed_record(
        sk: &SigningKey,
        instance_id: &str,
        logical_clock: u64,
        prev_hash: [u8; 32],
    ) -> ([u8; 32], CorrelatedAuditRecord) {
        let mut rec = CorrelatedAuditRecord {
            protocol_version: PROTOCOL_VERSION.into(),
            instance_id: instance_id.into(),
            region_id: "us-east-1".into(),
            correlation_id: format!("corr-{logical_clock}"),
            logical_clock,
            source_component: "arkhe-runtime".into(),
            stage: "execution".into(),
            intent_digest: vec![0xAA; 32],
            error_code: String::new(),
            payload_digest: vec![0xBB; 32],
            prev_hash: prev_hash.to_vec(),
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
        };
        let digest = sign_correlated_audit_record(&mut rec, sk);
        (digest, rec)
    }

    #[tokio::test]
    async fn ndjson_sink_rehydration_rejects_corrupt_tail() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "arkhe-ndjson-rehydrate-corrupt-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let path = tmp_dir.join("audit.ndjson");

        let sk = SigningKey::from_bytes(&[0x5A; 32]);
        let vk = sk.verifying_key();
        let sink = NdjsonCorrelatedAuditSink::open(path.clone()).unwrap();

        assert_eq!(sink.recover_tail_state("inst-1", &vk).unwrap(), None);

        let (d1, rec1) = make_signed_record(&sk, "inst-1", 1, [0u8; 32]);
        sink.append_record(rec1).await.unwrap();
        assert_eq!(
            sink.recover_tail_state("inst-1", &vk).unwrap(),
            Some((1, d1))
        );
        assert_eq!(sink.recover_tail_state("inst-other", &vk).unwrap(), None);

        // 1. Truncated/invalid JSON at line 2 must fail closed and report line 2.
        let mut raw = std::fs::read_to_string(&path).unwrap();
        raw.push_str("{\"protocol_version\":\"arkhe-fed-v1\",\"truncated\":\n");
        std::fs::write(&path, &raw).unwrap();
        let err_json = sink
            .recover_tail_state("inst-1", &vk)
            .expect_err("invalid JSON tail must fail closed");
        assert!(
            err_json.contains("line 2"),
            "expected offending line number 2, got: {err_json}"
        );

        // 2. Tampered signature / payload at line 2 must fail closed and report line 2.
        let clean_path = tmp_dir.join("audit_tampered_sig.ndjson");
        let sink_sig = NdjsonCorrelatedAuditSink::open(clean_path.clone()).unwrap();
        let (d1_sig, rec1_sig) = make_signed_record(&sk, "inst-1", 1, [0u8; 32]);
        let (_, mut rec2_bad_sig) = make_signed_record(&sk, "inst-1", 2, d1_sig);
        rec2_bad_sig.signature[0] ^= 0xFF;
        sink_sig.append_record(rec1_sig).await.unwrap();
        sink_sig.append_record(rec2_bad_sig).await.unwrap();
        let err_sig = sink_sig
            .recover_tail_state("inst-1", &vk)
            .expect_err("broken signature must fail closed");
        assert!(
            err_sig.contains("line 2"),
            "expected offending line number 2, got: {err_sig}"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
