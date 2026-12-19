//! Verificacao deterministica de planos candidatos gerados por modelos externos.
//! Valida esquema JSON via `llguidance`, ancoragem em `EvidenceReader`,
//! pre-condicoes sequenciais e presenca obrigatoria de rollback para passos protegidos.

use crate::{Plan, PlanStep};
use arkhe_cognition_sdk::{
    work::WorkIntent, worker::WorkerExecutionRecord, Digest32, EvidenceReader,
    MODEL_CANDIDATE_PAYLOAD_DOMAIN,
};
use llguidance::api::TopLevelGrammar;
use llguidance::toktrie::ApproximateTokEnv;
use llguidance::{Matcher, ParserFactory};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub const PLAN_CANDIDATE_KIND: &str = "arkhe/model-plan-candidate/v1";

/// Domínio criptográfico BLAKE3 para o manifesto canônico de proveniência de carga de trabalho.
pub const WORKLOAD_PROVENANCE_DOMAIN: &[u8] = b"AKG:WORKLOAD:PROVENANCE:v1\0";

/// Domínio criptográfico BLAKE3 para o digest das flags e perfil de compilação.
pub const WORKLOAD_BUILD_FLAGS_DOMAIN: &[u8] = b"AKG:WORKLOAD:BUILD_FLAGS:v1\0";

/// Manifesto obrigatório de proveniência de carga de trabalho e base confiável
/// para artefatos RSI emitidos ou verificados por `arkhe-agent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadProvenanceManifest {
    /// Identificador único e não-vazio da carga de trabalho / binário emissor.
    pub workload_id: String,
    /// Commit Git hexadecimal da árvore de código-fonte compilada.
    pub git_commit: String,
    /// Versão exata do compilador `rustc` usada na compilação.
    pub rustc_version: String,
    /// Digest BLAKE3 hexadecimal (64 caracteres) das flags/perfil de compilação.
    pub build_flags_digest: String,
    /// Digest BLAKE3 hexadecimal (64 caracteres) que cobre todos os campos da base confiável.
    pub trusted_base_digest: String,
}

#[derive(Serialize)]
struct CanonicalWorkloadProvenancePayload<'a> {
    workload_id: &'a str,
    git_commit: &'a str,
    rustc_version: &'a str,
    build_flags_digest: &'a str,
}

impl WorkloadProvenanceManifest {
    /// Constrói e valida um `WorkloadProvenanceManifest` calculando o
    /// `trusted_base_digest` via BLAKE3 separado por domínio.
    pub fn new(
        workload_id: impl Into<String>,
        git_commit: impl Into<String>,
        rustc_version: impl Into<String>,
        build_flags_digest: impl Into<String>,
    ) -> Result<Self, &'static str> {
        let mut manifest = Self {
            workload_id: workload_id.into(),
            git_commit: git_commit.into(),
            rustc_version: rustc_version.into(),
            build_flags_digest: build_flags_digest.into(),
            trusted_base_digest: String::new(),
        };
        manifest.validate_identity_fields()?;
        manifest.trusted_base_digest = manifest.compute_trusted_base_digest()?.to_hex();
        manifest.verify()?;
        Ok(manifest)
    }

    /// Constrói o manifesto de proveniência do binário `arkhe-agent` atualmente compilado
    /// para o `workload_id` informado.
    pub fn current(workload_id: impl Into<String>) -> Result<Self, &'static str> {
        let build_flags_digest = Digest32::blake3(
            WORKLOAD_BUILD_FLAGS_DOMAIN,
            env!("ARKHE_AGENT_BUILD_FLAGS").as_bytes(),
        )
        .to_hex();
        Self::new(
            workload_id,
            env!("ARKHE_AGENT_GIT_COMMIT"),
            env!("ARKHE_AGENT_RUSTC_VERSION"),
            build_flags_digest,
        )
    }

    /// Constrói o manifesto canônico padrão para o binário `arkhe-agent` compilado.
    pub fn current_default() -> Self {
        Self::current(concat!("arkhe-agent/", env!("CARGO_PKG_VERSION")))
            .expect("metadados de compilação de arkhe-agent devem formar um manifesto válido")
    }

    /// Calcula o digest BLAKE3 canônico separado por domínio sobre os campos da base confiável.
    pub fn compute_trusted_base_digest(&self) -> Result<Digest32, &'static str> {
        let payload = CanonicalWorkloadProvenancePayload {
            workload_id: &self.workload_id,
            git_commit: &self.git_commit,
            rustc_version: &self.rustc_version,
            build_flags_digest: &self.build_flags_digest,
        };
        let bytes =
            serde_json::to_vec(&payload).map_err(|_| "workload provenance encoding failed")?;
        Ok(Digest32::blake3(WORKLOAD_PROVENANCE_DOMAIN, &bytes))
    }

    /// Converte `trusted_base_digest` em `Digest32` após checar formato hexadecimal.
    pub fn trusted_base_digest_32(&self) -> Result<Digest32, &'static str> {
        parse_non_zero_hex_digest(
            &self.trusted_base_digest,
            "invalid workload provenance trusted_base_digest",
        )
    }

    /// Valida fail-closed todos os campos do manifesto e confirma que
    /// `trusted_base_digest` corresponde exatamente ao digest BLAKE3 recalculado.
    pub fn verify(&self) -> Result<Digest32, &'static str> {
        self.validate_identity_fields()?;
        let declared = self.trusted_base_digest_32()?;
        let expected = self.compute_trusted_base_digest()?;
        if declared != expected {
            return Err("workload provenance trusted_base_digest mismatch");
        }
        Ok(expected)
    }

    /// Valida fail-closed que este manifesto é íntegro e corresponde exatamente
    /// ao manifesto de base confiável esperado.
    pub fn verify_against(&self, expected: &Self) -> Result<Digest32, &'static str> {
        let actual_digest = self.verify()?;
        let expected_digest = expected.verify()?;
        if self != expected || actual_digest != expected_digest {
            return Err("workload provenance does not match expected trusted base");
        }
        Ok(actual_digest)
    }

    fn validate_identity_fields(&self) -> Result<(), &'static str> {
        let workload_id = self.workload_id.trim();
        if workload_id.is_empty()
            || workload_id != self.workload_id
            || workload_id.len() > 128
            || workload_id.bytes().any(|b| b.is_ascii_control())
        {
            return Err("missing or invalid workload_id in workload provenance");
        }

        let git_commit = self.git_commit.trim();
        if git_commit != self.git_commit
            || !(7..=64).contains(&git_commit.len())
            || !git_commit.bytes().all(|b| b.is_ascii_hexdigit())
            || !git_commit.bytes().any(|b| b != b'0')
        {
            return Err("missing or invalid git_commit in workload provenance");
        }

        let rustc_version = self.rustc_version.trim();
        if rustc_version.is_empty()
            || rustc_version != self.rustc_version
            || rustc_version.len() > 256
            || rustc_version.bytes().any(|b| b.is_ascii_control())
        {
            return Err("missing or invalid rustc_version in workload provenance");
        }

        let _ = parse_non_zero_hex_digest(
            &self.build_flags_digest,
            "missing or invalid build_flags_digest in workload provenance",
        )?;

        Ok(())
    }
}

fn parse_non_zero_hex_digest(raw: &str, err_msg: &'static str) -> Result<Digest32, &'static str> {
    if raw.len() != 64 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(err_msg);
    }
    let digest = Digest32::from_hex(raw).map_err(|_| err_msg)?;
    if digest == Digest32::ZERO {
        return Err(err_msg);
    }
    Ok(digest)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedPlanStep {
    pub step_id: String,
    pub action: String,
    pub protected: bool,
    pub preconditions: Vec<String>,
    pub effects: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanCandidate {
    pub intent_summary: String,
    pub steps: Vec<VerifiedPlanStep>,
    pub rollback_action: Option<String>,
    pub confidence_bps: u16,
    pub workload_provenance: WorkloadProvenanceManifest,
}

/// Esquema JSON canonico para decodificacao restrita por gramatica (`llguidance`) de planos.
pub fn plan_candidate_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "intent_summary": { "type": "string", "minLength": 1, "maxLength": 1024 },
            "steps": {
                "type": "array",
                "minItems": 1,
                "maxItems": 32,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "step_id": { "type": "string", "minLength": 1, "maxLength": 64 },
                        "action": { "type": "string", "minLength": 1, "maxLength": 256 },
                        "protected": { "type": "boolean" },
                        "preconditions": {
                            "type": "array",
                            "items": { "type": "string", "minLength": 1, "maxLength": 128 }
                        },
                        "effects": {
                            "type": "array",
                            "items": { "type": "string", "minLength": 1, "maxLength": 128 }
                        }
                    },
                    "required": ["step_id", "action", "protected", "preconditions", "effects"]
                }
            },
            "rollback_action": {
                "anyOf": [
                    { "type": "string", "minLength": 1, "maxLength": 256 },
                    { "type": "null" }
                ]
            },
            "confidence_bps": { "type": "integer", "minimum": 0, "maximum": 10000 },
            "workload_provenance": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "workload_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "git_commit": { "type": "string", "minLength": 7, "maxLength": 64 },
                    "rustc_version": { "type": "string", "minLength": 1, "maxLength": 256 },
                    "build_flags_digest": { "type": "string", "minLength": 64, "maxLength": 64 },
                    "trusted_base_digest": { "type": "string", "minLength": 64, "maxLength": 64 }
                },
                "required": [
                    "workload_id",
                    "git_commit",
                    "rustc_version",
                    "build_flags_digest",
                    "trusted_base_digest"
                ]
            }
        },
        "required": [
            "intent_summary",
            "steps",
            "rollback_action",
            "confidence_bps",
            "workload_provenance"
        ]
    })
}

pub fn plan_schema_digest() -> Digest32 {
    let bytes =
        serde_json::to_vec(&plan_candidate_schema()).expect("static plan schema serializes");
    Digest32::blake3(b"AKG:PLAN:SCHEMA:v1\0", &bytes)
}

pub fn validate_plan_json_with_llguidance(raw_json: &[u8]) -> Result<(), &'static str> {
    if raw_json.is_empty() {
        return Err("empty plan candidate payload");
    }
    let schema = plan_candidate_schema();
    let env = ApproximateTokEnv::single_byte_env();
    let grammar = TopLevelGrammar::from_json_schema(schema);
    let factory = ParserFactory::new_simple(&env).map_err(|_| "llguidance factory error")?;
    let parser = factory
        .create_parser(grammar)
        .map_err(|_| "invalid llguidance plan schema")?;
    let mut matcher = Matcher::new(Ok(parser));
    let tokens = env.tokenize_bytes(raw_json);
    matcher
        .consume_tokens(&tokens)
        .map_err(|_| "llguidance grammar violation")?;
    if !matcher.is_accepting().unwrap_or(false) {
        return Err("incomplete grammar-constrained plan payload");
    }
    Ok(())
}

/// Verifica um candidato de plano ancorado em `EvidenceReader`:
/// 1. Confirma autenticacao de payload em `EvidenceReader` e tipo de evidencia;
/// 2. Valida gramatica JSON com `llguidance`;
/// 3. Verifica unicidade de `step_id`, satisfacao sequencial de pre-condicoes
///    a partir de `initial_facts` e presenca de `rollback_action` quando ha passos protegidos.
pub fn plan_verified(
    intent: &WorkIntent,
    candidate_ref: Digest32,
    raw_json: &[u8],
    initial_facts: &[String],
    evidence: &EvidenceReader,
) -> Result<(Plan, WorkerExecutionRecord), &'static str> {
    let envelope =
        evidence.verify_payload(candidate_ref, MODEL_CANDIDATE_PAYLOAD_DOMAIN, raw_json)?;
    if envelope.kind != PLAN_CANDIDATE_KIND {
        return Err("unexpected evidence kind for plan candidate");
    }
    validate_plan_json_with_llguidance(raw_json)?;

    let candidate: PlanCandidate =
        serde_json::from_slice(raw_json).map_err(|_| "plan candidate schema mismatch")?;
    let _trusted_base_digest = candidate.workload_provenance.verify()?;
    if candidate.intent_summary.trim().is_empty()
        || candidate.steps.is_empty()
        || candidate.confidence_bps > 10_000
    {
        return Err("invalid plan candidate bounds");
    }

    let mut seen_ids = BTreeSet::new();
    let mut facts: BTreeSet<String> = initial_facts.iter().cloned().collect();
    let mut has_protected = false;
    let mut steps = Vec::with_capacity(candidate.steps.len());

    for step in &candidate.steps {
        if step.step_id.trim().is_empty() || step.action.trim().is_empty() {
            return Err("empty plan step id or action");
        }
        if !seen_ids.insert(step.step_id.clone()) {
            return Err("duplicate plan step id");
        }
        for pre in &step.preconditions {
            if !facts.contains(pre) {
                return Err("plan step precondition not satisfied");
            }
        }
        for eff in &step.effects {
            if eff.trim().is_empty() {
                return Err("empty plan step effect");
            }
            facts.insert(eff.clone());
        }
        if step.protected {
            has_protected = true;
        }
        steps.push(PlanStep {
            step_id: step.step_id.clone(),
            action: step.action.clone(),
            protected: step.protected,
        });
    }

    if has_protected
        && candidate
            .rollback_action
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
    {
        return Err("protected plan requires non-empty rollback_action");
    }

    let input_digest = intent.digest();
    let canonical = serde_json::to_vec(&candidate).map_err(|_| "plan encoding failed")?;
    let plan_digest = Digest32::blake3(b"AKG:PLAN:v1\0", &canonical);
    let provenance_json = serde_json::to_string(&candidate.workload_provenance)
        .map_err(|_| "workload provenance encoding failed")?;

    let plan = Plan {
        steps,
        plan_digest,
        workload_provenance: candidate.workload_provenance,
    };
    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-agent".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest,
        output_digest: plan_digest,
        evidence_refs: vec![candidate_ref],
        confidence_bps: Some(candidate.confidence_bps),
        uncertainty_note: Some(provenance_json),
        execution_id: format!("agent:{}", plan_digest.to_hex()),
        formal_invariant_proof: None,
    };
    Ok((plan, record))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_cognition_sdk::{
        work::{RequestIdentity, WorkIntentType},
        HostAdmission, UntrustedModelCandidate,
    };

    fn test_intent() -> WorkIntent {
        WorkIntent {
            requested_by: "operator".into(),
            intent_type: WorkIntentType::Publish,
            target: Digest32::ZERO,
            parameters_digest: Digest32::ZERO,
            context: vec![],
            context_refs: vec![],
            request_identity: RequestIdentity(Digest32::ZERO),
            claimed_created_at: 1,
        }
    }

    #[test]
    fn accepts_valid_plan_with_satisfied_preconditions_and_rollback() {
        let mut host = HostAdmission::default();
        let manifest = WorkloadProvenanceManifest::current_default();
        let raw = serde_json::to_vec(&json!({
            "intent_summary": "drain and publish",
            "steps": [
                {
                    "step_id": "s1",
                    "action": "drain_node",
                    "protected": false,
                    "preconditions": ["node_healthy"],
                    "effects": ["node_drained"]
                },
                {
                    "step_id": "s2",
                    "action": "publish_release",
                    "protected": true,
                    "preconditions": ["node_drained"],
                    "effects": ["release_published"]
                }
            ],
            "rollback_action": "restore_previous_release",
            "confidence_bps": 7800,
            "workload_provenance": manifest
        }))
        .unwrap();
        let candidate = UntrustedModelCandidate {
            model_id: "qwen3-pinned".into(),
            model_revision: "rev-2".into(),
            kind: PLAN_CANDIDATE_KIND.into(),
            grammar_schema_digest: plan_schema_digest(),
            payload_bytes: raw.clone(),
            causal_parents: vec![],
            policy_digest: None,
        };
        let (cand_ref, reader) = host.admit_model_candidate(&candidate, b"", b"").unwrap();
        let (plan, wer) = plan_verified(
            &test_intent(),
            cand_ref,
            &raw,
            &["node_healthy".into()],
            &reader,
        )
        .unwrap();
        assert_eq!(plan.steps.len(), 2);
        assert_eq!(plan.workload_provenance, manifest);
        assert_eq!(wer.confidence_bps, Some(7800));
        assert_eq!(wer.evidence_refs, vec![cand_ref]);
        let decoded_manifest: WorkloadProvenanceManifest =
            serde_json::from_str(wer.uncertainty_note.as_deref().unwrap()).unwrap();
        assert_eq!(decoded_manifest, manifest);
    }

    #[test]
    fn rejects_unsatisfied_precondition_and_missing_rollback() {
        let mut host = HostAdmission::default();
        let manifest = WorkloadProvenanceManifest::current_default();
        let raw_bad_pre = serde_json::to_vec(&json!({
            "intent_summary": "bad pre",
            "steps": [{
                "step_id": "s1",
                "action": "publish",
                "protected": true,
                "preconditions": ["missing_fact"],
                "effects": ["done"]
            }],
            "rollback_action": "undo",
            "confidence_bps": 7000,
            "workload_provenance": manifest
        }))
        .unwrap();
        let cand1 = UntrustedModelCandidate {
            model_id: "qwen3-pinned".into(),
            model_revision: "rev-2".into(),
            kind: PLAN_CANDIDATE_KIND.into(),
            grammar_schema_digest: plan_schema_digest(),
            payload_bytes: raw_bad_pre.clone(),
            causal_parents: vec![],
            policy_digest: None,
        };
        let (ref1, reader1) = host.admit_model_candidate(&cand1, b"", b"").unwrap();
        assert_eq!(
            plan_verified(&test_intent(), ref1, &raw_bad_pre, &[], &reader1).unwrap_err(),
            "plan step precondition not satisfied"
        );

        let raw_no_rb = serde_json::to_vec(&json!({
            "intent_summary": "no rollback",
            "steps": [{
                "step_id": "s1",
                "action": "publish",
                "protected": true,
                "preconditions": [],
                "effects": ["done"]
            }],
            "rollback_action": null,
            "confidence_bps": 7000,
            "workload_provenance": manifest
        }))
        .unwrap();
        let cand2 = UntrustedModelCandidate {
            model_id: "qwen3-pinned".into(),
            model_revision: "rev-2".into(),
            kind: PLAN_CANDIDATE_KIND.into(),
            grammar_schema_digest: plan_schema_digest(),
            payload_bytes: raw_no_rb.clone(),
            causal_parents: vec![],
            policy_digest: None,
        };
        let (ref2, reader2) = host.admit_model_candidate(&cand2, b"", b"").unwrap();
        assert_eq!(
            plan_verified(&test_intent(), ref2, &raw_no_rb, &[], &reader2).unwrap_err(),
            "protected plan requires non-empty rollback_action"
        );
    }

    #[test]
    fn workload_provenance_manifest_verifies_digest_and_rejects_tampering() {
        let manifest = WorkloadProvenanceManifest::current_default();
        let digest = manifest
            .verify()
            .expect("manifesto padrão compilado deve ser válido");
        assert_eq!(digest.to_hex(), manifest.trusted_base_digest);
        assert_eq!(manifest.verify_against(&manifest).unwrap(), digest);

        let mut empty_workload = manifest.clone();
        empty_workload.workload_id.clear();
        assert_eq!(
            empty_workload.verify().unwrap_err(),
            "missing or invalid workload_id in workload provenance"
        );

        let mut bad_digest = manifest.clone();
        bad_digest.trusted_base_digest = "ab".repeat(32);
        assert_eq!(
            bad_digest.verify().unwrap_err(),
            "workload provenance trusted_base_digest mismatch"
        );

        let mut tampered_commit = manifest.clone();
        tampered_commit.git_commit = "deadbeef1234567890".into();
        assert_eq!(
            tampered_commit.verify().unwrap_err(),
            "workload provenance trusted_base_digest mismatch"
        );
    }
}
