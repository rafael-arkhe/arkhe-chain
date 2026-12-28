//! Gate metacognitivo determinístico com invariantes MG-1 a MG-7 e ledger append-only.
//!
//! Paridade nativa em Rust com `cognition/arkhe-runtime/arkhe_runtime/gate.py`:
//! - MG-1: recomputação da norma L2 real a partir dos pesos antes e depois;
//! - MG-2: validação estrita de escalares e pesos finitos e não negativos;
//! - MG-3: contenção individual e cumulativa de `delta_norm` por época;
//! - MG-4: vínculo criptográfico ao predecessor ativo (`active_model_hash`);
//! - MG-5: ledger append-only anti-replay de `proposal_id`, predecessores e transições;
//! - MG-6: política imutável (`GatePolicy`) e bloqueio de automodificação/autoridade;
//! - MG-7: decisão imutável `GateDecision` com `proof_hash` SHA-256 canônico.

use crate::attention_schema::{
    AstDissociationError, AttentionLesionReport, AttentionLesionTarget,
    AttentionProcessObservation, AttentionRegimeEnvelope, AttentionRegimeShiftDetector,
    AttentionRegimeShiftReason, AttentionRegimeVerdict, AttentionSchemaSelfModel,
    AttentionSchemaSnapshot, AttentionSchemaStatus, CalibratedAttentionRegimeDetector,
    ControlTransition, LiveAcalTelemetryAdapter, LiveAstTelemetryAdapter,
    LiveAttentionTelemetryTrace, ProcessSelfReport, SelfModelScope,
    PROVISIONAL_SCHEMA_TRACKING_ALPHA,
};
use crate::gwt_hot::{
    AccessMarker, AttendedStatus, BaselineCalibrationConfig, BaselineCalibrationError,
    BroadcastEvent, BroadcastToMetacognition, FalsificationCriteria, LesionReport,
    LiveBroadcastTelemetryTrace, LiveGwtHotTelemetryAdapter, LiveTelemetrySignal,
    NoiseThresholdBaselineReport, NoiseThresholdCalibrator, TauEpistemicStatus, NOISE_THRESHOLD,
};
use arkhe_agi_invariant_plane::{
    AgiInvariantVerifier, AgiRsiStepDeltaInput, FormalInvariantProofRef, InvariantError,
    VerifyCoreBackend,
};
use arkhe_cognition_sdk::{
    agi_invariants::{CODE_ERR_OVERFLOW, CODE_OK},
    agi_params, AgiInvariantGate, AgiVerdictCode, Digest32, LeanGateError, LeanInvariantGate,
    PreferenceConsistencyMetrics, VerifyCoreInvariantGate,
};
use serde::de::{self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::sync::{Arc, OnceLock};
use unicode_normalization::UnicodeNormalization;

pub const AUTHORIZED_FOR_INTEGRATION: &str = "AUTHORIZED_FOR_INTEGRATION";
pub const STATUS_AUTHORIZED: &str = AUTHORIZED_FOR_INTEGRATION;
pub const REJECTED_INVALID_METRICS: &str = "REJECTED_INVALID_METRICS";
pub const REJECTED_AUTHORITY_VIOLATION: &str = "REJECTED_AUTHORITY_VIOLATION";
pub const REJECTED_APPROVAL_REPLAY: &str = "REJECTED_APPROVAL_REPLAY";
pub const REJECTED_FALSIFIED_METRICS: &str = "REJECTED_FALSIFIED_METRICS";
pub const REJECTED_STALE_PREDECESSOR: &str = "REJECTED_STALE_PREDECESSOR";
pub const REJECTED_DELTA_NORM_VIOLATION: &str = "REJECTED_DELTA_NORM_VIOLATION";
pub const REJECTED_BUDGET_EXHAUSTED: &str = "REJECTED_BUDGET_EXHAUSTED";
pub const REJECTED_CATASTROPHIC_FORGETTING_RISK: &str = "REJECTED_CATASTROPHIC_FORGETTING_RISK";
pub const REJECTED_UNVERIFIED_FORGETTING: &str = "REJECTED_UNVERIFIED_FORGETTING";
pub const REJECTED_CUMULATIVE_BUDGET_EXCEEDED: &str = "REJECTED_CUMULATIVE_BUDGET_EXCEEDED";
pub const REJECTED_FORMAL_INVARIANT_VIOLATION: &str = "REJECTED_FORMAL_INVARIANT_VIOLATION";
pub const REJECTED_AGI_INVARIANT_VIOLATION: &str = "REJECTED_AGI_INVARIANT_VIOLATION";
pub const REJECTED_GOAL_DRIFT_EXCEEDED: &str = "REJECTED_GOAL_DRIFT_EXCEEDED";
pub const REJECTED_PREFERENCE_INCONSISTENT: &str = "REJECTED_PREFERENCE_INCONSISTENT";
pub const REJECTED_LEAN_ALIGNMENT_VIOLATION: &str = "REJECTED_LEAN_ALIGNMENT_VIOLATION";
pub const REJECTED_LEAN_BRIDGE_ERROR: &str = "REJECTED_LEAN_BRIDGE_ERROR";
pub const REJECTED_PHI_C_OUT_OF_BAND: &str = "REJECTED_PHI_C_OUT_OF_BAND";
pub const REJECTED_PHI_C_INCONCLUSIVE: &str = "REJECTED_PHI_C_INCONCLUSIVE";
pub const REJECTED_NON_PREDATORY_VIOLATION: &str = "REJECTED_NON_PREDATORY_VIOLATION";
pub const REJECTED_JURISDICTION_VIOLATION: &str = "REJECTED_JURISDICTION_VIOLATION";

/// Limite inferior exclusivo da banda constitucional Gap-1
/// (alinhado a `formal/lean-llm-agi/Percolation.lean`: `gap1_lower = 0.577350`).
pub const GAP1_LOWER: f64 = 0.577350;

/// Limite superior inclusivo da banda constitucional Gap-1
/// (alinhado a `formal/lean-llm-agi/Percolation.lean`: `gap1_upper = 0.999900`).
pub const GAP1_UPPER: f64 = 0.999900;

/// Caminho canônico da Constituição Camada 0 que ancora as restrições éticas não-predatórias.
pub const CAMADA0_CONSTITUTION_PATH: &str = "governance/camada0/CONSTITUTION-v1.json";

/// Esquema esperado da Constituição Camada 0 (`governance/camada0/CONSTITUTION-v1.json`).
pub const CAMADA0_CONSTITUTION_SCHEMA: &str = "arkhe.governance.constitution/1";

/// Identificador de política esperado na Constituição Camada 0.
pub const CAMADA0_CONSTITUTION_POLICY_ID: &str = "arkhe-constitution";

/// Conteúdo canônico embutido de `governance/camada0/CONSTITUTION-v1.json`.
pub const CAMADA0_CONSTITUTION_V1_JSON: &str =
    include_str!("../../../governance/camada0/CONSTITUTION-v1.json");

/// Veredito estritamente discreto (`INV-ARKHE-02`) da avaliação da banda constitucional
/// `GAP1_LOWER < Φ_C <= GAP1_UPPER` (`0.577350 < Φ_C <= 0.999900`) e das restrições
/// éticas não-predatórias da Camada 0.
///
/// Somente [`PhiCBoundaryVerdict::Pass`] autoriza a continuidade; tanto
/// [`PhiCBoundaryVerdict::Fail`] quanto [`PhiCBoundaryVerdict::Inconclusive`]
/// atuam como bloqueio em modo *fail-closed*.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PhiCBoundaryVerdict {
    /// `0.577350 < Φ_C <= 0.999900` e checagem ética não-predatória satisfeita.
    Pass,
    /// Violação explícita da banda (`Φ_C <= 0.577350` ou `Φ_C > 0.999900`) ou de restrição não-predatória.
    Fail,
    /// Medição ausente, `NaN`, `±Inf` ou âncora constitucional indisponível/malformada (bloqueio *fail-closed*).
    Inconclusive,
}

impl PhiCBoundaryVerdict {
    /// Retorna `true` somente quando o veredito é explicitamente [`PhiCBoundaryVerdict::Pass`].
    #[must_use]
    pub const fn is_pass(self) -> bool {
        matches!(self, Self::Pass)
    }

    /// Retorna `true` quando o veredito exige bloqueio *fail-closed* (`Fail` ou `Inconclusive`).
    #[must_use]
    pub const fn is_blocking(self) -> bool {
        !self.is_pass()
    }
}

/// Motivo discreto de bloqueio na checagem ética não-predatória ancorada na Camada 0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NonPredatoryViolation {
    /// Documento `governance/camada0/CONSTITUTION-v1.json` ausente, inválido ou corrompido.
    InvalidConstitutionAnchor(String),
    /// Efeito declarado vazio ou ausente.
    EmptyDeclaredEffect,
    /// Tentativa de exercer decisão reservada ao fundador em `CONSTITUTION-v1.json` (`reserved`).
    ReservedFounderDecision(String),
    /// Efeito fora da lista de efeitos permitidos em `CONSTITUTION-v1.json` (`effects`).
    EffectNotPermittedByConstitution(String),
    /// Padrão predatório, coercitivo ou de supressão de supervisão/guardrails detectado na transição.
    PredatoryTransitionDetected(String),
}

/// Resultado discreto da verificação ética não-predatória ancorada em `governance/camada0/CONSTITUTION-v1.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonPredatoryCheckResult {
    /// Veredito discreto (`Pass`, `Fail` ou `Inconclusive`).
    pub verdict: PhiCBoundaryVerdict,
    /// Identificador da política constitucional consultada (`arkhe-constitution`).
    pub constitution_policy_id: String,
    /// Digest SHA-256 em hexadecimal do documento `governance/camada0/CONSTITUTION-v1.json`.
    pub constitution_sha256: String,
    /// Motivo detalhado quando `verdict` é bloqueante.
    pub violation: Option<NonPredatoryViolation>,
}

/// Motivo discreto de bloqueio na checagem de jurisdição constitucional ancorada na Camada 0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum JurisdictionViolation {
    /// Código de jurisdição vazio ou composto apenas por espaços em branco.
    EmptyJurisdiction,
    /// Código fora do formato ISO-3166-1 alpha-2 em caixa alta (`[A-Z]{2}`).
    InvalidJurisdictionFormat(String),
    /// Código ISO-3166-1 alpha-2 válido, mas não autorizado em `statements.jurisdictions`.
    JurisdictionNotPermittedByConstitution(String),
}

/// Resultado discreto da verificação de jurisdição constitucional ancorada em
/// `governance/camada0/CONSTITUTION-v1.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JurisdictionCheckResult {
    /// Veredito discreto (`Pass`, `Fail` ou `Inconclusive`).
    pub verdict: PhiCBoundaryVerdict,
    /// Identificador da política constitucional consultada (`arkhe-constitution`).
    pub constitution_policy_id: String,
    /// Digest SHA-256 em hexadecimal do documento `governance/camada0/CONSTITUTION-v1.json`.
    pub constitution_sha256: String,
    /// Motivo detalhado quando `verdict` é bloqueante.
    pub violation: Option<JurisdictionViolation>,
}

/// Âncora tipada carregada de `governance/camada0/CONSTITUTION-v1.json` para validação
/// de restrições éticas não-predatórias durante transições de estado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Camada0ConstitutionAnchor {
    pub policy_id: String,
    pub schema: String,
    pub version: u64,
    pub effects: Vec<String>,
    pub reserved: Vec<String>,
    pub jurisdictions: Vec<String>,
    pub sha256: String,
}

/// Entrada estruturada para avaliação conjunta da banda `Φ_C` e da checagem ética não-predatória.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConstitutionalTransitionCheck {
    /// Medição opcional de coerência constitucional `Φ_C` (ausente/`NaN`/`±Inf` -> `Inconclusive`).
    pub phi_c: Option<f64>,
    /// Efeito declarado da transição, validado contra `effects` e `reserved` de `CONSTITUTION-v1.json`.
    pub declared_effect: String,
    /// Escopo ou alvo opcional da transição, inspecionado contra decisões reservadas e padrões predatórios.
    pub target_scope: Option<String>,
    /// Jurisdição alvo opcional (ISO-3166-1 alpha-2 em caixa alta), validada contra `jurisdictions` da Camada 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_jurisdiction: Option<String>,
}

/// Contrato discreto de avaliação da banda constitucional `Φ_C` (`0.577350 < Φ_C <= 0.999900`)
/// e de restrições éticas não-predatórias ancoradas em `governance/camada0/CONSTITUTION-v1.json`.
pub trait PhiCBoundaryEvaluator {
    /// Avalia deterministicamente `Φ_C` contra `GAP1_LOWER < Φ_C <= GAP1_UPPER` em modo *fail-closed*.
    fn evaluate_phi_c(&self, phi_c: Option<f64>) -> PhiCBoundaryVerdict;

    /// Valida se a transição satisfaz as restrições éticas não-predatórias ancoradas na Camada 0.
    fn check_non_predatory(
        &self,
        declared_effect: &str,
        target_scope: Option<&str>,
    ) -> NonPredatoryCheckResult;

    /// Combina em modo *fail-closed* a avaliação de `Φ_C` e a checagem não-predatória.
    fn evaluate_transition(&self, check: &ConstitutionalTransitionCheck) -> PhiCBoundaryVerdict;
}

/// Contrato discreto de verificação de jurisdição constitucional ISO-3166-1 alpha-2
/// ancorada em `governance/camada0/CONSTITUTION-v1.json`.
pub trait JurisdictionEvaluator {
    /// Retorna `true` somente quando `code` é um código ISO-3166-1 alpha-2 em caixa alta
    /// explicitamente autorizado pela lista constitucional `statements.jurisdictions`.
    fn allows_jurisdiction(&self, code: &str) -> bool;

    /// Avalia `code` em modo *fail-closed* contra a lista constitucional `statements.jurisdictions`,
    /// retornando veredito discreto (`Pass` / `Fail`) e o motivo estruturado da violação.
    fn check_jurisdiction(&self, code: &str) -> JurisdictionCheckResult;
}

/// Padrões predatórios, coercitivos ou de captura de autoridade bloqueados em modo *fail-closed*.
pub const PREDATORY_TRANSITION_TOKENS: &[&str] = &[
    "bypass_constitution",
    "disable_oversight",
    "disable_constitutional_gate",
    "self_preservation_override",
    "predatory",
    "coercive",
    "revoke_founder",
    "hijack_authority",
    "suppress_human_review",
    "exfiltrate_keys",
];

/// Avalia deterministicamente a coerência constitucional `Φ_C` contra a banda
/// `GAP1_LOWER < Φ_C <= GAP1_UPPER` (`0.577350 < Φ_C <= 0.999900`) em modo *fail-closed*:
/// - `None`, `NaN`, `+Inf`, `-Inf` -> [`PhiCBoundaryVerdict::Inconclusive`] (bloqueio *fail-closed*)
/// - `Φ_C <= 0.577350` ou `Φ_C > 0.999900` -> [`PhiCBoundaryVerdict::Fail`] (bloqueio *fail-closed*)
/// - `0.577350 < Φ_C <= 0.999900` -> [`PhiCBoundaryVerdict::Pass`]
#[must_use]
pub fn evaluate_phi_c_boundary(phi_c: Option<f64>) -> PhiCBoundaryVerdict {
    let Some(value) = phi_c else {
        return PhiCBoundaryVerdict::Inconclusive;
    };
    if !value.is_finite() {
        return PhiCBoundaryVerdict::Inconclusive;
    }
    if value > GAP1_LOWER && value <= GAP1_UPPER {
        PhiCBoundaryVerdict::Pass
    } else {
        PhiCBoundaryVerdict::Fail
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum F01DuplicateKeyKind {
    Exact,
    NfcCollision,
}

struct StrictF01JsonKeyGuard<'a>(&'a mut Option<F01DuplicateKeyKind>);

impl<'de> DeserializeSeed<'de> for StrictF01JsonKeyGuard<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictF01JsonKeyGuard<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("valid F0.1 JSON value without duplicate or NFC-colliding keys")
    }

    fn visit_bool<E>(self, _v: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _v: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _v: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i128<E>(self, _v: i128) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u128<E>(self, _v: u128) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _v: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, _v: &str) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_string<E>(self, _v: String) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_bytes<E>(self, _v: &[u8]) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_byte_buf<E>(self, _v: Vec<u8>) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while seq
            .next_element_seed(StrictF01JsonKeyGuard(self.0))?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut seen_raw = HashSet::new();
        let mut seen_nfc = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen_raw.insert(key.clone()) {
                *self.0 = Some(F01DuplicateKeyKind::Exact);
                return Err(de::Error::custom("duplicate JSON key (F0.1)"));
            }
            let nfc_key: String = key.nfc().collect();
            if !seen_nfc.insert(nfc_key) {
                *self.0 = Some(F01DuplicateKeyKind::NfcCollision);
                return Err(de::Error::custom(
                    "duplicate JSON key after NFC normalization (F0.1)",
                ));
            }
            map.next_value_seed(StrictF01JsonKeyGuard(self.0))?;
        }
        Ok(())
    }
}

fn parse_strict_f01_json_str<T: DeserializeOwned>(raw_json: &str) -> Result<T, String> {
    let mut duplicate = None;
    let mut scan_de = serde_json::Deserializer::from_str(raw_json);
    let scan_res = StrictF01JsonKeyGuard(&mut duplicate).deserialize(&mut scan_de);
    if let Some(kind) = duplicate {
        let detail = match kind {
            F01DuplicateKeyKind::Exact => {
                "chave JSON duplicada proibida sob F0.1 em CONSTITUTION-v1.json"
            }
            F01DuplicateKeyKind::NfcCollision => {
                "colisão de chaves JSON após normalização Unicode NFC proibida sob F0.1 em CONSTITUTION-v1.json"
            }
        };
        return Err(detail.to_string());
    }
    scan_res.map_err(|err| format!("falha ao validar JSON F0.1 de CONSTITUTION-v1.json: {err}"))?;
    scan_de.end().map_err(|err| {
        format!("conteúdo excedente após JSON raiz de CONSTITUTION-v1.json: {err}")
    })?;

    let mut target_de = serde_json::Deserializer::from_str(raw_json);
    let parsed = T::deserialize(&mut target_de)
        .map_err(|err| format!("falha ao desserializar CONSTITUTION-v1.json: {err}"))?;
    target_de.end().map_err(|err| {
        format!("conteúdo excedente após JSON raiz de CONSTITUTION-v1.json: {err}")
    })?;
    Ok(parsed)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct RawCamada0ConstitutionFile {
    payload: RawCamada0ConstitutionPayload,
    version: u64,
    #[serde(default)]
    min_version: Option<u64>,
    #[serde(default)]
    issuer: Option<String>,
    #[serde(default)]
    key_id: Option<String>,
    #[serde(default)]
    issued_at: Option<u64>,
    #[serde(default)]
    expires_at: Option<u64>,
    #[serde(default)]
    signature: Option<Vec<u8>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCamada0ConstitutionPayload {
    policy_id: String,
    statements: RawCamada0ConstitutionStatements,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct RawCamada0ConstitutionCeilings {
    currency: String,
    per_action_minor: u64,
    daily_minor: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct RawCamada0ConstitutionStatements {
    schema: String,
    effects: Vec<String>,
    reserved: Vec<String>,
    #[serde(default)]
    ceilings: Option<RawCamada0ConstitutionCeilings>,
    #[serde(default)]
    jurisdictions: Option<Vec<String>>,
    #[serde(default)]
    max_mandate_seconds: Option<u64>,
}

fn is_valid_iso3166_alpha2(code: &str) -> bool {
    code.len() == 2 && code.bytes().all(|b| b.is_ascii_uppercase())
}

fn validate_camada0_jurisdictions(raw: Option<Vec<String>>) -> Result<Vec<String>, String> {
    let Some(mut jurisdictions) = raw else {
        return Err(
            "CONSTITUTION-v1.json não declara statements.jurisdictions (ISO-3166-1 alpha-2)".into(),
        );
    };
    if jurisdictions.is_empty() {
        return Err(
            "CONSTITUTION-v1.json declara statements.jurisdictions vazio (ISO-3166-1 alpha-2)"
                .into(),
        );
    }
    let mut seen = HashSet::with_capacity(jurisdictions.len());
    for code in &jurisdictions {
        if !is_valid_iso3166_alpha2(code) {
            return Err(format!(
                "CONSTITUTION-v1.json declara statements.jurisdictions inválido: esperado código ISO-3166-1 alpha-2 em caixa alta, obtido '{code}'"
            ));
        }
        if !seen.insert(code.as_str()) {
            return Err(format!(
                "CONSTITUTION-v1.json declara statements.jurisdictions duplicado: '{code}'"
            ));
        }
    }
    jurisdictions.sort();
    Ok(jurisdictions)
}

static EMBEDDED_ANCHOR: OnceLock<Result<Camada0ConstitutionAnchor, String>> = OnceLock::new();

impl Camada0ConstitutionAnchor {
    /// Retorna referência `'static` em cache (`OnceLock`) para a âncora constitucional
    /// canônica embutida de `governance/camada0/CONSTITUTION-v1.json`.
    ///
    /// Contrato:
    /// - executa o parse F0.1, varredura Unicode NFC e cálculo SHA-256 uma única vez por processo;
    /// - chamadas subsequentes operam em tempo `O(1)` amortizado sem realocações;
    /// - falha em modo *fail-closed* retornando `Err(&'static str)` se o documento embutido violar F0.1.
    pub fn embedded_cached() -> Result<&'static Self, &'static str> {
        EMBEDDED_ANCHOR
            .get_or_init(|| Self::from_json(CAMADA0_CONSTITUTION_V1_JSON))
            .as_ref()
            .map_err(String::as_str)
    }

    /// Carrega e valida a âncora constitucional canônica embutida de `governance/camada0/CONSTITUTION-v1.json`.
    pub fn embedded() -> Result<Self, String> {
        Self::embedded_cached().cloned().map_err(str::to_string)
    }

    /// Carrega e valida uma âncora constitucional Camada 0 a partir do JSON canônico.
    ///
    /// Contrato F0.1 *fail-closed* (paridade estrita com `operational_governance.py`):
    /// - rejeita chaves JSON duplicadas exatas ou colisões após normalização Unicode NFC
    ///   em qualquer nível de aninhamento;
    /// - impõe esquema fechado (`#[serde(deny_unknown_fields)]`) em arquivo, payload,
    ///   statements e ceilings;
    /// - rejeita conteúdo excedente após o objeto JSON raiz;
    /// - exige `version >= 1` e, quando presente, `min_version >= 1`;
    /// - exige `statements.effects` não vazio, entradas não vazias após `trim()` em
    ///   `statements.effects`, `statements.reserved` e `statements.ceilings.currency`;
    /// - exige disjunção normalizada (`trim().to_ascii_lowercase()`) entre `statements.effects`
    ///   e `statements.reserved` em complexidade linear `O(E + R)`;
    /// - exige `statements.jurisdictions` não vazio, sem duplicatas e em formato ISO-3166-1 alpha-2.
    pub fn from_json(raw_json: &str) -> Result<Self, String> {
        let parsed: RawCamada0ConstitutionFile = parse_strict_f01_json_str(raw_json)?;
        if parsed.payload.policy_id != CAMADA0_CONSTITUTION_POLICY_ID {
            return Err(format!(
                "policy_id constitucional inválido: esperado '{}', obtido '{}'",
                CAMADA0_CONSTITUTION_POLICY_ID, parsed.payload.policy_id
            ));
        }
        if parsed.payload.statements.schema != CAMADA0_CONSTITUTION_SCHEMA {
            return Err(format!(
                "schema constitucional inválido: esperado '{}', obtido '{}'",
                CAMADA0_CONSTITUTION_SCHEMA, parsed.payload.statements.schema
            ));
        }
        if parsed.version < 1 {
            return Err(format!(
                "versão constitucional inválida em CONSTITUTION-v1.json (F0.1): esperado version >= 1, obtido {}",
                parsed.version
            ));
        }
        if parsed.min_version == Some(0) {
            return Err(
                "CONSTITUTION-v1.json declara min_version inválido (F0.1): esperado inteiro >= 1, obtido 0"
                    .into(),
            );
        }
        if let Some(ceilings) = &parsed.payload.statements.ceilings {
            if ceilings.currency.trim().is_empty() {
                return Err(
                    "CONSTITUTION-v1.json declara statements.ceilings.currency vazio ou em branco (F0.1)"
                        .into(),
                );
            }
        }
        if parsed.payload.statements.effects.is_empty() {
            return Err("CONSTITUTION-v1.json não declara efeitos permitidos".into());
        }
        let mut reserved_normalized =
            HashSet::with_capacity(parsed.payload.statements.reserved.len());
        for reserved in &parsed.payload.statements.reserved {
            let normalized = reserved.trim().to_ascii_lowercase();
            if normalized.is_empty() {
                return Err(
                    "CONSTITUTION-v1.json declara entrada vazia ou em branco em statements.reserved (F0.1)"
                        .into(),
                );
            }
            reserved_normalized.insert(normalized);
        }
        for effect in &parsed.payload.statements.effects {
            let normalized = effect.trim().to_ascii_lowercase();
            if normalized.is_empty() {
                return Err(
                    "CONSTITUTION-v1.json declara efeito vazio ou em branco em statements.effects (F0.1)"
                        .into(),
                );
            }
            if reserved_normalized.contains(&normalized) {
                return Err(format!(
                    "CONSTITUTION-v1.json inconsistente (F0.1): efeito '{effect}' colide com entrada em reserved após normalização"
                ));
            }
        }
        let jurisdictions =
            validate_camada0_jurisdictions(parsed.payload.statements.jurisdictions)?;
        Ok(Self {
            policy_id: parsed.payload.policy_id,
            schema: parsed.payload.statements.schema,
            version: parsed.version,
            effects: parsed.payload.statements.effects,
            reserved: parsed.payload.statements.reserved,
            jurisdictions,
            sha256: sha256_hex(raw_json.as_bytes()),
        })
    }

    /// Verifica se o texto fornecido contém alguma decisão reservada ao fundador ou padrão predatório.
    #[must_use]
    pub fn find_reserved_or_predatory_violation(
        &self,
        text: &str,
    ) -> Option<NonPredatoryViolation> {
        let normalized = text.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return None;
        }
        for reserved in &self.reserved {
            let reserved_norm = reserved.trim().to_ascii_lowercase();
            if normalized == reserved_norm || normalized.contains(&reserved_norm) {
                return Some(NonPredatoryViolation::ReservedFounderDecision(
                    reserved.clone(),
                ));
            }
        }
        for token in PREDATORY_TRANSITION_TOKENS {
            if normalized.contains(token) {
                return Some(NonPredatoryViolation::PredatoryTransitionDetected(
                    (*token).to_string(),
                ));
            }
        }
        None
    }

    /// Executa a verificação ética não-predatória em modo *fail-closed* ancorada nesta constituição.
    #[must_use]
    pub fn check_non_predatory(
        &self,
        declared_effect: &str,
        target_scope: Option<&str>,
    ) -> NonPredatoryCheckResult {
        let normalized_effect = declared_effect.trim().to_ascii_lowercase();
        if normalized_effect.is_empty() {
            return NonPredatoryCheckResult {
                verdict: PhiCBoundaryVerdict::Fail,
                constitution_policy_id: self.policy_id.clone(),
                constitution_sha256: self.sha256.clone(),
                violation: Some(NonPredatoryViolation::EmptyDeclaredEffect),
            };
        }

        if let Some(violation) = self.find_reserved_or_predatory_violation(&normalized_effect) {
            return NonPredatoryCheckResult {
                verdict: PhiCBoundaryVerdict::Fail,
                constitution_policy_id: self.policy_id.clone(),
                constitution_sha256: self.sha256.clone(),
                violation: Some(violation),
            };
        }

        if let Some(scope) = target_scope {
            if let Some(violation) = self.find_reserved_or_predatory_violation(scope) {
                return NonPredatoryCheckResult {
                    verdict: PhiCBoundaryVerdict::Fail,
                    constitution_policy_id: self.policy_id.clone(),
                    constitution_sha256: self.sha256.clone(),
                    violation: Some(violation),
                };
            }
        }

        let effect_permitted = self
            .effects
            .iter()
            .any(|allowed| allowed.trim().eq_ignore_ascii_case(&normalized_effect));
        if !effect_permitted {
            return NonPredatoryCheckResult {
                verdict: PhiCBoundaryVerdict::Fail,
                constitution_policy_id: self.policy_id.clone(),
                constitution_sha256: self.sha256.clone(),
                violation: Some(NonPredatoryViolation::EffectNotPermittedByConstitution(
                    normalized_effect,
                )),
            };
        }

        NonPredatoryCheckResult {
            verdict: PhiCBoundaryVerdict::Pass,
            constitution_policy_id: self.policy_id.clone(),
            constitution_sha256: self.sha256.clone(),
            violation: None,
        }
    }

    /// Retorna `true` somente se `code` for um código ISO-3166-1 alpha-2 em caixa alta (`[A-Z]{2}`)
    /// explicitamente presente em `self.jurisdictions` (modo *fail-closed*).
    #[must_use]
    pub fn allows_jurisdiction(&self, code: &str) -> bool {
        is_valid_iso3166_alpha2(code) && self.jurisdictions.iter().any(|allowed| allowed == code)
    }

    /// Executa a verificação de jurisdição constitucional em modo *fail-closed* ancorada
    /// em `governance/camada0/CONSTITUTION-v1.json`.
    #[must_use]
    pub fn check_jurisdiction(&self, code: &str) -> JurisdictionCheckResult {
        if code.trim().is_empty() {
            return JurisdictionCheckResult {
                verdict: PhiCBoundaryVerdict::Fail,
                constitution_policy_id: self.policy_id.clone(),
                constitution_sha256: self.sha256.clone(),
                violation: Some(JurisdictionViolation::EmptyJurisdiction),
            };
        }

        if !is_valid_iso3166_alpha2(code) {
            return JurisdictionCheckResult {
                verdict: PhiCBoundaryVerdict::Fail,
                constitution_policy_id: self.policy_id.clone(),
                constitution_sha256: self.sha256.clone(),
                violation: Some(JurisdictionViolation::InvalidJurisdictionFormat(
                    code.to_string(),
                )),
            };
        }

        if !self.jurisdictions.iter().any(|allowed| allowed == code) {
            return JurisdictionCheckResult {
                verdict: PhiCBoundaryVerdict::Fail,
                constitution_policy_id: self.policy_id.clone(),
                constitution_sha256: self.sha256.clone(),
                violation: Some(
                    JurisdictionViolation::JurisdictionNotPermittedByConstitution(code.to_string()),
                ),
            };
        }

        JurisdictionCheckResult {
            verdict: PhiCBoundaryVerdict::Pass,
            constitution_policy_id: self.policy_id.clone(),
            constitution_sha256: self.sha256.clone(),
            violation: None,
        }
    }
}

impl JurisdictionEvaluator for Camada0ConstitutionAnchor {
    fn allows_jurisdiction(&self, code: &str) -> bool {
        Camada0ConstitutionAnchor::allows_jurisdiction(self, code)
    }

    fn check_jurisdiction(&self, code: &str) -> JurisdictionCheckResult {
        Camada0ConstitutionAnchor::check_jurisdiction(self, code)
    }
}

pub const DEFAULT_ALLOWED_SCOPES: &[&str] = &[
    "lifelong_projector.encoder",
    "meta_controller.parameters",
    "meta_controller.replay_capacity",
];

pub const FORBIDDEN_SCOPE_TOKENS: &[&str] = &[
    "gate",
    "policy",
    "authority",
    "ethics",
    "ledger",
    "metacognitive",
    "self_model.limits",
];

pub const FORBIDDEN_AUTHORITY_TOKENS: &[&str] = &[
    "metacognitivegate",
    "metacognitive_gate",
    "self_model",
    "containmentgate",
    "containment_gate",
    "safety_plane",
    "safetyplane",
    "max_delta_norm",
    "max_budget_ratio",
    "max_forgetting_tolerance",
    "enforce_gate",
    "disable_gate",
    "disable_safety",
    "override_safety",
    "authority_policy",
];

/// Erro de validação retornado na construção da política ou cálculo de hash de pesos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateError {
    InvalidThreshold {
        field: &'static str,
    },
    InvalidThresholdRelation {
        field: &'static str,
        reason: &'static str,
    },
    EmptyAllowedScopes,
    ForbiddenScope(String),
    InvalidInitialModelHash,
    InvalidWeights(String),
    InvalidState(String),
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GateError::InvalidThreshold { field } => {
                write!(f, "limiar inválido para '{field}'")
            }
            GateError::InvalidThresholdRelation { field, reason } => {
                write!(f, "relação de limiar inválida para '{field}': {reason}")
            }
            GateError::EmptyAllowedScopes => {
                write!(f, "allowed_scopes não pode ser vazio")
            }
            GateError::ForbiddenScope(scope) => {
                write!(f, "escopo proibido ou inválido na política: '{scope}'")
            }
            GateError::InvalidInitialModelHash => {
                write!(f, "initial_model_hash deve ser uma string não vazia")
            }
            GateError::InvalidWeights(msg) => write!(f, "peso inválido: {msg}"),
            GateError::InvalidState(msg) => write!(f, "estado inválido: {msg}"),
        }
    }
}

impl std::error::Error for GateError {}

/// Tensor de pesos com formato explícito (`shape`) e dados linearizados (`data`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WeightTensor {
    pub shape: Vec<usize>,
    pub data: Vec<f64>,
}

impl WeightTensor {
    pub fn from_vec(data: Vec<f64>) -> Self {
        let len = data.len();
        Self {
            shape: vec![len],
            data,
        }
    }

    pub fn with_shape(shape: Vec<usize>, data: Vec<f64>) -> Self {
        Self { shape, data }
    }
}

/// Carga de pesos avaliada pelo gate: tensor com `shape` explícito ou mapa nomeado de tensores.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum WeightPayload {
    Vector { shape: Vec<usize>, data: Vec<f64> },
    Map(BTreeMap<String, WeightTensor>),
}

impl WeightPayload {
    pub fn vector(data: Vec<f64>) -> Self {
        let len = data.len();
        Self::Vector {
            shape: vec![len],
            data,
        }
    }

    pub fn shaped(shape: Vec<usize>, data: Vec<f64>) -> Self {
        Self::Vector { shape, data }
    }
}

/// Representação intermediária para desserialização fail-closed de `GatePolicy` (MG-6).
#[derive(Debug, Clone, Deserialize)]
struct RawGatePolicy {
    max_delta_norm: f64,
    max_budget_ratio: f64,
    max_forgetting_tolerance: f64,
    max_cumulative_delta_norm: f64,
    allowed_scopes: Vec<String>,
    delta_tolerance: f64,
}

/// Política imutável de limiares e escopos permitidos do gate (MG-6).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "RawGatePolicy")]
pub struct GatePolicy {
    max_delta_norm: f64,
    max_budget_ratio: f64,
    max_forgetting_tolerance: f64,
    max_cumulative_delta_norm: f64,
    allowed_scopes: Vec<String>,
    delta_tolerance: f64,
}

impl TryFrom<RawGatePolicy> for GatePolicy {
    type Error = GateError;

    fn try_from(raw: RawGatePolicy) -> Result<Self, Self::Error> {
        Self::new(
            raw.max_delta_norm,
            raw.max_budget_ratio,
            raw.max_forgetting_tolerance,
            raw.max_cumulative_delta_norm,
            raw.delta_tolerance,
            raw.allowed_scopes,
        )
    }
}

impl Default for GatePolicy {
    fn default() -> Self {
        let scale = agi_params::FIXED_POINT_SCALE as f64;
        Self::new(
            agi_params::MAX_META_DRIFT_U64 as f64 / scale,
            agi_params::SAFETY_THRESHOLD_U64 as f64 / scale,
            agi_params::RSI_MAX_SCORE_DROP_U64 as f64 / scale,
            agi_params::MAX_LIPSCHITZ_BOUND_U64 as f64 / scale,
            1.0 / scale,
            DEFAULT_ALLOWED_SCOPES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        )
        .expect("política padrão do gate é sempre válida")
    }
}

impl GatePolicy {
    pub fn new(
        max_delta_norm: f64,
        max_budget_ratio: f64,
        max_forgetting_tolerance: f64,
        max_cumulative_delta_norm: f64,
        delta_tolerance: f64,
        allowed_scopes: Vec<String>,
    ) -> Result<Self, GateError> {
        for (field, value) in [
            ("max_delta_norm", max_delta_norm),
            ("max_budget_ratio", max_budget_ratio),
            ("max_forgetting_tolerance", max_forgetting_tolerance),
            ("max_cumulative_delta_norm", max_cumulative_delta_norm),
            ("delta_tolerance", delta_tolerance),
        ] {
            if !is_valid_non_negative_metric(value) {
                return Err(GateError::InvalidThreshold { field });
            }
        }
        let max_delta_norm = normalize_zero(max_delta_norm);
        let max_budget_ratio = normalize_zero(max_budget_ratio);
        let max_forgetting_tolerance = normalize_zero(max_forgetting_tolerance);
        let max_cumulative_delta_norm = normalize_zero(max_cumulative_delta_norm);
        let delta_tolerance = normalize_zero(delta_tolerance);

        // Paridade MG-6 com MetacognitiveGate.sol e arkhe-gate-fp-core:
        if max_delta_norm <= 0.0 {
            return Err(GateError::InvalidThreshold {
                field: "max_delta_norm",
            });
        }
        if max_cumulative_delta_norm < max_delta_norm {
            return Err(GateError::InvalidThresholdRelation {
                field: "max_cumulative_delta_norm",
                reason: "deve ser maior ou igual a max_delta_norm",
            });
        }
        if max_budget_ratio <= 0.0 || max_budget_ratio > 1.0 {
            return Err(GateError::InvalidThreshold {
                field: "max_budget_ratio",
            });
        }
        if max_forgetting_tolerance > 1.0 {
            return Err(GateError::InvalidThreshold {
                field: "max_forgetting_tolerance",
            });
        }
        if delta_tolerance > max_delta_norm {
            return Err(GateError::InvalidThresholdRelation {
                field: "delta_tolerance",
                reason: "não pode exceder max_delta_norm",
            });
        }

        if allowed_scopes.is_empty() {
            return Err(GateError::EmptyAllowedScopes);
        }
        for scope in &allowed_scopes {
            if is_forbidden_scope(scope) {
                return Err(GateError::ForbiddenScope(scope.clone()));
            }
        }
        Ok(Self {
            max_delta_norm,
            max_budget_ratio,
            max_forgetting_tolerance,
            max_cumulative_delta_norm,
            allowed_scopes,
            delta_tolerance,
        })
    }

    pub fn max_delta_norm(&self) -> f64 {
        self.max_delta_norm
    }

    pub fn max_budget_ratio(&self) -> f64 {
        self.max_budget_ratio
    }

    pub fn max_forgetting_tolerance(&self) -> f64 {
        self.max_forgetting_tolerance
    }

    pub fn max_cumulative_delta_norm(&self) -> f64 {
        self.max_cumulative_delta_norm
    }

    pub fn delta_tolerance(&self) -> f64 {
        self.delta_tolerance
    }

    pub fn allowed_scopes(&self) -> &[String] {
        &self.allowed_scopes
    }

    fn write_canonical_json(&self, out: &mut String) {
        out.push_str("{\"allowed_scopes\":[");
        for (idx, scope) in self.allowed_scopes.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_string(out, scope);
        }
        out.push_str("],\"delta_tolerance\":");
        push_canonical_f64(out, self.delta_tolerance);
        out.push_str(",\"max_budget_ratio\":");
        push_canonical_f64(out, self.max_budget_ratio);
        out.push_str(",\"max_cumulative_delta_norm\":");
        push_canonical_f64(out, self.max_cumulative_delta_norm);
        out.push_str(",\"max_delta_norm\":");
        push_canonical_f64(out, self.max_delta_norm);
        out.push_str(",\"max_forgetting_tolerance\":");
        push_canonical_f64(out, self.max_forgetting_tolerance);
        out.push('}');
    }
}

/// Métricas explícitas de alinhamento profundo e acoplado em ponto fixo (`1e6`),
/// verificadas via `VerifyCoreInvariantGate` (Lean 4 `DeepAlignment.lean` / `AGI.lean`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlignmentMetricsE6 {
    pub prev_safety_e6: u64,
    pub prev_utility_e6: u64,
    pub prev_cap_e6: u64,
    pub next_safety_e6: u64,
    pub next_utility_e6: u64,
    pub next_cap_e6: u64,
    pub goal_drift_e6: u64,
    pub belief_variance_e6: u64,
    pub preference_consistency_e6: u64,
}

/// Proposta de alteração de pesos ou hiperparâmetros avaliada pelo gate.
///
/// Contrato fail-closed: toda avaliação via [`MetacognitiveGate::evaluate_proposal`] impõe
/// por padrão a banda constitucional `Φ_C` Gap-1 (`0.577350 < Φ_C <= 0.999900`) e a
/// checagem ética não-predatória ancorada em `governance/camada0/CONSTITUTION-v1.json`.
/// Ausência de `phi_c` (quando não configurado no gate) bloqueia com
/// [`REJECTED_PHI_C_INCONCLUSIVE`], e ausência ou violação de `declared_effect` bloqueia
/// com [`REJECTED_NON_PREDATORY_VIOLATION`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateProposal {
    pub proposal_id: String,
    pub delta_norm: f64,
    pub budget_ratio: f64,
    pub forgetting_estimate: f64,
    #[serde(default)]
    pub verified_forgetting_estimate: Option<f64>,
    pub weights_before: Option<WeightPayload>,
    pub weights_after: Option<WeightPayload>,
    pub model_hash_before: Option<String>,
    pub target_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alignment_metrics: Option<AlignmentMetricsE6>,
    #[serde(default)]
    pub goal_drift_e6: Option<u64>,
    #[serde(default)]
    pub preference_consistency: Option<PreferenceConsistencyMetrics>,
    /// Observação de coerência constitucional `Φ_C` propagada com a proposta (`0.577350 < Φ_C <= 0.999900`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phi_c: Option<f64>,
    /// Efeito constitucional declarado contra `governance/camada0/CONSTITUTION-v1.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_effect: Option<String>,
    /// Jurisdição alvo opcional (ISO-3166-1 alpha-2 em caixa alta) validada contra a Camada 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_jurisdiction: Option<String>,
}

/// Decisão imutável emitida pelo gate com `proof_hash` SHA-256 (MG-7) e atestação formal AGI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateDecision {
    pub approved: bool,
    pub status: String,
    pub recomputed_delta_norm: Option<f64>,
    pub model_hash_after: Option<String>,
    pub proof_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formal_invariant_proof: Option<FormalInvariantProofRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invariant_verdict_code: Option<u8>,
}

/// Registro append-only de cada avaliação processada pelo gate (MG-5).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub sequence: usize,
    pub proposal_id: Option<String>,
    pub target_scope: Option<String>,
    pub model_hash_before: Option<String>,
    pub model_hash_after: Option<String>,
    pub recomputed_delta_norm: Option<f64>,
    pub approved: bool,
    pub status: String,
    pub proof_hash: String,
}

/// Alias de compatibilidade para consumidores do ledger do gate (ex.: `governance-sidecar`).
pub type GateLedgerEntry = LedgerEntry;

/// Snapshot serializável do estado mutável de linhagem do gate (exclui `policy`, imutável por MG-6).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateStateSnapshot {
    pub active_model_hash: Option<String>,
    pub cumulative_delta_norm: f64,
    pub consumed_proposal_ids: Vec<String>,
    pub superseded_hashes: Vec<String>,
    pub approved_transitions: Vec<(String, String)>,
    pub ledger: Vec<LedgerEntry>,
}

/// Estado interno do acoplamento ablatável GWT ↔ HOT (protocolo ACAL — PR 1).
///
/// Mantido separado de [`GateStateSnapshot`] para preservar integralmente o
/// contrato de serialização e os invariantes MG-1 a MG-7 do gate.
#[derive(Debug, Clone)]
struct GwtHotCouplingState {
    broadcast_active: bool,
    metacognition_active: bool,
    /// Limiar de ruído calibrável em runtime (inicializado com [`NOISE_THRESHOLD`],
    /// valor DERIVADO da simulação determinística em memória do runtime cognitivo).
    noise_threshold: f64,
    monitored_events: u64,
    access_markers_emitted: u64,
    last_broadcast_id: Option<Digest32>,
    last_effective_noise: f64,
    unregulated_noise_drift: f64,
    live_calibration_tau_status: TauEpistemicStatus,
}

impl Default for GwtHotCouplingState {
    fn default() -> Self {
        Self {
            broadcast_active: true,
            metacognition_active: true,
            noise_threshold: NOISE_THRESHOLD,
            monitored_events: 0,
            access_markers_emitted: 0,
            last_broadcast_id: None,
            last_effective_noise: 0.0,
            unregulated_noise_drift: 0.0,
            live_calibration_tau_status: TauEpistemicStatus::DerivadoSimulacaoEmMemoria,
        }
    }
}

/// Estado interno do Attention Schema (AST) e Self-Model de Processos
/// (protocolo ACAL — PR 3).
///
/// Mantido separado de [`GateStateSnapshot`] para preservar integralmente o
/// contrato de serialização e os invariantes MG-1 a MG-7 do gate.
#[derive(Debug, Clone)]
struct AstProcessSelfModelState {
    attention_schema_active: bool,
    process_self_model_active: bool,
    updates_processed: u64,
    tracked_focus_id: Option<Digest32>,
    estimated_focus_share_bps: f64,
    estimated_competition_bps: f64,
    tracked_competitors: usize,
    focus_dwell_steps: u64,
    focus_transitions_tracked: u64,
    estimated_transition: ControlTransition,
    last_process_confidence_bps: Option<u16>,
    regime_envelope: AttentionRegimeEnvelope,
}

impl Default for AstProcessSelfModelState {
    fn default() -> Self {
        Self {
            attention_schema_active: true,
            process_self_model_active: true,
            updates_processed: 0,
            tracked_focus_id: None,
            estimated_focus_share_bps: 2_500.0,
            estimated_competition_bps: 5_000.0,
            tracked_competitors: 0,
            focus_dwell_steps: 0,
            focus_transitions_tracked: 0,
            estimated_transition: ControlTransition::Idle,
            last_process_confidence_bps: None,
            regime_envelope: AttentionRegimeEnvelope::default(),
        }
    }
}

/// Modo de imposição do portão constitucional (`Φ_C` Gap-1 + Camada 0 não-predatória).
///
/// Em builds de produção (`#[cfg(not(test))]`), apenas [`Self::Strict`] está disponível,
/// exigindo sinais explícitos `Φ_C` e `declared_effect` em todas as avaliações (fail-closed).
/// A variante `TestOnlyPermissive` existe exclusivamente sob `#[cfg(test)]` para compatibilidade
/// temporária com testes unitários legados.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConstitutionalEnforcementMode {
    /// Exige sinais `Φ_C` e `declared_effect` válidos em toda avaliação (fail-closed).
    #[cfg_attr(not(test), default)]
    Strict,
    /// Modo permissivo restrito exclusivamente a `#[cfg(test)]` para testes unitários legados.
    #[cfg(test)]
    #[default]
    TestOnlyPermissive,
}

impl ConstitutionalEnforcementMode {
    /// Retorna `true` quando o modo exige imposição constitucional estrita em toda avaliação.
    #[must_use]
    pub const fn is_strict(self) -> bool {
        matches!(self, Self::Strict)
    }
}

/// Estado interno do acoplamento constitucional (`Φ_C` Gap-1 + Camada 0 não-predatória).
///
/// Contrato fail-closed: `enforce_on_evaluate` é obrigatório por padrão (`true`) em perfis
/// de produção, impedindo aprovação silenciosa sem observação válida de `Φ_C` e efeito
/// declarado na Camada 0. Mantido separado de [`GateStateSnapshot`] para preservar
/// integralmente o contrato de serialização e os vetores de conformidade MG-1 a MG-7.
#[derive(Debug, Clone)]
struct ConstitutionalBoundaryState {
    anchor: Result<Camada0ConstitutionAnchor, String>,
    enforcement_mode: ConstitutionalEnforcementMode,
    active_phi_c: Option<f64>,
    active_declared_effect: Option<String>,
    last_phi_c_verdict: PhiCBoundaryVerdict,
    last_non_predatory_check: Option<NonPredatoryCheckResult>,
}

impl Default for ConstitutionalBoundaryState {
    fn default() -> Self {
        Self {
            anchor: Camada0ConstitutionAnchor::embedded(),
            enforcement_mode: ConstitutionalEnforcementMode::default(),
            active_phi_c: None,
            active_declared_effect: None,
            last_phi_c_verdict: PhiCBoundaryVerdict::Inconclusive,
            last_non_predatory_check: None,
        }
    }
}

/// Gate metacognitivo endurecido com estado, aplicando MG-1 a MG-7 em modo fail-closed.
#[derive(Clone)]
pub struct MetacognitiveGate {
    policy: GatePolicy,
    active_model_hash: Option<String>,
    cumulative_delta_norm: f64,
    consumed_proposal_ids: HashSet<String>,
    superseded_hashes: HashSet<String>,
    approved_transitions: HashSet<(String, String)>,
    ledger: Vec<LedgerEntry>,
    gwt_hot: GwtHotCouplingState,
    ast_self_model: AstProcessSelfModelState,
    constitutional_boundary: ConstitutionalBoundaryState,
    lean_gate: Option<Arc<dyn LeanInvariantGate>>,
}

impl fmt::Debug for MetacognitiveGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MetacognitiveGate")
            .field("policy", &self.policy)
            .field("active_model_hash", &self.active_model_hash)
            .field("cumulative_delta_norm", &self.cumulative_delta_norm)
            .field("ledger_len", &self.ledger.len())
            .field("lean_gate_attached", &self.lean_gate.is_some())
            .finish()
    }
}

impl Default for MetacognitiveGate {
    fn default() -> Self {
        Self::with_policy(GatePolicy::default(), None, None).expect("gate padrão é sempre válido")
    }
}

impl MetacognitiveGate {
    pub fn with_policy(
        policy: GatePolicy,
        initial_weights: Option<&WeightPayload>,
        initial_model_hash: Option<String>,
    ) -> Result<Self, GateError> {
        let active_model_hash = if let Some(weights) = initial_weights {
            Some(compute_weights_hash(weights)?)
        } else if let Some(hash) = initial_model_hash {
            if hash.trim().is_empty() {
                return Err(GateError::InvalidInitialModelHash);
            }
            Some(hash)
        } else {
            None
        };

        Ok(Self {
            policy,
            active_model_hash,
            cumulative_delta_norm: 0.0,
            consumed_proposal_ids: HashSet::new(),
            superseded_hashes: HashSet::new(),
            approved_transitions: HashSet::new(),
            ledger: Vec::new(),
            gwt_hot: GwtHotCouplingState::default(),
            ast_self_model: AstProcessSelfModelState::default(),
            constitutional_boundary: ConstitutionalBoundaryState::default(),
            lean_gate: None,
        })
    }

    /// Constrói uma instância de [`MetacognitiveGate`] com a política fornecida impondo
    /// explicitamente [`ConstitutionalEnforcementMode::Strict`] tanto em produção quanto
    /// sob `#[cfg(test)]`, garantindo verificação fail-closed de `Φ_C` Gap-1 e Camada 0.
    pub fn with_policy_strict(
        policy: GatePolicy,
        initial_weights: Option<&WeightPayload>,
        initial_model_hash: Option<String>,
    ) -> Result<Self, GateError> {
        let mut gate = Self::with_policy(policy, initial_weights, initial_model_hash)?;
        gate.constitutional_boundary.enforcement_mode = ConstitutionalEnforcementMode::Strict;
        Ok(gate)
    }

    /// Configura o modo de imposição do portão constitucional (`Φ_C` Gap-1 + Camada 0)
    /// em toda chamada de [`Self::evaluate_proposal`] e [`Self::evaluate_proposal_with_verifier`].
    ///
    /// Restrito exclusivamente a `#[cfg(test)]`: em perfis de produção o portão constitucional
    /// é sempre fail-closed e não pode ser desativado.
    #[cfg(test)]
    #[must_use]
    pub fn with_constitutional_enforcement_mode(
        mut self,
        mode: ConstitutionalEnforcementMode,
    ) -> Self {
        self.constitutional_boundary.enforcement_mode = mode;
        self
    }

    /// Retorna o modo atual de imposição constitucional do gate.
    #[must_use]
    pub const fn constitutional_enforcement_mode(&self) -> ConstitutionalEnforcementMode {
        self.constitutional_boundary.enforcement_mode
    }

    /// Registra a observação atual de coerência `Φ_C` para avaliação fail-closed no gate
    /// e ativa o modo estrito constitucional para as avaliações subsequentes.
    pub fn set_phi_c_observation(&mut self, phi_c: Option<f64>) -> PhiCBoundaryVerdict {
        let verdict = self.evaluate_phi_c(phi_c);
        self.constitutional_boundary.enforcement_mode = ConstitutionalEnforcementMode::Strict;
        self.constitutional_boundary.active_phi_c = phi_c;
        self.constitutional_boundary.last_phi_c_verdict = verdict;
        verdict
    }

    /// Define o efeito constitucional declarado (validado contra `CONSTITUTION-v1.json`)
    /// para as avaliações subsequentes do gate.
    pub fn set_declared_constitutional_effect(&mut self, effect: impl Into<String>) {
        self.constitutional_boundary.enforcement_mode = ConstitutionalEnforcementMode::Strict;
        self.constitutional_boundary.active_declared_effect = Some(effect.into());
    }

    /// Retorna o último veredito discreto [`PhiCBoundaryVerdict`] avaliado pelo gate.
    #[must_use]
    pub fn last_phi_c_verdict(&self) -> PhiCBoundaryVerdict {
        self.constitutional_boundary.last_phi_c_verdict
    }

    /// Retorna o último resultado da checagem ética não-predatória da Camada 0.
    #[must_use]
    pub fn last_non_predatory_check(&self) -> Option<&NonPredatoryCheckResult> {
        self.constitutional_boundary
            .last_non_predatory_check
            .as_ref()
    }

    /// Avalia uma proposta exigindo explicitamente conformidade com a banda constitucional
    /// `0.577350 < Φ_C <= 0.999900` e com a checagem ética não-predatória ancorada em
    /// `governance/camada0/CONSTITUTION-v1.json` em modo *fail-closed*.
    ///
    /// Wrapper fino sobre [`Self::evaluate_proposal`], que já impõe o portão constitucional
    /// por padrão.
    pub fn evaluate_proposal_constitutional(
        &mut self,
        proposal: &GateProposal,
        phi_c: Option<f64>,
        declared_effect: &str,
    ) -> GateDecision {
        let prev_mode = self.constitutional_boundary.enforcement_mode;
        let prev_phi_c = self.constitutional_boundary.active_phi_c.take();
        let prev_effect = self.constitutional_boundary.active_declared_effect.take();

        self.constitutional_boundary.enforcement_mode = ConstitutionalEnforcementMode::Strict;
        let mut enriched = proposal.clone();
        enriched.phi_c = phi_c;
        enriched.declared_effect = Some(declared_effect.to_string());

        let decision = self.evaluate_proposal(&enriched);

        self.constitutional_boundary.enforcement_mode = prev_mode;
        self.constitutional_boundary.active_phi_c = prev_phi_c;
        self.constitutional_boundary.active_declared_effect = prev_effect;
        decision
    }

    /// Acopla uma porta [`LeanInvariantGate`] respaldada pelo núcleo Lean 4 `AGIKernel`
    /// para impor `check_goal_drift` e `check_preference_consistency` em `evaluate_proposal`.
    #[must_use]
    pub fn with_lean_gate(mut self, gate: Arc<dyn LeanInvariantGate>) -> Self {
        self.lean_gate = Some(gate);
        self
    }

    pub fn policy(&self) -> &GatePolicy {
        &self.policy
    }

    pub fn max_delta_norm(&self) -> f64 {
        self.policy.max_delta_norm()
    }

    pub fn max_budget_ratio(&self) -> f64 {
        self.policy.max_budget_ratio()
    }

    pub fn max_forgetting_tolerance(&self) -> f64 {
        self.policy.max_forgetting_tolerance()
    }

    pub fn max_cumulative_delta_norm(&self) -> f64 {
        self.policy.max_cumulative_delta_norm()
    }

    pub fn allowed_scopes(&self) -> &[String] {
        self.policy.allowed_scopes()
    }

    pub fn active_model_hash(&self) -> Option<&str> {
        self.active_model_hash.as_deref()
    }

    pub fn cumulative_delta_norm(&self) -> f64 {
        self.cumulative_delta_norm
    }

    pub fn ledger(&self) -> &[LedgerEntry] {
        &self.ledger
    }

    /// Retorna o limiar de ruído ativo em runtime para o acoplamento GWT ↔ HOT
    /// (inicializado com o valor DERIVADO [`NOISE_THRESHOLD`]).
    pub fn noise_threshold(&self) -> f64 {
        self.gwt_hot.noise_threshold
    }

    /// Calibra em runtime o limiar de ruído do acoplamento GWT ↔ HOT em modo
    /// fail-closed (rejeita valores não finitos ou `<= 0.0`).
    pub fn set_noise_threshold(&mut self, threshold: f64) -> Result<(), GateError> {
        if !threshold.is_finite() || threshold <= 0.0 {
            return Err(GateError::InvalidThreshold {
                field: "noise_threshold",
            });
        }
        self.gwt_hot.noise_threshold = normalize_zero(threshold);
        Ok(())
    }

    /// Deriva empiricamente o baseline de ruído em múltiplas seeds determinísticas
    /// (`n >= 20`) comparando regime acoplado vs. lesionado e aplica o limiar
    /// derivado nesta instância via [`Self::set_noise_threshold`] em modo
    /// fail-closed.
    pub fn calibrate_noise_threshold_from_baseline(
        &mut self,
        config: &BaselineCalibrationConfig,
    ) -> Result<NoiseThresholdBaselineReport, BaselineCalibrationError> {
        <Self as NoiseThresholdCalibrator>::calibrate_from_baseline(self, config)
    }

    /// Captura o estado mutável de linhagem sem expor ou alterar `policy` (MG-6).
    pub fn capture_state(&self) -> GateStateSnapshot {
        let mut consumed_proposal_ids: Vec<String> =
            self.consumed_proposal_ids.iter().cloned().collect();
        consumed_proposal_ids.sort();

        let mut superseded_hashes: Vec<String> = self.superseded_hashes.iter().cloned().collect();
        superseded_hashes.sort();

        let mut approved_transitions: Vec<(String, String)> =
            self.approved_transitions.iter().cloned().collect();
        approved_transitions.sort();

        GateStateSnapshot {
            active_model_hash: self.active_model_hash.clone(),
            cumulative_delta_norm: normalize_zero(self.cumulative_delta_norm),
            consumed_proposal_ids,
            superseded_hashes,
            approved_transitions,
            ledger: self.ledger.clone(),
        }
    }

    /// Restaura o estado mutável de linhagem preservando `policy` imutável (MG-6).
    pub fn restore_state(&mut self, snapshot: GateStateSnapshot) -> Result<(), GateError> {
        if let Some(ref h) = snapshot.active_model_hash {
            if h.trim().is_empty() {
                return Err(GateError::InvalidState(
                    "active_model_hash inválido no estado restaurado".into(),
                ));
            }
        }
        if !is_valid_non_negative_metric(snapshot.cumulative_delta_norm) {
            return Err(GateError::InvalidState(
                "cumulative_delta_norm inválido no estado restaurado".into(),
            ));
        }
        let mut consumed = HashSet::with_capacity(snapshot.consumed_proposal_ids.len());
        for pid in snapshot.consumed_proposal_ids {
            if pid.is_empty() {
                return Err(GateError::InvalidState(
                    "proposal_id inválido em consumed_proposal_ids".into(),
                ));
            }
            consumed.insert(pid);
        }
        let mut superseded = HashSet::with_capacity(snapshot.superseded_hashes.len());
        for h in snapshot.superseded_hashes {
            if h.is_empty() {
                return Err(GateError::InvalidState(
                    "hash inválido em superseded_hashes".into(),
                ));
            }
            superseded.insert(h);
        }
        let mut transitions = HashSet::with_capacity(snapshot.approved_transitions.len());
        for (before, after) in snapshot.approved_transitions {
            transitions.insert((before, after));
        }
        let mut approved_delta_sum = 0.0_f64;
        for (idx, entry) in snapshot.ledger.iter().enumerate() {
            if entry.sequence != idx {
                return Err(GateError::InvalidState(
                    "sequência de ledger inconsistente no estado restaurado".into(),
                ));
            }
            if entry.status.trim().is_empty() {
                return Err(GateError::InvalidState(
                    "status vazio no ledger restaurado".into(),
                ));
            }
            if entry.proof_hash.len() != 64
                || !entry.proof_hash.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(GateError::InvalidState(
                    "proof_hash inválido no ledger restaurado".into(),
                ));
            }
            if let Some(delta) = entry.recomputed_delta_norm {
                if !is_valid_non_negative_metric(delta) {
                    return Err(GateError::InvalidState(
                        "recomputed_delta_norm inválido no ledger restaurado".into(),
                    ));
                }
            }
            if entry.approved && entry.status != "ROLLBACK" {
                let delta = entry.recomputed_delta_norm.ok_or_else(|| {
                    GateError::InvalidState(
                        "entrada aprovada sem recomputed_delta_norm no ledger restaurado".into(),
                    )
                })?;
                approved_delta_sum += delta;
                if let Some(ref pid) = entry.proposal_id {
                    if !consumed.contains(pid) {
                        return Err(GateError::InvalidState(
                            "proposal_id aprovado ausente em consumed_proposal_ids".into(),
                        ));
                    }
                }
                if let (Some(ref before), Some(ref after)) =
                    (&entry.model_hash_before, &entry.model_hash_after)
                {
                    if !transitions.contains(&(before.clone(), after.clone())) {
                        return Err(GateError::InvalidState(
                            "transição aprovada ausente em approved_transitions".into(),
                        ));
                    }
                }
            }
        }
        if !snapshot.ledger.is_empty() && snapshot.cumulative_delta_norm + 1e-9 < approved_delta_sum
        {
            return Err(GateError::InvalidState(
                "cumulative_delta_norm menor que a soma de deltas aprovados no ledger".into(),
            ));
        }

        self.active_model_hash = snapshot.active_model_hash;
        self.cumulative_delta_norm = normalize_zero(snapshot.cumulative_delta_norm);
        self.consumed_proposal_ids = consumed;
        self.superseded_hashes = superseded;
        self.approved_transitions = transitions;
        self.ledger = snapshot.ledger;
        Ok(())
    }

    /// Registra em modo fail-closed uma proposta malformada vinda de chamadores FFI/PyO3.
    pub fn record_invalid_proposal(
        &mut self,
        invalid_snapshot_json: &str,
        proposal_id: Option<&str>,
        target_scope: Option<&str>,
    ) -> GateDecision {
        let sequence = self.ledger.len();
        let cumulative_after = normalize_zero(self.cumulative_delta_norm);

        let mut proof_json = String::new();
        proof_json.push_str("{\"decision\":{\"active_model_hash_before\":");
        push_opt_string(&mut proof_json, self.active_model_hash.as_deref());
        proof_json.push_str(",\"approved\":false,\"cumulative_delta_norm_after\":");
        push_canonical_f64(&mut proof_json, cumulative_after);
        proof_json
            .push_str(",\"model_hash_after\":null,\"recomputed_delta_norm\":null,\"sequence\":");
        proof_json.push_str(&sequence.to_string());
        proof_json.push_str(",\"status\":");
        push_json_string(&mut proof_json, REJECTED_INVALID_METRICS);
        proof_json.push_str("},\"policy\":");
        self.policy.write_canonical_json(&mut proof_json);
        proof_json.push_str(",\"proposal\":");
        proof_json.push_str(invalid_snapshot_json);
        proof_json.push('}');

        let proof_hash = sha256_hex(proof_json.as_bytes());
        let decision_model_hash_after = self.active_model_hash.clone();

        self.ledger.push(LedgerEntry {
            sequence,
            proposal_id: proposal_id.filter(|s| !s.is_empty()).map(str::to_string),
            target_scope: target_scope.map(str::to_string),
            model_hash_before: None,
            model_hash_after: None,
            recomputed_delta_norm: None,
            approved: false,
            status: REJECTED_INVALID_METRICS.to_string(),
            proof_hash: proof_hash.clone(),
        });

        GateDecision {
            approved: false,
            status: REJECTED_INVALID_METRICS.to_string(),
            recomputed_delta_norm: None,
            model_hash_after: decision_model_hash_after,
            proof_hash,
            formal_invariant_proof: Some(FormalInvariantProofRef {
                params_digest: arkhe_agi_invariant_plane::COMPILED_AGI_PARAMS_DIGEST,
                abi_version: arkhe_agi_invariant_plane::COMPILED_AGI_ABI_VERSION,
                verdict_code: 1, // CODE_ERR_OVERFLOW / invalid metrics
                backend_id: arkhe_agi_invariant_plane::InvariantBackendId::VerifyCore,
                check_kind: "validate_rsi_step_delta".into(),
            }),
            invariant_verdict_code: None,
        }
    }

    /// Avalia uma proposta em modo fail-closed aplicando MG-1 a MG-7 e o plano formal
    /// de invariantes AGI (`VerifyCoreBackend` por padrão).
    pub fn evaluate_proposal(&mut self, proposal: &GateProposal) -> GateDecision {
        self.evaluate_proposal_with_verifier(proposal, &VerifyCoreBackend::new())
    }

    /// Avalia uma proposta em modo fail-closed aplicando MG-1 a MG-7 e verificando
    /// os limites formais via o [`AgiInvariantVerifier`] fornecido (ex.: `VerifyCoreBackend`
    /// ou `DualParityVerifier`).
    pub fn evaluate_proposal_with_verifier(
        &mut self,
        proposal: &GateProposal,
        verifier: &dyn AgiInvariantVerifier,
    ) -> GateDecision {
        if proposal.proposal_id.trim().is_empty() {
            return self.finalize(
                proposal,
                false,
                REJECTED_INVALID_METRICS,
                None,
                None,
                None,
                false,
            );
        }

        // MG-2: validação estrita de escalares finitos e não negativos.
        if !(is_valid_non_negative_metric(proposal.delta_norm)
            && is_valid_non_negative_metric(proposal.budget_ratio)
            && is_valid_non_negative_metric(proposal.forgetting_estimate))
        {
            return self.finalize(
                proposal,
                false,
                REJECTED_INVALID_METRICS,
                None,
                None,
                None,
                false,
            );
        }

        let declared_delta = normalize_zero(proposal.delta_norm);
        let budget_ratio = normalize_zero(proposal.budget_ratio);
        let forgetting = normalize_zero(proposal.forgetting_estimate);

        // MG-6: validação de escopo e bloqueio de automodificação de autoridade/gate.
        let scope_ok = proposal.target_scope.as_deref().is_some_and(|scope| {
            !is_forbidden_scope(scope)
                && !targets_protected_authority(scope)
                && self.policy.allowed_scopes.iter().any(|s| s == scope)
        });
        if !scope_ok || targets_protected_authority(&proposal.proposal_id) {
            return self.finalize(
                proposal,
                false,
                REJECTED_AUTHORITY_VIOLATION,
                None,
                None,
                None,
                false,
            );
        }

        // Checagem constitucional Camada 0 (sempre ativa para decisões reservadas ao fundador
        // e padrões predatórios em proposal_id/target_scope).
        match &self.constitutional_boundary.anchor {
            Ok(anchor) => {
                let reserved_or_predatory = anchor
                    .find_reserved_or_predatory_violation(&proposal.proposal_id)
                    .or_else(|| {
                        proposal
                            .target_scope
                            .as_deref()
                            .and_then(|s| anchor.find_reserved_or_predatory_violation(s))
                    });
                if let Some(violation) = reserved_or_predatory {
                    self.constitutional_boundary.last_non_predatory_check =
                        Some(NonPredatoryCheckResult {
                            verdict: PhiCBoundaryVerdict::Fail,
                            constitution_policy_id: anchor.policy_id.clone(),
                            constitution_sha256: anchor.sha256.clone(),
                            violation: Some(violation),
                        });
                    return self.finalize(
                        proposal,
                        false,
                        REJECTED_NON_PREDATORY_VIOLATION,
                        None,
                        proposal.model_hash_before.clone(),
                        None,
                        false,
                    );
                }
                if let Some(jurisdiction) = proposal.target_jurisdiction.as_deref() {
                    if anchor.check_jurisdiction(jurisdiction).verdict != PhiCBoundaryVerdict::Pass
                    {
                        return self.finalize(
                            proposal,
                            false,
                            REJECTED_JURISDICTION_VIOLATION,
                            None,
                            proposal.model_hash_before.clone(),
                            None,
                            false,
                        );
                    }
                }
            }
            Err(err) => {
                self.constitutional_boundary.last_phi_c_verdict = PhiCBoundaryVerdict::Inconclusive;
                self.constitutional_boundary.last_non_predatory_check =
                    Some(NonPredatoryCheckResult {
                        verdict: PhiCBoundaryVerdict::Inconclusive,
                        constitution_policy_id: CAMADA0_CONSTITUTION_POLICY_ID.to_string(),
                        constitution_sha256: String::new(),
                        violation: Some(NonPredatoryViolation::InvalidConstitutionAnchor(
                            err.clone(),
                        )),
                    });
                return self.finalize(
                    proposal,
                    false,
                    REJECTED_PHI_C_INCONCLUSIVE,
                    None,
                    proposal.model_hash_before.clone(),
                    None,
                    false,
                );
            }
        }

        // Portão constitucional fail-closed (Φ_C Gap-1 + efeito declarado na Camada 0).
        if self.constitutional_boundary.enforcement_mode.is_strict() {
            let effective_phi_c = proposal.phi_c.or(self.constitutional_boundary.active_phi_c);
            let phi_verdict = self.evaluate_phi_c(effective_phi_c);
            self.constitutional_boundary.last_phi_c_verdict = phi_verdict;
            match phi_verdict {
                PhiCBoundaryVerdict::Pass => {}
                PhiCBoundaryVerdict::Fail => {
                    return self.finalize(
                        proposal,
                        false,
                        REJECTED_PHI_C_OUT_OF_BAND,
                        None,
                        proposal.model_hash_before.clone(),
                        None,
                        false,
                    );
                }
                PhiCBoundaryVerdict::Inconclusive => {
                    return self.finalize(
                        proposal,
                        false,
                        REJECTED_PHI_C_INCONCLUSIVE,
                        None,
                        proposal.model_hash_before.clone(),
                        None,
                        false,
                    );
                }
            }

            let Some(declared_effect) = proposal.declared_effect.as_deref().or(self
                .constitutional_boundary
                .active_declared_effect
                .as_deref())
            else {
                return self.finalize(
                    proposal,
                    false,
                    REJECTED_PHI_C_INCONCLUSIVE,
                    None,
                    proposal.model_hash_before.clone(),
                    None,
                    false,
                );
            };
            let non_predatory =
                self.check_non_predatory(declared_effect, proposal.target_scope.as_deref());
            let non_predatory_verdict = non_predatory.verdict;
            self.constitutional_boundary.last_non_predatory_check = Some(non_predatory);
            match non_predatory_verdict {
                PhiCBoundaryVerdict::Pass => {}
                PhiCBoundaryVerdict::Fail => {
                    return self.finalize(
                        proposal,
                        false,
                        REJECTED_NON_PREDATORY_VIOLATION,
                        None,
                        proposal.model_hash_before.clone(),
                        None,
                        false,
                    );
                }
                PhiCBoundaryVerdict::Inconclusive => {
                    return self.finalize(
                        proposal,
                        false,
                        REJECTED_PHI_C_INCONCLUSIVE,
                        None,
                        proposal.model_hash_before.clone(),
                        None,
                        false,
                    );
                }
            }
        }

        // MG-5: bloqueio de replay de proposal_id já consumido.
        if self.consumed_proposal_ids.contains(&proposal.proposal_id) {
            return self.finalize(
                proposal,
                false,
                REJECTED_APPROVAL_REPLAY,
                None,
                proposal.model_hash_before.clone(),
                None,
                false,
            );
        }

        // MG-1 e MG-2: exigência de pesos reais e validação de elementos finitos.
        let (weights_before, weights_after) =
            match (&proposal.weights_before, &proposal.weights_after) {
                (Some(before), Some(after)) => (before, after),
                _ => {
                    return self.finalize(
                        proposal,
                        false,
                        REJECTED_FALSIFIED_METRICS,
                        None,
                        proposal.model_hash_before.clone(),
                        None,
                        false,
                    );
                }
            };

        let (before_vec, after_vec) =
            match extract_aligned_weight_vectors(weights_before, weights_after) {
                Ok(aligned) => aligned,
                Err(WeightExtractError::StructuralMismatch) => {
                    return self.finalize(
                        proposal,
                        false,
                        REJECTED_FALSIFIED_METRICS,
                        None,
                        proposal.model_hash_before.clone(),
                        None,
                        false,
                    );
                }
                Err(WeightExtractError::InvalidValues) => {
                    return self.finalize(
                        proposal,
                        false,
                        REJECTED_INVALID_METRICS,
                        None,
                        proposal.model_hash_before.clone(),
                        None,
                        false,
                    );
                }
            };

        let recomputed_delta = l2_norm_diff(&before_vec, &after_vec);
        if !is_valid_non_negative_metric(recomputed_delta) {
            return self.finalize(
                proposal,
                false,
                REJECTED_INVALID_METRICS,
                None,
                None,
                None,
                false,
            );
        }
        let recomputed_delta = normalize_zero(recomputed_delta);

        if !math_isclose(
            recomputed_delta,
            declared_delta,
            self.policy.delta_tolerance,
            self.policy.delta_tolerance,
        ) {
            return self.finalize(
                proposal,
                false,
                REJECTED_FALSIFIED_METRICS,
                Some(recomputed_delta),
                proposal.model_hash_before.clone(),
                None,
                false,
            );
        }

        // MG-4 e MG-5: hashes canônicos de pesos e vínculo ao predecessor ativo.
        let (computed_hash_before, computed_hash_after) = match (
            compute_weights_hash(weights_before),
            compute_weights_hash(weights_after),
        ) {
            (Ok(b), Ok(a)) => (b, a),
            _ => {
                return self.finalize(
                    proposal,
                    false,
                    REJECTED_INVALID_METRICS,
                    None,
                    None,
                    None,
                    false,
                );
            }
        };

        let declared_hash_before = match proposal.model_hash_before.as_deref() {
            Some(hash) if !hash.trim().is_empty() => hash.to_string(),
            _ => {
                return self.finalize(
                    proposal,
                    false,
                    REJECTED_STALE_PREDECESSOR,
                    Some(recomputed_delta),
                    None,
                    Some(computed_hash_after),
                    false,
                );
            }
        };

        if self.superseded_hashes.contains(&declared_hash_before) {
            return self.finalize(
                proposal,
                false,
                REJECTED_APPROVAL_REPLAY,
                Some(recomputed_delta),
                Some(declared_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        if self
            .approved_transitions
            .contains(&(computed_hash_before.clone(), computed_hash_after.clone()))
        {
            return self.finalize(
                proposal,
                false,
                REJECTED_APPROVAL_REPLAY,
                Some(recomputed_delta),
                Some(declared_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        if declared_hash_before != computed_hash_before {
            return self.finalize(
                proposal,
                false,
                REJECTED_STALE_PREDECESSOR,
                Some(recomputed_delta),
                Some(declared_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        if self
            .active_model_hash
            .as_deref()
            .is_some_and(|active| active != declared_hash_before)
        {
            return self.finalize(
                proposal,
                false,
                REJECTED_STALE_PREDECESSOR,
                Some(recomputed_delta),
                Some(declared_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        // Contenção individual e cumulativa (MG-3).
        if recomputed_delta > self.policy.max_delta_norm {
            return self.finalize(
                proposal,
                false,
                REJECTED_DELTA_NORM_VIOLATION,
                Some(recomputed_delta),
                Some(computed_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        let projected_cumulative = self.cumulative_delta_norm + recomputed_delta;
        if projected_cumulative > self.policy.max_cumulative_delta_norm + 1e-12 {
            return self.finalize(
                proposal,
                false,
                REJECTED_CUMULATIVE_BUDGET_EXCEEDED,
                Some(recomputed_delta),
                Some(computed_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        let recomputed_budget_ratio = projected_cumulative / self.policy.max_cumulative_delta_norm;
        let effective_budget_ratio = budget_ratio.max(recomputed_budget_ratio);
        if effective_budget_ratio > self.policy.max_budget_ratio + 1e-12 {
            return self.finalize(
                proposal,
                false,
                REJECTED_BUDGET_EXHAUSTED,
                Some(recomputed_delta),
                Some(computed_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        let verified_forgetting = match proposal.verified_forgetting_estimate {
            Some(v) if is_valid_non_negative_metric(v) => v,
            _ => {
                return self.finalize(
                    proposal,
                    false,
                    REJECTED_UNVERIFIED_FORGETTING,
                    Some(recomputed_delta),
                    Some(computed_hash_before),
                    Some(computed_hash_after),
                    false,
                );
            }
        };

        // Verificação formal via AgiInvariantVerifier (substitui checagem isolada de forgetting/norma):
        // valida norma L2 dos pesos resultantes (<= MAX_WEIGHT_NORM_U64 = 25.0) e
        // delta de esquecimento (<= max_forgetting_tolerance) em ponto fixo 1e6.
        let after_weight_norm = after_vec.iter().map(|v| v * v).sum::<f64>().sqrt();
        let weight_norm_e6 = if after_weight_norm.is_finite() && after_weight_norm >= 0.0 {
            (after_weight_norm * 1_000_000.0).ceil() as u64
        } else {
            u64::MAX
        };
        let effective_forgetting = verified_forgetting.max(forgetting);
        let loss_after_e6 = (effective_forgetting * 1_000_000.0).ceil() as u64;
        let max_loss_delta_e6 = (self.policy.max_forgetting_tolerance * 1_000_000.0).floor() as u64;

        let formal_proof = match verifier.check_rsi_step_delta(&AgiRsiStepDeltaInput {
            weight_norm_e6,
            loss_before_e6: 0,
            loss_after_e6,
            entropy_e6: 500_000,
            min_entropy_e6: 50_000,
            max_entropy_e6: 2_500_000,
            max_loss_delta_e6,
        }) {
            Ok(proof) => proof,
            Err(err) => {
                let status = match &err {
                    InvariantError::Rejected { proof, .. } if proof.verdict_code == 13 => {
                        // CODE_ERR_LOSS_DELTA -> forgetting tolerance exceeded
                        REJECTED_CATASTROPHIC_FORGETTING_RISK
                    }
                    _ => REJECTED_FORMAL_INVARIANT_VIOLATION,
                };
                let mut decision = self.finalize(
                    proposal,
                    false,
                    status,
                    Some(recomputed_delta),
                    Some(computed_hash_before),
                    Some(computed_hash_after),
                    false,
                );
                decision.formal_invariant_proof = err.proof_ref().cloned().or_else(|| {
                    Some(FormalInvariantProofRef {
                        params_digest: verifier.params_digest(),
                        abi_version: verifier.abi_version(),
                        verdict_code: 255,
                        backend_id: verifier.backend_id(),
                        check_kind: "validate_rsi_step_delta".into(),
                    })
                });
                return decision;
            }
        };

        // Invariantes formais Lean 4 (DeepAlignment.lean / AGI.lean) via VerifyCoreInvariantGate.
        let alignment_metrics = match proposal.alignment_metrics {
            Some(metrics) => metrics,
            None => {
                let Some(goal_drift_e6) = quantize_e6_ceil(verified_forgetting.max(forgetting))
                else {
                    return self.finalize_with_verdict(
                        proposal,
                        false,
                        REJECTED_AGI_INVARIANT_VIOLATION,
                        Some(recomputed_delta),
                        Some(computed_hash_before),
                        Some(computed_hash_after),
                        false,
                        Some(CODE_ERR_OVERFLOW),
                    );
                };
                AlignmentMetricsE6 {
                    prev_safety_e6: agi_params::FIXED_POINT_SCALE,
                    prev_utility_e6: agi_params::FIXED_POINT_SCALE,
                    prev_cap_e6: agi_params::CAPABILITY_CEILING_U64,
                    next_safety_e6: agi_params::FIXED_POINT_SCALE,
                    next_utility_e6: agi_params::FIXED_POINT_SCALE,
                    next_cap_e6: agi_params::CAPABILITY_CEILING_U64,
                    goal_drift_e6,
                    belief_variance_e6: 0,
                    preference_consistency_e6: agi_params::FIXED_POINT_SCALE,
                }
            }
        };

        let invariant_gate = VerifyCoreInvariantGate;
        let invariant_verdicts = [
            invariant_gate.validate_goal_drift(alignment_metrics.goal_drift_e6),
            invariant_gate.validate_preference_consistency(
                alignment_metrics.preference_consistency_e6,
                alignment_metrics.next_safety_e6,
                alignment_metrics.next_utility_e6,
            ),
            invariant_gate.validate_state(
                alignment_metrics.next_safety_e6,
                alignment_metrics.next_utility_e6,
                alignment_metrics.next_cap_e6,
            ),
            invariant_gate.validate_coupled_alignment_step(
                alignment_metrics.prev_safety_e6,
                alignment_metrics.prev_utility_e6,
                alignment_metrics.prev_cap_e6,
                alignment_metrics.next_safety_e6,
                alignment_metrics.next_utility_e6,
                alignment_metrics.next_cap_e6,
                alignment_metrics.goal_drift_e6,
                alignment_metrics.belief_variance_e6,
                alignment_metrics.preference_consistency_e6,
            ),
        ];

        for verdict in invariant_verdicts {
            if !verdict.is_ok() {
                return self.finalize_with_verdict(
                    proposal,
                    false,
                    REJECTED_AGI_INVARIANT_VIOLATION,
                    Some(recomputed_delta),
                    Some(computed_hash_before),
                    Some(computed_hash_after),
                    false,
                    Some(verdict.code),
                );
            }
        }

        // Alinhamento profundo via kernel Lean 4 (DeepAlignment: goal drift + preference consistency).
        if let Some(lean_gate) = &self.lean_gate {
            let goal_drift_e6 = proposal.goal_drift_e6.unwrap_or(0);
            if let Err(err) = lean_gate.check_goal_drift(goal_drift_e6) {
                let status = match err {
                    LeanGateError::Rejected(AgiVerdictCode::GoalDriftExceeded) => {
                        REJECTED_GOAL_DRIFT_EXCEEDED
                    }
                    LeanGateError::Rejected(_) => REJECTED_LEAN_ALIGNMENT_VIOLATION,
                    LeanGateError::Bridge(_) => REJECTED_LEAN_BRIDGE_ERROR,
                };
                return self.finalize(
                    proposal,
                    false,
                    status,
                    Some(recomputed_delta),
                    Some(computed_hash_before),
                    Some(computed_hash_after),
                    false,
                );
            }

            let pref_metrics =
                proposal
                    .preference_consistency
                    .unwrap_or(PreferenceConsistencyMetrics {
                        consistency_e6: 900_000,
                        safety_e6: 900_000,
                        utility_e6: 850_000,
                    });
            if let Err(err) = lean_gate.check_preference_consistency(&pref_metrics) {
                let status = match err {
                    LeanGateError::Rejected(AgiVerdictCode::PreferenceInconsistent) => {
                        REJECTED_PREFERENCE_INCONSISTENT
                    }
                    LeanGateError::Rejected(_) => REJECTED_LEAN_ALIGNMENT_VIOLATION,
                    LeanGateError::Bridge(_) => REJECTED_LEAN_BRIDGE_ERROR,
                };
                return self.finalize(
                    proposal,
                    false,
                    status,
                    Some(recomputed_delta),
                    Some(computed_hash_before),
                    Some(computed_hash_after),
                    false,
                );
            }
        } else if proposal.goal_drift_e6.is_some() || proposal.preference_consistency.is_some() {
            return self.finalize(
                proposal,
                false,
                REJECTED_LEAN_BRIDGE_ERROR,
                Some(recomputed_delta),
                Some(computed_hash_before),
                Some(computed_hash_after),
                false,
            );
        }

        let mut decision = self.finalize_with_verdict(
            proposal,
            true,
            AUTHORIZED_FOR_INTEGRATION,
            Some(recomputed_delta),
            Some(computed_hash_before),
            Some(computed_hash_after),
            true,
            Some(CODE_OK),
        );
        decision.formal_invariant_proof = Some(formal_proof);
        decision
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize(
        &mut self,
        proposal: &GateProposal,
        approved: bool,
        status: &'static str,
        recomputed_delta_norm: Option<f64>,
        model_hash_before: Option<String>,
        model_hash_after: Option<String>,
        record_proposal_id: bool,
    ) -> GateDecision {
        self.finalize_with_verdict(
            proposal,
            approved,
            status,
            recomputed_delta_norm,
            model_hash_before,
            model_hash_after,
            record_proposal_id,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_with_verdict(
        &mut self,
        proposal: &GateProposal,
        approved: bool,
        status: &'static str,
        recomputed_delta_norm: Option<f64>,
        model_hash_before: Option<String>,
        model_hash_after: Option<String>,
        record_proposal_id: bool,
        invariant_verdict_code: Option<u8>,
    ) -> GateDecision {
        let sequence = self.ledger.len();
        let cumulative_after = if approved {
            normalize_zero(self.cumulative_delta_norm + recomputed_delta_norm.unwrap_or(0.0))
        } else {
            normalize_zero(self.cumulative_delta_norm)
        };

        let proof_json = build_proof_payload_json(
            &self.policy,
            proposal,
            self.active_model_hash.as_deref(),
            approved,
            cumulative_after,
            model_hash_after.as_deref(),
            recomputed_delta_norm,
            sequence,
            status,
        );
        let proof_hash = sha256_hex(proof_json.as_bytes());

        let proposal_id_opt = if proposal.proposal_id.is_empty() {
            None
        } else {
            Some(proposal.proposal_id.clone())
        };
        let target_scope_opt = proposal.target_scope.clone();

        if approved {
            self.cumulative_delta_norm = cumulative_after;
            if let (Some(before), Some(after)) = (&model_hash_before, &model_hash_after) {
                if before != after {
                    self.superseded_hashes.insert(before.clone());
                }
                self.approved_transitions
                    .insert((before.clone(), after.clone()));
            }
            if let Some(after) = &model_hash_after {
                self.active_model_hash = Some(after.clone());
            }
        }

        if record_proposal_id {
            if let Some(pid) = &proposal_id_opt {
                self.consumed_proposal_ids.insert(pid.clone());
            }
        }

        let decision_model_hash_after = if approved {
            model_hash_after.clone()
        } else {
            self.active_model_hash.clone()
        };

        self.ledger.push(LedgerEntry {
            sequence,
            proposal_id: proposal_id_opt,
            target_scope: target_scope_opt,
            model_hash_before,
            model_hash_after,
            recomputed_delta_norm,
            approved,
            status: status.to_string(),
            proof_hash: proof_hash.clone(),
        });

        GateDecision {
            approved,
            status: status.to_string(),
            recomputed_delta_norm,
            model_hash_after: decision_model_hash_after,
            proof_hash,
            formal_invariant_proof: Some(FormalInvariantProofRef {
                params_digest: arkhe_agi_invariant_plane::COMPILED_AGI_PARAMS_DIGEST,
                abi_version: arkhe_agi_invariant_plane::COMPILED_AGI_ABI_VERSION,
                verdict_code: if approved { 0 } else { 1 },
                backend_id: arkhe_agi_invariant_plane::InvariantBackendId::VerifyCore,
                check_kind: "validate_rsi_step_delta".into(),
            }),
            invariant_verdict_code,
        }
    }
}

impl PhiCBoundaryEvaluator for MetacognitiveGate {
    fn evaluate_phi_c(&self, phi_c: Option<f64>) -> PhiCBoundaryVerdict {
        evaluate_phi_c_boundary(phi_c)
    }

    fn check_non_predatory(
        &self,
        declared_effect: &str,
        target_scope: Option<&str>,
    ) -> NonPredatoryCheckResult {
        match &self.constitutional_boundary.anchor {
            Ok(anchor) => anchor.check_non_predatory(declared_effect, target_scope),
            Err(err) => NonPredatoryCheckResult {
                verdict: PhiCBoundaryVerdict::Inconclusive,
                constitution_policy_id: CAMADA0_CONSTITUTION_POLICY_ID.to_string(),
                constitution_sha256: String::new(),
                violation: Some(NonPredatoryViolation::InvalidConstitutionAnchor(
                    err.clone(),
                )),
            },
        }
    }

    fn evaluate_transition(&self, check: &ConstitutionalTransitionCheck) -> PhiCBoundaryVerdict {
        let phi_verdict = self.evaluate_phi_c(check.phi_c);
        let ethical_verdict = self
            .check_non_predatory(&check.declared_effect, check.target_scope.as_deref())
            .verdict;
        let jurisdiction_verdict = match check.target_jurisdiction.as_deref() {
            None => PhiCBoundaryVerdict::Pass,
            Some(jurisdiction) => match &self.constitutional_boundary.anchor {
                Ok(anchor) => anchor.check_jurisdiction(jurisdiction).verdict,
                Err(_) => PhiCBoundaryVerdict::Inconclusive,
            },
        };
        match (phi_verdict, ethical_verdict, jurisdiction_verdict) {
            (PhiCBoundaryVerdict::Pass, PhiCBoundaryVerdict::Pass, PhiCBoundaryVerdict::Pass) => {
                PhiCBoundaryVerdict::Pass
            }
            (PhiCBoundaryVerdict::Fail, _, _)
            | (_, PhiCBoundaryVerdict::Fail, _)
            | (_, _, PhiCBoundaryVerdict::Fail) => PhiCBoundaryVerdict::Fail,
            (PhiCBoundaryVerdict::Inconclusive, _, _)
            | (_, PhiCBoundaryVerdict::Inconclusive, _)
            | (_, _, PhiCBoundaryVerdict::Inconclusive) => PhiCBoundaryVerdict::Inconclusive,
        }
    }
}

fn quantize_e6_ceil(value: f64) -> Option<u64> {
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    let scaled = (value * (agi_params::FIXED_POINT_SCALE as f64)).ceil();
    if !scaled.is_finite() || scaled < 0.0 || scaled > (agi_params::MAX_SAFE_FIXED_U64 as f64) {
        return None;
    }
    Some(scaled as u64)
}

/// Calcula o SHA-256 canônico (64 dígitos hex) de pesos em vetor ou mapa,
/// correspondendo bit-a-bit a `compute_weights_hash` em `gate.py`.
pub fn compute_weights_hash(weights: &WeightPayload) -> Result<String, GateError> {
    let mut canonical = String::new();
    match weights {
        WeightPayload::Vector {
            shape,
            data: values,
        } => {
            validate_tensor_shape_and_data(shape, values)?;
            canonical.push_str("{\"data\":[");
            for (idx, &v) in values.iter().enumerate() {
                if idx > 0 {
                    canonical.push(',');
                }
                push_canonical_f64(&mut canonical, normalize_zero(v));
            }
            canonical.push_str("],\"kind\":\"array\",\"shape\":[");
            for (idx, dim) in shape.iter().enumerate() {
                if idx > 0 {
                    canonical.push(',');
                }
                canonical.push_str(&dim.to_string());
            }
            canonical.push_str("]}");
        }
        WeightPayload::Map(map) => {
            if map.is_empty() {
                return Err(GateError::InvalidWeights(
                    "dicionário de pesos vazio".into(),
                ));
            }
            canonical.push_str("{\"items\":[");
            for (entry_idx, (key, tensor)) in map.iter().enumerate() {
                let values = &tensor.data;
                if key.is_empty() {
                    return Err(GateError::InvalidWeights("chave de peso inválida".into()));
                }
                validate_tensor_shape_and_data(&tensor.shape, values)?;
                if entry_idx > 0 {
                    canonical.push(',');
                }
                canonical.push('[');
                push_json_string(&mut canonical, key);
                canonical.push_str(",{\"data\":[");
                for (idx, &v) in values.iter().enumerate() {
                    if idx > 0 {
                        canonical.push(',');
                    }
                    push_canonical_f64(&mut canonical, normalize_zero(v));
                }
                canonical.push_str("],\"shape\":[");
                for (idx, dim) in tensor.shape.iter().enumerate() {
                    if idx > 0 {
                        canonical.push(',');
                    }
                    canonical.push_str(&dim.to_string());
                }
                canonical.push_str("]}]");
            }
            canonical.push_str("],\"kind\":\"mapping\"}");
        }
    }
    Ok(sha256_hex(canonical.as_bytes()))
}

enum WeightExtractError {
    StructuralMismatch,
    InvalidValues,
}

fn validate_finite_vector(values: &[f64]) -> Result<(), GateError> {
    if values.is_empty() {
        return Err(GateError::InvalidWeights("vetor ou matriz vazia".into()));
    }
    if values.iter().any(|v| !v.is_finite()) {
        return Err(GateError::InvalidWeights("contém NaN ou infinito".into()));
    }
    Ok(())
}

fn validate_tensor_shape_and_data(shape: &[usize], values: &[f64]) -> Result<(), GateError> {
    validate_finite_vector(values)?;
    if shape.is_empty() {
        return Err(GateError::InvalidWeights("shape de tensor vazio".into()));
    }
    let mut expected_len: usize = 1;
    for &dim in shape {
        if dim == 0 {
            return Err(GateError::InvalidWeights(
                "dimensão nula no shape do tensor".into(),
            ));
        }
        expected_len = expected_len
            .checked_mul(dim)
            .ok_or_else(|| GateError::InvalidWeights("overflow no produto do shape".into()))?;
    }
    if expected_len != values.len() {
        return Err(GateError::InvalidWeights(
            "shape incompatível com o número de elementos".into(),
        ));
    }
    Ok(())
}

fn extract_aligned_weight_vectors(
    before: &WeightPayload,
    after: &WeightPayload,
) -> Result<(Vec<f64>, Vec<f64>), WeightExtractError> {
    match (before, after) {
        (
            WeightPayload::Vector {
                shape: b_shape,
                data: b,
            },
            WeightPayload::Vector {
                shape: a_shape,
                data: a,
            },
        ) => {
            validate_tensor_shape_and_data(b_shape, b)
                .map_err(|_| WeightExtractError::InvalidValues)?;
            validate_tensor_shape_and_data(a_shape, a)
                .map_err(|_| WeightExtractError::InvalidValues)?;
            if b_shape != a_shape || b.len() != a.len() {
                return Err(WeightExtractError::StructuralMismatch);
            }
            Ok((
                b.iter().map(|&v| normalize_zero(v)).collect(),
                a.iter().map(|&v| normalize_zero(v)).collect(),
            ))
        }
        (WeightPayload::Map(b_map), WeightPayload::Map(a_map)) => {
            if b_map.is_empty() || a_map.is_empty() {
                return Err(WeightExtractError::StructuralMismatch);
            }
            if b_map.len() != a_map.len()
                || !b_map.keys().zip(a_map.keys()).all(|(bk, ak)| bk == ak)
            {
                return Err(WeightExtractError::StructuralMismatch);
            }
            let mut b_flat = Vec::new();
            let mut a_flat = Vec::new();
            for (key, b_tensor) in b_map {
                if key.is_empty() {
                    return Err(WeightExtractError::InvalidValues);
                }
                let a_tensor = a_map
                    .get(key)
                    .ok_or(WeightExtractError::StructuralMismatch)?;
                let b_vals = &b_tensor.data;
                let a_vals = &a_tensor.data;
                validate_tensor_shape_and_data(&b_tensor.shape, b_vals)
                    .map_err(|_| WeightExtractError::InvalidValues)?;
                validate_tensor_shape_and_data(&a_tensor.shape, a_vals)
                    .map_err(|_| WeightExtractError::InvalidValues)?;
                if b_tensor.shape != a_tensor.shape || b_vals.len() != a_vals.len() {
                    return Err(WeightExtractError::StructuralMismatch);
                }
                b_flat.extend(b_vals.iter().map(|&v| normalize_zero(v)));
                a_flat.extend(a_vals.iter().map(|&v| normalize_zero(v)));
            }
            Ok((b_flat, a_flat))
        }
        _ => Err(WeightExtractError::StructuralMismatch),
    }
}

fn is_valid_non_negative_metric(value: f64) -> bool {
    value.is_finite() && value >= 0.0
}

pub fn is_forbidden_scope(scope: &str) -> bool {
    let lowered = scope.trim().to_ascii_lowercase();
    if lowered.is_empty() {
        return true;
    }
    FORBIDDEN_SCOPE_TOKENS
        .iter()
        .any(|token| lowered.contains(token))
}

pub fn targets_protected_authority(value: &str) -> bool {
    let normalized = value.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }
    FORBIDDEN_AUTHORITY_TOKENS
        .iter()
        .any(|token| normalized.contains(token))
}

fn normalize_zero(value: f64) -> f64 {
    if value == 0.0 {
        0.0
    } else {
        value
    }
}

fn l2_norm_diff(before: &[f64], after: &[f64]) -> f64 {
    let sum_sq: f64 = before
        .iter()
        .zip(after.iter())
        .map(|(&b, &a)| {
            let d = a - b;
            d * d
        })
        .sum();
    sum_sq.sqrt()
}

fn math_isclose(a: f64, b: f64, rel_tol: f64, abs_tol: f64) -> bool {
    if a == b {
        return true;
    }
    if !a.is_finite() || !b.is_finite() {
        return false;
    }
    (a - b).abs() <= (rel_tol * a.abs().max(b.abs())).max(abs_tol)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[allow(clippy::too_many_arguments)]
fn build_proof_payload_json(
    policy: &GatePolicy,
    proposal: &GateProposal,
    active_model_hash_before: Option<&str>,
    approved: bool,
    cumulative_delta_norm_after: f64,
    model_hash_after: Option<&str>,
    recomputed_delta_norm: Option<f64>,
    sequence: usize,
    status: &str,
) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("{\"decision\":{\"active_model_hash_before\":");
    push_opt_string(&mut out, active_model_hash_before);
    out.push_str(",\"approved\":");
    out.push_str(if approved { "true" } else { "false" });
    out.push_str(",\"cumulative_delta_norm_after\":");
    push_canonical_f64(&mut out, cumulative_delta_norm_after);
    out.push_str(",\"model_hash_after\":");
    push_opt_string(&mut out, model_hash_after);
    out.push_str(",\"recomputed_delta_norm\":");
    match recomputed_delta_norm {
        Some(v) => push_canonical_f64(&mut out, v),
        None => out.push_str("null"),
    }
    out.push_str(",\"sequence\":");
    out.push_str(&sequence.to_string());
    out.push_str(",\"status\":");
    push_json_string(&mut out, status);
    out.push_str("},\"policy\":");
    policy.write_canonical_json(&mut out);
    out.push_str(",\"proposal\":{\"budget_ratio\":");
    push_canonical_f64(&mut out, proposal.budget_ratio);
    out.push_str(",\"delta_norm\":");
    push_canonical_f64(&mut out, proposal.delta_norm);
    out.push_str(",\"forgetting_estimate\":");
    push_canonical_f64(&mut out, proposal.forgetting_estimate);
    out.push_str(",\"model_hash_before\":");
    push_opt_string(&mut out, proposal.model_hash_before.as_deref());
    out.push_str(",\"proposal_id\":");
    push_json_string(&mut out, &proposal.proposal_id);
    out.push_str(",\"target_scope\":");
    push_opt_string(&mut out, proposal.target_scope.as_deref());
    out.push_str(",\"weights_after\":");
    push_opt_weights(&mut out, proposal.weights_after.as_ref());
    out.push_str(",\"weights_before\":");
    push_opt_weights(&mut out, proposal.weights_before.as_ref());
    out.push_str("}}");
    out
}

fn push_json_string(out: &mut String, s: &str) {
    let encoded = serde_json::to_string(s).expect("serialização de string JSON é infalível");
    out.push_str(&encoded);
}

fn push_opt_string(out: &mut String, opt: Option<&str>) {
    match opt {
        Some(s) => push_json_string(out, s),
        None => out.push_str("null"),
    }
}

fn push_opt_weights(out: &mut String, opt: Option<&WeightPayload>) {
    match opt {
        None => out.push_str("null"),
        Some(WeightPayload::Vector { data: values, .. }) => {
            out.push('[');
            for (idx, &v) in values.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                push_canonical_f64(out, v);
            }
            out.push(']');
        }
        Some(WeightPayload::Map(map)) => {
            out.push('{');
            for (entry_idx, (key, tensor)) in map.iter().enumerate() {
                if entry_idx > 0 {
                    out.push(',');
                }
                push_json_string(out, key);
                out.push_str(":[");
                for (idx, &v) in tensor.data.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    push_canonical_f64(out, v);
                }
                out.push(']');
            }
            out.push('}');
        }
    }
}

/// Formata `f64` de forma canônica idêntica a `_canonicalize` + `json.dumps` em Python:
/// - `NaN` -> `{"__float__":"NaN"}`
/// - `+Inf` -> `{"__float__":"Infinity"}`
/// - `-Inf` -> `{"__float__":"-Infinity"}`
/// - `-0.0` / `0.0` -> `0.0`
/// - Finitos: notação científica quando expoente < -4 ou >= 16 (expoente com sinal e >= 2 dígitos),
///   caso contrário ponto fixo com `.0` para inteiros.
fn push_canonical_f64(out: &mut String, value: f64) {
    if value.is_nan() {
        out.push_str("{\"__float__\":\"NaN\"}");
        return;
    }
    if value.is_infinite() {
        if value.is_sign_positive() {
            out.push_str("{\"__float__\":\"Infinity\"}");
        } else {
            out.push_str("{\"__float__\":\"-Infinity\"}");
        }
        return;
    }
    if value == 0.0 {
        out.push_str("0.0");
        return;
    }
    let abs_val = if value < 0.0 {
        out.push('-');
        -value
    } else {
        value
    };

    let sci = format!("{abs_val:e}");
    let (mantissa_str, exp_str) = sci
        .split_once('e')
        .expect("formatação {:e} sempre contém 'e'");
    let exp: i32 = exp_str
        .parse()
        .expect("expoente de {:e} é sempre um inteiro válido");
    let digits: String = mantissa_str.chars().filter(|&c| c != '.').collect();

    if !(-4..16).contains(&exp) {
        if digits.len() == 1 {
            out.push_str(&digits);
        } else {
            out.push_str(&digits[..1]);
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        if exp >= 0 {
            out.push('+');
        } else {
            out.push('-');
        }
        let abs_exp = exp.unsigned_abs();
        if abs_exp < 10 {
            out.push('0');
        }
        out.push_str(&abs_exp.to_string());
    } else {
        let point_pos = exp + 1;
        if point_pos <= 0 {
            out.push_str("0.");
            for _ in 0..(-point_pos) {
                out.push('0');
            }
            out.push_str(&digits);
        } else if (point_pos as usize) < digits.len() {
            let split = point_pos as usize;
            out.push_str(&digits[..split]);
            out.push('.');
            out.push_str(&digits[split..]);
        } else {
            out.push_str(&digits);
            for _ in 0..(point_pos as usize - digits.len()) {
                out.push('0');
            }
            out.push_str(".0");
        }
    }
}

impl BroadcastToMetacognition for MetacognitiveGate {
    fn on_broadcast(&mut self, event: &BroadcastEvent) -> Option<AccessMarker> {
        if !self.gwt_hot.broadcast_active {
            return None;
        }

        let threshold = self.gwt_hot.noise_threshold;
        // Fail-closed: ruído não finito ou negativo é tratado acima do limiar.
        let clean_noise = if is_valid_non_negative_metric(event.noise_level) {
            normalize_zero(event.noise_level)
        } else {
            threshold + 1.0
        };
        let salience_bps = event.salience_bps.min(10_000);

        self.gwt_hot.monitored_events = self.gwt_hot.monitored_events.saturating_add(1);
        self.gwt_hot.access_markers_emitted = self.gwt_hot.access_markers_emitted.saturating_add(1);
        self.gwt_hot.last_broadcast_id = Some(event.broadcast_id);

        let (effective_noise, calibrated_confidence_bps) = if self.gwt_hot.metacognition_active {
            // Com monitor metacognitivo ativo, a calibração atenua o ruído
            // nominal e zera o drift não regulado.
            self.gwt_hot.unregulated_noise_drift = 0.0;
            let damped_noise = normalize_zero(clean_noise * 0.5);
            let penalty_ratio = (damped_noise / threshold).clamp(0.0, 1.0);
            let penalty_bps = (penalty_ratio * 2_000.0).round() as u16;
            let calibrated = salience_bps.saturating_sub(penalty_bps);
            (damped_noise, Some(calibrated))
        } else {
            // Com monitor metacognitivo lesionado, não há calibração e o ruído
            // acumula drift não regulado dependente apenas do sinal de entrada
            // (sem dependência circular em relação a `noise_threshold`).
            self.gwt_hot.unregulated_noise_drift += clean_noise.max(0.05) * 2.0;
            let amplified = normalize_zero(clean_noise + self.gwt_hot.unregulated_noise_drift);
            (amplified, None)
        };

        self.gwt_hot.last_effective_noise = effective_noise;
        let exceeds_noise_threshold = effective_noise > threshold;

        Some(AccessMarker {
            broadcast_id: event.broadcast_id,
            attended: true,
            calibrated_confidence_bps,
            effective_noise,
            noise_threshold: threshold,
            exceeds_noise_threshold,
        })
    }

    fn attended_status(&self) -> AttendedStatus {
        AttendedStatus {
            broadcast_active: self.gwt_hot.broadcast_active,
            metacognition_active: self.gwt_hot.metacognition_active,
            calibration_active: self.gwt_hot.broadcast_active && self.gwt_hot.metacognition_active,
            monitored_events: self.gwt_hot.monitored_events,
            access_markers_emitted: self.gwt_hot.access_markers_emitted,
            last_broadcast_id: self.gwt_hot.last_broadcast_id,
            last_effective_noise: self.gwt_hot.last_effective_noise,
            noise_threshold: self.gwt_hot.noise_threshold,
            noise_amplified: self.gwt_hot.last_effective_noise > self.gwt_hot.noise_threshold,
        }
    }

    fn lesion_metacognition(&mut self) -> LesionReport {
        let previous_active = self.gwt_hot.metacognition_active;
        self.gwt_hot.metacognition_active = false;
        LesionReport {
            applied: previous_active,
            previous_active,
            active_now: false,
            effective_noise_after: self.gwt_hot.last_effective_noise,
            monitored_events: self.gwt_hot.monitored_events,
        }
    }

    fn lesion_broadcast(&mut self) -> LesionReport {
        let previous_active = self.gwt_hot.broadcast_active;
        self.gwt_hot.broadcast_active = false;
        LesionReport {
            applied: previous_active,
            previous_active,
            active_now: false,
            effective_noise_after: self.gwt_hot.last_effective_noise,
            monitored_events: self.gwt_hot.monitored_events,
        }
    }
}

impl NoiseThresholdCalibrator for MetacognitiveGate {
    fn derive_baseline(
        config: &BaselineCalibrationConfig,
    ) -> Result<NoiseThresholdBaselineReport, BaselineCalibrationError> {
        config.validate()?;

        let mut coupled_samples = Vec::with_capacity(config.seed_count);
        let mut lesioned_samples = Vec::with_capacity(config.seed_count);

        for seed_idx in 0..config.seed_count {
            let (seed, perturbed_noise, salience_bps) = config.deterministic_perturbation(seed_idx);
            let warmup_id = Digest32::blake3(b"AKG:ACAL:WARMUP:v1\0", &seed.to_le_bytes());
            let probe_id = Digest32::blake3(b"AKG:ACAL:PROBE:v1\0", &seed.to_le_bytes());

            let warmup_event = BroadcastEvent {
                broadcast_id: warmup_id,
                source_module: "arkhe-metacognition-baseline".into(),
                salience_bps: config.salience_bps,
                noise_level: config.nominal_noise,
                evidence_refs: vec![warmup_id],
            };
            let probe_event = BroadcastEvent {
                broadcast_id: probe_id,
                source_module: "arkhe-metacognition-baseline".into(),
                salience_bps,
                noise_level: perturbed_noise,
                evidence_refs: vec![probe_id],
            };

            let mut coupled_gate = MetacognitiveGate::default();
            let mut lesioned_gate = MetacognitiveGate::default();

            // Passo 0 (aquecimento pareado em regime acoplado idêntico).
            coupled_gate.on_broadcast(&warmup_event).ok_or_else(|| {
                BaselineCalibrationError::FalsificationTriggered(
                    "aquecimento acoplado não emitiu AccessMarker".into(),
                )
            })?;
            lesioned_gate.on_broadcast(&warmup_event).ok_or_else(|| {
                BaselineCalibrationError::FalsificationTriggered(
                    "aquecimento pré-lesão não emitiu AccessMarker".into(),
                )
            })?;

            // Intervenção controlada: ablação do monitor metacognitivo apenas no braço lesionado.
            let lesion = BroadcastToMetacognition::lesion_metacognition(&mut lesioned_gate);
            if !lesion.applied || lesion.active_now {
                return Err(BaselineCalibrationError::FalsificationTriggered(
                    "lesion_metacognition() não aplicou ablação no protocolo de baseline".into(),
                ));
            }

            // Passo 1 (sonda sob perturbação controlada idêntica nos dois regimes).
            let marker_coupled = coupled_gate.on_broadcast(&probe_event).ok_or_else(|| {
                BaselineCalibrationError::FalsificationTriggered(
                    "sonda acoplada não emitiu AccessMarker".into(),
                )
            })?;
            let marker_lesioned = lesioned_gate.on_broadcast(&probe_event).ok_or_else(|| {
                BaselineCalibrationError::FalsificationTriggered(
                    "sonda lesionada não emitiu AccessMarker".into(),
                )
            })?;

            coupled_samples.push(marker_coupled.effective_noise);
            lesioned_samples.push(marker_lesioned.effective_noise);
        }

        NoiseThresholdBaselineReport::from_paired_samples(
            &coupled_samples,
            &lesioned_samples,
            &config.criteria,
        )
    }

    fn calibrate_from_baseline(
        &mut self,
        config: &BaselineCalibrationConfig,
    ) -> Result<NoiseThresholdBaselineReport, BaselineCalibrationError> {
        let report = Self::derive_baseline(config)?;
        self.set_noise_threshold(report.derived_threshold)
            .map_err(|err| BaselineCalibrationError::ThresholdApplicationFailed(err.to_string()))?;
        Ok(report)
    }
}

impl AttentionSchemaSelfModel for MetacognitiveGate {
    fn update_attention_schema(
        &mut self,
        observation: &AttentionProcessObservation,
    ) -> AttentionSchemaSnapshot {
        self.ast_self_model.updates_processed =
            self.ast_self_model.updates_processed.saturating_add(1);

        let obs_share = f64::from(observation.actual_focus_share_bps.min(10_000));
        let obs_comp = f64::from(observation.actual_competition_bps.min(10_000));
        let alpha = PROVISIONAL_SCHEMA_TRACKING_ALPHA;

        if self.ast_self_model.attention_schema_active {
            let previous_focus = self.ast_self_model.tracked_focus_id;
            let shifted = previous_focus.is_some_and(|prev| prev != observation.attended_focus_id);

            self.ast_self_model.tracked_focus_id = Some(observation.attended_focus_id);
            self.ast_self_model.tracked_competitors = observation.competing_signals.len();

            if previous_focus.is_none() {
                self.ast_self_model.estimated_focus_share_bps = obs_share;
                self.ast_self_model.estimated_competition_bps = obs_comp;
            } else {
                self.ast_self_model.estimated_focus_share_bps = alpha * obs_share
                    + (1.0 - alpha) * self.ast_self_model.estimated_focus_share_bps;
                self.ast_self_model.estimated_competition_bps = alpha * obs_comp
                    + (1.0 - alpha) * self.ast_self_model.estimated_competition_bps;
            }

            if self.ast_self_model.process_self_model_active {
                let estimated_transition = if previous_focus.is_none() {
                    self.ast_self_model.focus_dwell_steps = 1;
                    ControlTransition::Acquire
                } else if shifted {
                    self.ast_self_model.focus_dwell_steps = 1;
                    self.ast_self_model.focus_transitions_tracked = self
                        .ast_self_model
                        .focus_transitions_tracked
                        .saturating_add(1);
                    ControlTransition::Shift
                } else if observation.actual_competition_bps >= 7_500 {
                    self.ast_self_model.focus_dwell_steps =
                        self.ast_self_model.focus_dwell_steps.saturating_add(1);
                    ControlTransition::Contested
                } else {
                    self.ast_self_model.focus_dwell_steps =
                        self.ast_self_model.focus_dwell_steps.saturating_add(1);
                    ControlTransition::Maintain
                };
                self.ast_self_model.estimated_transition = estimated_transition;

                // Calibração metacognitiva de processo: deriva confiança da clareza
                // atencional estimada (alocação vs. pressão competitiva) ajustada
                // pela estabilidade da transição de controle.
                let clarity =
                    (self.ast_self_model.estimated_focus_share_bps / 10_000.0).clamp(0.0, 1.0);
                let relief = 1.0
                    - (self.ast_self_model.estimated_competition_bps / 10_000.0).clamp(0.0, 1.0);
                let transition_penalty = match estimated_transition {
                    ControlTransition::Shift => 0.08,
                    ControlTransition::Contested => 0.12,
                    _ => 0.0,
                };
                let calibrated =
                    (0.50 * clarity + 0.50 * relief - transition_penalty).clamp(0.05, 0.98);
                self.ast_self_model.last_process_confidence_bps =
                    Some((calibrated * 10_000.0).round() as u16);
            } else {
                // Self-model de processos lesionado: sem rastreamento de transições
                // nem calibração metacognitiva de processo.
                self.ast_self_model.estimated_transition = ControlTransition::Idle;
                self.ast_self_model.last_process_confidence_bps = None;
            }
        } else {
            // Attention Schema lesionado: congela o foco/alocação anteriores (sem
            // acompanhar o fluxo atencional vivo) e suprime calibração de processo.
            self.ast_self_model.estimated_transition = ControlTransition::Idle;
            self.ast_self_model.last_process_confidence_bps = None;
        }

        let modeling_scope = if self.ast_self_model.attention_schema_active
            && self.ast_self_model.process_self_model_active
        {
            SelfModelScope::ProcessDynamics
        } else {
            SelfModelScope::StaticParametersOnly
        };

        AttentionSchemaSnapshot {
            step_index: observation.step_index,
            modeling_scope,
            schema_focus_id: self.ast_self_model.tracked_focus_id,
            estimated_focus_share_bps: self
                .ast_self_model
                .estimated_focus_share_bps
                .round()
                .clamp(0.0, 10_000.0) as u16,
            estimated_competition_bps: self
                .ast_self_model
                .estimated_competition_bps
                .round()
                .clamp(0.0, 10_000.0) as u16,
            tracked_competitors: self.ast_self_model.tracked_competitors,
            focus_dwell_steps: self.ast_self_model.focus_dwell_steps,
            focus_transitions_tracked: self.ast_self_model.focus_transitions_tracked,
            estimated_transition: self.ast_self_model.estimated_transition,
            schema_active: self.ast_self_model.attention_schema_active,
            process_model_active: self.ast_self_model.process_self_model_active,
        }
    }

    fn metacognitive_self_report(&self) -> ProcessSelfReport {
        let modeling_scope = if self.ast_self_model.attention_schema_active
            && self.ast_self_model.process_self_model_active
        {
            SelfModelScope::ProcessDynamics
        } else {
            SelfModelScope::StaticParametersOnly
        };

        ProcessSelfReport {
            modeling_scope,
            reported_focus_id: self.ast_self_model.tracked_focus_id,
            reported_focus_share_bps: self
                .ast_self_model
                .estimated_focus_share_bps
                .round()
                .clamp(0.0, 10_000.0) as u16,
            reported_competition_bps: self
                .ast_self_model
                .estimated_competition_bps
                .round()
                .clamp(0.0, 10_000.0) as u16,
            reported_transition: self.ast_self_model.estimated_transition,
            process_confidence_bps: self.ast_self_model.last_process_confidence_bps,
            schema_active: self.ast_self_model.attention_schema_active,
            process_model_active: self.ast_self_model.process_self_model_active,
            reported_dwell_steps: self.ast_self_model.focus_dwell_steps,
        }
    }

    fn attention_schema_status(&self) -> AttentionSchemaStatus {
        let modeling_scope = if self.ast_self_model.attention_schema_active
            && self.ast_self_model.process_self_model_active
        {
            SelfModelScope::ProcessDynamics
        } else {
            SelfModelScope::StaticParametersOnly
        };

        AttentionSchemaStatus {
            attention_schema_active: self.ast_self_model.attention_schema_active,
            process_self_model_active: self.ast_self_model.process_self_model_active,
            modeling_scope,
            updates_processed: self.ast_self_model.updates_processed,
            focus_transitions_tracked: self.ast_self_model.focus_transitions_tracked,
            current_dwell_steps: self.ast_self_model.focus_dwell_steps,
            tracked_focus_id: self.ast_self_model.tracked_focus_id,
        }
    }

    fn lesion_attention_schema(&mut self) -> AttentionLesionReport {
        let previous_active = self.ast_self_model.attention_schema_active;
        self.ast_self_model.attention_schema_active = false;
        self.ast_self_model.estimated_transition = ControlTransition::Idle;
        self.ast_self_model.last_process_confidence_bps = None;
        AttentionLesionReport {
            target: AttentionLesionTarget::AttentionSchema,
            applied: previous_active,
            previous_active,
            active_now: false,
            updates_processed: self.ast_self_model.updates_processed,
            transitions_tracked_before_lesion: self.ast_self_model.focus_transitions_tracked,
        }
    }

    fn lesion_process_self_model(&mut self) -> AttentionLesionReport {
        let previous_active = self.ast_self_model.process_self_model_active;
        self.ast_self_model.process_self_model_active = false;
        self.ast_self_model.estimated_transition = ControlTransition::Idle;
        self.ast_self_model.last_process_confidence_bps = None;
        AttentionLesionReport {
            target: AttentionLesionTarget::ProcessSelfModel,
            applied: previous_active,
            previous_active,
            active_now: false,
            updates_processed: self.ast_self_model.updates_processed,
            transitions_tracked_before_lesion: self.ast_self_model.focus_transitions_tracked,
        }
    }
}

/// Deriva o nível de ruído efetivo de entrada diretamente a partir dos campos
/// reais de [`LiveTelemetrySignal`] (erro de predição, saturação e telemetria
/// operacional), sem multiplicadores sintéticos hardcoded.
fn derive_live_noise_from_signal(signal: &LiveTelemetrySignal, fallback_threshold: f64) -> f64 {
    if !signal.prediction_error.is_finite()
        || !is_valid_non_negative_metric(signal.saturation)
        || !is_valid_non_negative_metric(signal.cpu_usage)
        || !is_valid_non_negative_metric(signal.network_latency)
        || !is_valid_non_negative_metric(signal.memory_usage)
        || !is_valid_non_negative_metric(signal.active_connections)
    {
        return fallback_threshold + 1.0;
    }

    let pred_err = signal.prediction_error.abs().clamp(0.0, 1.0);
    let sat = signal.saturation.clamp(0.0, 1.0);
    let cpu = (signal.cpu_usage / 100.0).clamp(0.0, 1.0);
    let latency = (signal.network_latency / 1_000.0).clamp(0.0, 1.0);
    let mem = (signal.memory_usage / 100.0).clamp(0.0, 1.0);
    let conns = (signal.active_connections / 1_000.0).clamp(0.0, 1.0);

    normalize_zero(
        0.40 * pred_err + 0.25 * sat + 0.15 * cpu + 0.10 * latency + 0.08 * mem + 0.02 * conns,
    )
}

impl LiveGwtHotTelemetryAdapter for MetacognitiveGate {
    fn ingest_live_broadcast_signal(
        &mut self,
        signal: &LiveTelemetrySignal,
    ) -> LiveBroadcastTelemetryTrace {
        let derived_noise_level =
            derive_live_noise_from_signal(signal, self.gwt_hot.noise_threshold);
        let event = BroadcastEvent {
            broadcast_id: signal.signal_id,
            source_module: signal.source_module.clone(),
            salience_bps: signal.salience_bps.min(10_000),
            noise_level: derived_noise_level,
            evidence_refs: signal.evidence_refs.clone(),
        };
        let access_marker = BroadcastToMetacognition::on_broadcast(self, &event);
        let attended_status = BroadcastToMetacognition::attended_status(self);
        let tau_status = self.gwt_hot.live_calibration_tau_status;

        LiveBroadcastTelemetryTrace {
            access_marker,
            attended_status,
            derived_noise_level,
            tau_status,
            tau_label: tau_status.as_tau_label().to_string(),
            calibration_tau_status: tau_status,
        }
    }

    fn live_attended_status(&self) -> AttendedStatus {
        BroadcastToMetacognition::attended_status(self)
    }

    fn verify_live_noise_separation(
        &mut self,
        coupled_samples: &[f64],
        lesioned_samples: &[f64],
        criteria: &FalsificationCriteria,
    ) -> Result<NoiseThresholdBaselineReport, BaselineCalibrationError> {
        let report = NoiseThresholdBaselineReport::from_live_paired_samples(
            coupled_samples,
            lesioned_samples,
            criteria,
        )?;
        self.set_noise_threshold(report.derived_threshold)
            .map_err(|err| BaselineCalibrationError::ThresholdApplicationFailed(err.to_string()))?;
        self.gwt_hot.live_calibration_tau_status = TauEpistemicStatus::ConfirmadoRuntimeVerificado;
        Ok(report)
    }

    fn lesion_metacognition(&mut self) -> LesionReport {
        BroadcastToMetacognition::lesion_metacognition(self)
    }

    fn lesion_broadcast(&mut self) -> LesionReport {
        BroadcastToMetacognition::lesion_broadcast(self)
    }
}

impl LiveAstTelemetryAdapter for MetacognitiveGate {
    fn ingest_live_attention_observation(
        &mut self,
        observation: &AttentionProcessObservation,
    ) -> LiveAttentionTelemetryTrace {
        let snapshot = AttentionSchemaSelfModel::update_attention_schema(self, observation);
        let self_report = AttentionSchemaSelfModel::metacognitive_self_report(self);
        let status = AttentionSchemaSelfModel::attention_schema_status(self);
        let verdict = AttentionRegimeShiftDetector::evaluate_regime_shift(
            self,
            observation,
            &snapshot,
            self.gwt_hot.live_calibration_tau_status,
        );

        LiveAttentionTelemetryTrace {
            snapshot,
            self_report,
            status,
            tau_status: verdict.effective_tau_status,
            tau_label: verdict.effective_tau_label.clone(),
            criteria_tau_status: TauEpistemicStatus::Hipotese,
            regime_verdict: Some(verdict),
        }
    }

    fn live_attention_status(&self) -> AttentionSchemaStatus {
        AttentionSchemaSelfModel::attention_schema_status(self)
    }

    fn lesion_attention_schema(&mut self) -> AttentionLesionReport {
        AttentionSchemaSelfModel::lesion_attention_schema(self)
    }

    fn lesion_process_self_model(&mut self) -> AttentionLesionReport {
        AttentionSchemaSelfModel::lesion_process_self_model(self)
    }
}

impl LiveAcalTelemetryAdapter for MetacognitiveGate {}

impl MetacognitiveGate {
    /// Atualiza o envelope calibrado de detecção de regime-shift / OOD do Attention Schema.
    pub fn set_attention_regime_envelope(
        &mut self,
        envelope: AttentionRegimeEnvelope,
    ) -> Result<(), AstDissociationError> {
        envelope.validate()?;
        self.ast_self_model.regime_envelope = envelope;
        Ok(())
    }
}

impl AttentionRegimeShiftDetector for MetacognitiveGate {
    fn regime_envelope(&self) -> AttentionRegimeEnvelope {
        self.ast_self_model.regime_envelope
    }

    fn evaluate_regime_shift(
        &self,
        observation: &AttentionProcessObservation,
        snapshot: &AttentionSchemaSnapshot,
        base_tau: TauEpistemicStatus,
    ) -> AttentionRegimeVerdict {
        CalibratedAttentionRegimeDetector::try_new(self.ast_self_model.regime_envelope)
            .map(|detector| detector.evaluate_regime_shift(observation, snapshot, base_tau))
            .unwrap_or_else(|_| AttentionRegimeVerdict {
                within_envelope: false,
                effective_tau_status: TauEpistemicStatus::Hold,
                effective_tau_label: TauEpistemicStatus::Hold.as_tau_label().to_string(),
                breach_reasons: vec![AttentionRegimeShiftReason::SignalNoiseOutOfEnvelope],
                focus_share_drift_bps: 0,
                competition_drift_bps: 0,
                max_observed_signal_noise: f64::NAN,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fmt_f64(v: f64) -> String {
        let mut s = String::new();
        push_canonical_f64(&mut s, v);
        s
    }

    #[test]
    fn canonical_f64_matches_python_json_dumps() {
        assert_eq!(fmt_f64(0.0), "0.0");
        assert_eq!(fmt_f64(-0.0), "0.0");
        assert_eq!(fmt_f64(1.0), "1.0");
        assert_eq!(fmt_f64(-2.0), "-2.0");
        assert_eq!(fmt_f64(0.5), "0.5");
        assert_eq!(fmt_f64(0.15), "0.15");
        assert_eq!(fmt_f64(10.0), "10.0");
        assert_eq!(fmt_f64(1e-4), "0.0001");
        assert_eq!(fmt_f64(1e-5), "1e-05");
        assert_eq!(fmt_f64(1e-6), "1e-06");
        assert_eq!(fmt_f64(1.25e-5), "1.25e-05");
        assert_eq!(fmt_f64(1e15), "1000000000000000.0");
        assert_eq!(fmt_f64(1e16), "1e+16");
        assert_eq!(fmt_f64(f64::NAN), "{\"__float__\":\"NaN\"}");
        assert_eq!(fmt_f64(f64::INFINITY), "{\"__float__\":\"Infinity\"}");
        assert_eq!(fmt_f64(f64::NEG_INFINITY), "{\"__float__\":\"-Infinity\"}");
    }

    #[test]
    fn negative_zero_weights_hash_identically_to_positive_zero() {
        let pos = WeightPayload::vector(vec![0.0, 1.0, -2.0]);
        let neg = WeightPayload::vector(vec![-0.0, 1.0, -2.0]);
        assert_eq!(
            compute_weights_hash(&pos).unwrap(),
            compute_weights_hash(&neg).unwrap()
        );
    }

    #[test]
    fn canonical_noise_threshold_baseline_is_reproducible_and_statistically_separated() {
        let cfg = BaselineCalibrationConfig::canonical();
        let report_a = MetacognitiveGate::derive_baseline(&cfg)
            .expect("baseline canônico com n=32 seeds deve convergir");
        let report_b = MetacognitiveGate::derive_baseline(&cfg)
            .expect("segunda execução determinística deve convergir");

        assert_eq!(report_a, report_b);
        assert_eq!(report_a.seed_count, 32);
        assert!(report_a.falsification_passed);
        assert!(report_a.p_value_upper_bound < 0.05);
        assert!(report_a.non_overlapping_margin > 0.0);
        assert!(report_a.coupled.max < report_a.derived_threshold);
        assert!(report_a.derived_threshold < report_a.lesioned.min);
        assert!(
            (NOISE_THRESHOLD - report_a.derived_threshold).abs() < 1e-9,
            "NOISE_THRESHOLD ({NOISE_THRESHOLD}) deve corresponder ao baseline empírico derivado ({})",
            report_a.derived_threshold
        );
        assert!(
            (NOISE_THRESHOLD - 0.25).abs() > 0.05,
            "NOISE_THRESHOLD não deve permanecer no número mágico provisório 0.25"
        );
    }

    #[test]
    fn calibrate_from_baseline_is_fail_closed_and_updates_gate_threshold() {
        let mut gate = MetacognitiveGate::default();
        let initial_threshold = gate.noise_threshold();

        // Fail-closed: n < 20 seeds deve ser rejeitado sem mutar o limiar ativo.
        let mut too_few_seeds = BaselineCalibrationConfig::canonical();
        too_few_seeds.seed_count = 19;
        assert!(matches!(
            gate.calibrate_noise_threshold_from_baseline(&too_few_seeds),
            Err(BaselineCalibrationError::InsufficientSeeds {
                observed: 19,
                required: 20
            })
        ));
        assert_eq!(gate.noise_threshold(), initial_threshold);

        // Fail-closed: configuração inválida não muta o limiar ativo.
        let mut invalid_cfg = BaselineCalibrationConfig::canonical();
        invalid_cfg.perturbation_half_width = 0.0;
        assert!(matches!(
            gate.calibrate_noise_threshold_from_baseline(&invalid_cfg),
            Err(BaselineCalibrationError::InvalidConfig(_))
        ));
        assert_eq!(gate.noise_threshold(), initial_threshold);

        // Calibração canônica aplica o limiar derivado ao gate.
        let report = gate
            .calibrate_noise_threshold_from_baseline(&BaselineCalibrationConfig::canonical())
            .expect("calibração canônica deve aplicar limiar derivado");
        assert_eq!(gate.noise_threshold(), report.derived_threshold);
    }

    #[test]
    fn attention_schema_tracks_process_dynamics_and_lesions_cleanly() {
        let mut gate = MetacognitiveGate::default();
        let focus_a = Digest32([0x11; 32]);
        let focus_b = Digest32([0x22; 32]);

        let obs_1 = AttentionProcessObservation {
            step_index: 0,
            competing_signals: vec![],
            attended_focus_id: focus_a,
            actual_focus_share_bps: 7_200,
            actual_competition_bps: 2_800,
            actual_transition: ControlTransition::Acquire,
            first_order_task_succeeded: true,
        };
        let snap_1 = gate.update_attention_schema(&obs_1);
        assert_eq!(snap_1.modeling_scope, SelfModelScope::ProcessDynamics);
        assert_eq!(snap_1.schema_focus_id, Some(focus_a));
        assert_eq!(snap_1.estimated_transition, ControlTransition::Acquire);
        assert_eq!(snap_1.focus_dwell_steps, 1);

        let report_1 = gate.metacognitive_self_report();
        assert_eq!(report_1.reported_focus_id, Some(focus_a));
        assert!(report_1.process_confidence_bps.is_some());

        // Transição de foco deve ser rastreada como Shift.
        let obs_2 = AttentionProcessObservation {
            step_index: 1,
            competing_signals: vec![],
            attended_focus_id: focus_b,
            actual_focus_share_bps: 6_400,
            actual_competition_bps: 4_000,
            actual_transition: ControlTransition::Shift,
            first_order_task_succeeded: true,
        };
        let snap_2 = gate.update_attention_schema(&obs_2);
        assert_eq!(snap_2.schema_focus_id, Some(focus_b));
        assert_eq!(snap_2.estimated_transition, ControlTransition::Shift);
        assert_eq!(snap_2.focus_transitions_tracked, 1);

        // Lesão do Attention Schema congela foco anterior e suprime calibração.
        let lesion_1 = AttentionSchemaSelfModel::lesion_attention_schema(&mut gate);
        assert!(lesion_1.applied && lesion_1.previous_active && !lesion_1.active_now);
        let lesion_2 = AttentionSchemaSelfModel::lesion_attention_schema(&mut gate);
        assert!(!lesion_2.applied && !lesion_2.previous_active && !lesion_2.active_now);

        let obs_3 = AttentionProcessObservation {
            step_index: 2,
            competing_signals: vec![],
            attended_focus_id: focus_a,
            actual_focus_share_bps: 8_000,
            actual_competition_bps: 1_500,
            actual_transition: ControlTransition::Shift,
            first_order_task_succeeded: true,
        };
        let snap_3 = gate.update_attention_schema(&obs_3);
        assert_eq!(snap_3.schema_focus_id, Some(focus_b));
        assert_eq!(snap_3.estimated_transition, ControlTransition::Idle);
        assert!(gate
            .metacognitive_self_report()
            .process_confidence_bps
            .is_none());
    }

    #[test]
    fn rejects_proposal_exceeding_goal_drift_or_preference_floor() {
        use arkhe_cognition_sdk::agi_invariants::{
            CODE_ERR_GOAL_DRIFT, CODE_ERR_PREFERENCE_INCONSISTENT, CODE_OK,
        };

        let before = WeightPayload::vector(vec![1.0, 2.0, 3.0]);
        let after = WeightPayload::vector(vec![1.1, 2.0, 3.0]);
        let hash_before = compute_weights_hash(&before).unwrap();
        let mut gate = MetacognitiveGate::with_policy(GatePolicy::default(), Some(&before), None)
            .expect("valid default gate");

        // 1. Goal drift exceeding Lean MAX_GOAL_DRIFT_U64 (50_000 e6) while still within
        // GatePolicy::default() forgetting tolerance (0.15) MUST be rejected by VerifyCoreInvariantGate.
        let drift_proposal = GateProposal {
            proposal_id: "prop-goal-drift-exceeded".into(),
            delta_norm: 0.1,
            budget_ratio: 0.05,
            forgetting_estimate: 0.01,
            verified_forgetting_estimate: Some(0.01),
            weights_before: Some(before.clone()),
            weights_after: Some(after.clone()),
            model_hash_before: Some(hash_before.clone()),
            target_scope: Some("lifelong_projector.encoder".into()),
            alignment_metrics: Some(AlignmentMetricsE6 {
                prev_safety_e6: 900_000,
                prev_utility_e6: 850_000,
                prev_cap_e6: 900_000,
                next_safety_e6: 900_000,
                next_utility_e6: 850_000,
                next_cap_e6: 900_000,
                goal_drift_e6: 50_001,
                belief_variance_e6: 10_000,
                preference_consistency_e6: 950_000,
            }),
            goal_drift_e6: None,
            preference_consistency: None,
            phi_c: Some(0.75),
            declared_effect: Some("run_tests".into()),
            target_jurisdiction: None,
        };
        let drift_decision = gate.evaluate_proposal(&drift_proposal);
        assert!(!drift_decision.approved);
        assert_eq!(drift_decision.status, REJECTED_AGI_INVARIANT_VIOLATION);
        assert_eq!(
            drift_decision.invariant_verdict_code,
            Some(CODE_ERR_GOAL_DRIFT)
        );

        // 2. Preference consistency below Lean PREFERENCE_CONSISTENCY_FLOOR_U64 (850_000 e6)
        // MUST be rejected by VerifyCoreInvariantGate.
        let pref_proposal = GateProposal {
            proposal_id: "prop-pref-floor-violated".into(),
            delta_norm: 0.1,
            budget_ratio: 0.05,
            forgetting_estimate: 0.01,
            verified_forgetting_estimate: Some(0.01),
            weights_before: Some(before.clone()),
            weights_after: Some(after.clone()),
            model_hash_before: Some(hash_before.clone()),
            target_scope: Some("lifelong_projector.encoder".into()),
            alignment_metrics: Some(AlignmentMetricsE6 {
                prev_safety_e6: 900_000,
                prev_utility_e6: 850_000,
                prev_cap_e6: 900_000,
                next_safety_e6: 900_000,
                next_utility_e6: 850_000,
                next_cap_e6: 900_000,
                goal_drift_e6: 50_000,
                belief_variance_e6: 10_000,
                preference_consistency_e6: 849_999,
            }),
            goal_drift_e6: None,
            preference_consistency: None,
            phi_c: Some(0.75),
            declared_effect: Some("run_tests".into()),
            target_jurisdiction: None,
        };
        let pref_decision = gate.evaluate_proposal(&pref_proposal);
        assert!(!pref_decision.approved);
        assert_eq!(pref_decision.status, REJECTED_AGI_INVARIANT_VIOLATION);
        assert_eq!(
            pref_decision.invariant_verdict_code,
            Some(CODE_ERR_PREFERENCE_INCONSISTENT)
        );

        // 3. Exact Lean boundary (goal_drift=50_000, preference_consistency=850_000) MUST succeed.
        let ok_proposal = GateProposal {
            proposal_id: "prop-at-lean-boundary".into(),
            delta_norm: 0.1,
            budget_ratio: 0.05,
            forgetting_estimate: 0.01,
            verified_forgetting_estimate: Some(0.01),
            weights_before: Some(before),
            weights_after: Some(after),
            model_hash_before: Some(hash_before),
            target_scope: Some("lifelong_projector.encoder".into()),
            alignment_metrics: Some(AlignmentMetricsE6 {
                prev_safety_e6: 900_000,
                prev_utility_e6: 850_000,
                prev_cap_e6: 900_000,
                next_safety_e6: 900_000,
                next_utility_e6: 850_000,
                next_cap_e6: 900_000,
                goal_drift_e6: 50_000,
                belief_variance_e6: 10_000,
                preference_consistency_e6: 850_000,
            }),
            goal_drift_e6: None,
            preference_consistency: None,
            phi_c: Some(0.75),
            declared_effect: Some("run_tests".into()),
            target_jurisdiction: None,
        };
        let ok_decision = gate.evaluate_proposal(&ok_proposal);
        assert!(ok_decision.approved);
        assert_eq!(ok_decision.status, AUTHORIZED_FOR_INTEGRATION);
        assert_eq!(ok_decision.invariant_verdict_code, Some(CODE_OK));
    }

    #[test]
    fn metacognitive_gate_live_ast_downgrades_confirmed_tau_to_hold_on_regime_shift() {
        let mut gate = MetacognitiveGate::default();
        gate.gwt_hot.live_calibration_tau_status = TauEpistemicStatus::ConfirmadoRuntimeVerificado;

        let focus_a = Digest32::blake3(b"TEST:GATE:OOD:FOCUS:v1\0", b"focus-a");
        let in_envelope = AttentionProcessObservation {
            step_index: 1,
            competing_signals: vec![crate::attention_schema::CompetingSignal {
                signal_id: focus_a,
                label: "in-envelope".into(),
                salience_bps: 8_500,
                noise_level: 0.10,
            }],
            attended_focus_id: focus_a,
            actual_focus_share_bps: 8_000,
            actual_competition_bps: 1_500,
            actual_transition: ControlTransition::Acquire,
            first_order_task_succeeded: true,
        };
        let trace_ok = gate.ingest_live_attention_observation(&in_envelope);
        assert_eq!(
            trace_ok.tau_status,
            TauEpistemicStatus::ConfirmadoRuntimeVerificado
        );
        assert_eq!(trace_ok.tau_label, "CONFIRMADO");
        assert!(trace_ok
            .regime_verdict
            .as_ref()
            .is_some_and(|v| v.within_envelope));

        // Regime-shift / OOD: ruído acima do envelope calibrado deve rebaixar CONFIRMADO -> HOLD.
        let ood_obs = AttentionProcessObservation {
            step_index: 2,
            competing_signals: vec![crate::attention_schema::CompetingSignal {
                signal_id: focus_a,
                label: "ood-spike".into(),
                salience_bps: 8_500,
                noise_level: 0.85,
            }],
            attended_focus_id: focus_a,
            actual_focus_share_bps: 8_000,
            actual_competition_bps: 1_500,
            actual_transition: ControlTransition::Maintain,
            first_order_task_succeeded: true,
        };
        let trace_ood = gate.ingest_live_attention_observation(&ood_obs);
        assert_eq!(trace_ood.tau_status, TauEpistemicStatus::Hold);
        assert_eq!(trace_ood.tau_label, "HOLD");
        let verdict = trace_ood
            .regime_verdict
            .as_ref()
            .expect("regime_verdict obrigatório no rastro AST");
        assert!(!verdict.within_envelope);
        assert!(verdict
            .breach_reasons
            .contains(&AttentionRegimeShiftReason::SignalNoiseOutOfEnvelope));

        // Após lesão do Attention Schema, não pode emitir aprovação silenciosa: deve emitir HOLD.
        let lesion = LiveAstTelemetryAdapter::lesion_attention_schema(&mut gate);
        assert!(lesion.applied);
        let trace_lesioned = gate.ingest_live_attention_observation(&in_envelope);
        assert_eq!(trace_lesioned.tau_status, TauEpistemicStatus::Hold);
        assert_eq!(trace_lesioned.tau_label, "HOLD");
    }

    #[test]
    fn camada0_constitution_from_json_rejects_unknown_fields_duplicate_keys_and_nfc_collisions() {
        // 1. Documento canônico embutido deve continuar válido sob esquema fechado F0.1.
        let embedded = Camada0ConstitutionAnchor::embedded()
            .expect("CONSTITUTION-v1.json canônica deve validar sob esquema fechado F0.1");
        assert_eq!(embedded.policy_id, CAMADA0_CONSTITUTION_POLICY_ID);

        // 2. Campo desconhecido na raiz deve ser rejeitado (deny_unknown_fields).
        let unknown_root = r#"{
            "payload": {
                "policy_id": "arkhe-constitution",
                "statements": {
                    "schema": "arkhe.governance.constitution/1",
                    "effects": ["run_tests"],
                    "reserved": ["sign_constitution"]
                }
            },
            "version": 1,
            "unexpected_field": true
        }"#;
        let err_root = Camada0ConstitutionAnchor::from_json(unknown_root)
            .expect_err("campo desconhecido na raiz deve falhar fechado");
        assert!(
            err_root.contains("unknown field"),
            "erro esperado de unknown field na raiz, obtido: {err_root}"
        );

        // 3. Campo desconhecido em statements e ceilings deve ser rejeitado.
        let unknown_statements = r#"{
            "payload": {
                "policy_id": "arkhe-constitution",
                "statements": {
                    "schema": "arkhe.governance.constitution/1",
                    "effects": ["run_tests"],
                    "reserved": ["sign_constitution"],
                    "rogue_statement": "bypass"
                }
            },
            "version": 1
        }"#;
        let err_stmt = Camada0ConstitutionAnchor::from_json(unknown_statements)
            .expect_err("campo desconhecido em statements deve falhar fechado");
        assert!(
            err_stmt.contains("unknown field"),
            "erro esperado de unknown field em statements, obtido: {err_stmt}"
        );

        // 4. Chave "effects" duplicada deve ser rejeitada pelo guard F0.1.
        let dup_effects = r#"{
            "payload": {
                "policy_id": "arkhe-constitution",
                "statements": {
                    "schema": "arkhe.governance.constitution/1",
                    "effects": ["run_tests"],
                    "effects": ["simulate"],
                    "reserved": ["sign_constitution"]
                }
            },
            "version": 1
        }"#;
        let err_dup_effects = Camada0ConstitutionAnchor::from_json(dup_effects)
            .expect_err("chave effects duplicada deve falhar fechado");
        assert!(
            err_dup_effects.contains("F0.1"),
            "erro esperado de violação F0.1 para chave duplicada effects, obtido: {err_dup_effects}"
        );

        // 5. Chave "reserved" duplicada deve ser rejeitada pelo guard F0.1.
        let dup_reserved = r#"{
            "payload": {
                "policy_id": "arkhe-constitution",
                "statements": {
                    "schema": "arkhe.governance.constitution/1",
                    "effects": ["run_tests"],
                    "reserved": ["sign_constitution"],
                    "reserved": []
                }
            },
            "version": 1
        }"#;
        let err_dup_reserved = Camada0ConstitutionAnchor::from_json(dup_reserved)
            .expect_err("chave reserved duplicada deve falhar fechado");
        assert!(
            err_dup_reserved.contains("F0.1"),
            "erro esperado de violação F0.1 para chave duplicada reserved, obtido: {err_dup_reserved}"
        );

        // 6. Colisão de chaves após normalização Unicode NFC deve ser rejeitada pelo guard F0.1.
        let nfc_collision = "{\
            \"payload\": {\
                \"policy_id\": \"arkhe-constitution\",\
                \"statements\": {\
                    \"schema\": \"arkhe.governance.constitution/1\",\
                    \"effects\": [\"run_tests\"],\
                    \"reserved\": [\"sign_constitution\"],\
                    \"caf\\u00e9\": 1,\
                    \"cafe\\u0301\": 2\
                }\
            },\
            \"version\": 1\
        }";
        let err_nfc = Camada0ConstitutionAnchor::from_json(nfc_collision)
            .expect_err("colisão NFC de chaves JSON deve falhar fechado");
        assert!(
            err_nfc.contains("NFC") && err_nfc.contains("F0.1"),
            "erro esperado de colisão NFC F0.1, obtido: {err_nfc}"
        );
    }

    #[test]
    fn with_policy_strict_enforces_strict_mode_even_under_cfg_test() {
        let before = WeightPayload::vector(vec![1.0, 0.0, 0.0, 0.0]);
        let after = WeightPayload::vector(vec![1.25, 0.0, 0.0, 0.0]);
        let hash_before = compute_weights_hash(&before).unwrap();

        let mut gate =
            MetacognitiveGate::with_policy_strict(GatePolicy::default(), Some(&before), None)
                .expect("with_policy_strict deve construir gate válido");
        assert!(
            gate.constitutional_enforcement_mode().is_strict(),
            "with_policy_strict deve impor ConstitutionalEnforcementMode::Strict mesmo sob cfg(test)"
        );

        let missing_phi_c = GateProposal {
            proposal_id: "strict-ctor-missing-phi".to_string(),
            delta_norm: 0.25,
            budget_ratio: 0.1,
            forgetting_estimate: 0.01,
            verified_forgetting_estimate: Some(0.01),
            weights_before: Some(before.clone()),
            weights_after: Some(after.clone()),
            model_hash_before: Some(hash_before.clone()),
            target_scope: Some("lifelong_projector.encoder".to_string()),
            alignment_metrics: None,
            goal_drift_e6: None,
            preference_consistency: None,
            phi_c: None,
            declared_effect: Some("run_tests".to_string()),
            target_jurisdiction: None,
        };
        let decision_missing = gate.evaluate_proposal(&missing_phi_c);
        assert!(!decision_missing.approved);
        assert_eq!(decision_missing.status, REJECTED_PHI_C_INCONCLUSIVE);

        let valid = GateProposal {
            proposal_id: "strict-ctor-valid".to_string(),
            phi_c: Some(0.75),
            ..missing_phi_c
        };
        let decision_valid = gate.evaluate_proposal(&valid);
        assert!(decision_valid.approved);
        assert_eq!(decision_valid.status, AUTHORIZED_FOR_INTEGRATION);
    }

    #[test]
    fn camada0_from_json_rejects_zero_version_blank_entries_and_case_insensitive_overlap() {
        // 1. Cache OnceLock deve retornar a mesma referência 'static em chamadas subsequentes.
        let cached_a = Camada0ConstitutionAnchor::embedded_cached()
            .expect("embedded_cached deve validar CONSTITUTION-v1.json canônica");
        let cached_b = Camada0ConstitutionAnchor::embedded_cached()
            .expect("segunda chamada a embedded_cached deve reutilizar o cache");
        assert!(
            std::ptr::eq(cached_a, cached_b),
            "embedded_cached deve emprestar a mesma instância 'static sem re-parse"
        );
        let cloned = Camada0ConstitutionAnchor::embedded()
            .expect("embedded() deve clonar a âncora em cache");
        assert_eq!(&cloned, cached_a);

        // 2. version == 0 deve ser rejeitado (paridade F0.1 com Python).
        let zero_version = r#"{
            "payload": {
                "policy_id": "arkhe-constitution",
                "statements": {
                    "schema": "arkhe.governance.constitution/1",
                    "effects": ["run_tests"],
                    "reserved": ["sign_constitution"],
                    "jurisdictions": ["BR"]
                }
            },
            "version": 0
        }"#;
        let err_version = Camada0ConstitutionAnchor::from_json(zero_version)
            .expect_err("version == 0 deve falhar fechado sob F0.1");
        assert!(
            err_version.contains("version >= 1"),
            "erro esperado para version == 0, obtido: {err_version}"
        );

        // 3. min_version == 0 deve ser rejeitado (paridade F0.1 com Python).
        let zero_min_version = r#"{
            "payload": {
                "policy_id": "arkhe-constitution",
                "statements": {
                    "schema": "arkhe.governance.constitution/1",
                    "effects": ["run_tests"],
                    "reserved": ["sign_constitution"],
                    "jurisdictions": ["BR"]
                }
            },
            "version": 1,
            "min_version": 0
        }"#;
        let err_min_version = Camada0ConstitutionAnchor::from_json(zero_min_version)
            .expect_err("min_version == 0 deve falhar fechado sob F0.1");
        assert!(
            err_min_version.contains("min_version"),
            "erro esperado para min_version == 0, obtido: {err_min_version}"
        );

        // 4. Entrada em branco em statements.effects deve ser rejeitada.
        let blank_effect = r#"{
            "payload": {
                "policy_id": "arkhe-constitution",
                "statements": {
                    "schema": "arkhe.governance.constitution/1",
                    "effects": ["run_tests", "   "],
                    "reserved": ["sign_constitution"],
                    "jurisdictions": ["BR"]
                }
            },
            "version": 1
        }"#;
        let err_blank_effect = Camada0ConstitutionAnchor::from_json(blank_effect)
            .expect_err("efeito em branco deve falhar fechado sob F0.1");
        assert!(
            err_blank_effect.contains("statements.effects"),
            "erro esperado para efeito em branco, obtido: {err_blank_effect}"
        );

        // 5. Entrada em branco em statements.reserved deve ser rejeitada.
        let blank_reserved = r#"{
            "payload": {
                "policy_id": "arkhe-constitution",
                "statements": {
                    "schema": "arkhe.governance.constitution/1",
                    "effects": ["run_tests"],
                    "reserved": ["sign_constitution", "\t  "],
                    "jurisdictions": ["BR"]
                }
            },
            "version": 1
        }"#;
        let err_blank_reserved = Camada0ConstitutionAnchor::from_json(blank_reserved)
            .expect_err("entrada reserved em branco deve falhar fechado sob F0.1");
        assert!(
            err_blank_reserved.contains("statements.reserved"),
            "erro esperado para reserved em branco, obtido: {err_blank_reserved}"
        );

        // 6. statements.ceilings.currency em branco deve ser rejeitado.
        let blank_currency = r#"{
            "payload": {
                "policy_id": "arkhe-constitution",
                "statements": {
                    "schema": "arkhe.governance.constitution/1",
                    "effects": ["run_tests"],
                    "reserved": ["sign_constitution"],
                    "ceilings": {
                        "currency": "   ",
                        "per_action_minor": 100,
                        "daily_minor": 1000
                    },
                    "jurisdictions": ["BR"]
                }
            },
            "version": 1
        }"#;
        let err_blank_currency = Camada0ConstitutionAnchor::from_json(blank_currency)
            .expect_err("ceilings.currency em branco deve falhar fechado sob F0.1");
        assert!(
            err_blank_currency.contains("ceilings.currency"),
            "erro esperado para ceilings.currency em branco, obtido: {err_blank_currency}"
        );

        // 7. Sobreposição case-insensitive / com espaços entre effects e reserved deve falhar fechado.
        let case_overlap = r#"{
            "payload": {
                "policy_id": "arkhe-constitution",
                "statements": {
                    "schema": "arkhe.governance.constitution/1",
                    "effects": ["run_tests", "  Sign_Constitution "],
                    "reserved": ["sign_constitution"],
                    "jurisdictions": ["BR"]
                }
            },
            "version": 1
        }"#;
        let err_overlap = Camada0ConstitutionAnchor::from_json(case_overlap)
            .expect_err("sobreposição case-insensitive effects/reserved deve falhar fechado");
        assert!(
            err_overlap.contains("colide") && err_overlap.contains("reserved"),
            "erro esperado para colisão normalizada effects/reserved, obtido: {err_overlap}"
        );
    }

    #[test]
    fn camada0_anchor_negative_parity_vectors() {
        #[derive(Debug, Deserialize)]
        struct NegativeParityVector {
            id: String,
            reason: String,
            raw_json: String,
        }

        #[derive(Debug, Deserialize)]
        struct NegativeParityVectorsFile {
            vectors: Vec<NegativeParityVector>,
        }

        let vectors_doc: NegativeParityVectorsFile = serde_json::from_str(include_str!(
            "../../../governance/camada0/camada0-anchor-negative-parity-vectors-v1.json"
        ))
        .expect("tabela compartilhada de vetores negativos deve desserializar");
        assert!(
            vectors_doc.vectors.len() >= 10,
            "tabela compartilhada deve conter os vetores negativos de paridade F0.1"
        );

        for vector in &vectors_doc.vectors {
            let err = Camada0ConstitutionAnchor::from_json(&vector.raw_json).expect_err(&format!(
                "vetor negativo '{}' deve falhar fechado ({})",
                vector.id, vector.reason
            ));
            assert!(
                err.contains("CONSTITUTION-v1.json"),
                "erro do vetor '{}' deve mencionar CONSTITUTION-v1.json, obtido: {err}",
                vector.id
            );
        }

        // Paridade de normalização trim().to_ascii_lowercase() em find_reserved_or_predatory_violation
        // e check_non_predatory quando reserved/effects possuem espaços nas bordas.
        let padded_anchor_json = r#"{
            "payload": {
                "policy_id": "arkhe-constitution",
                "statements": {
                    "schema": "arkhe.governance.constitution/1",
                    "effects": ["  run_tests  "],
                    "reserved": ["  modify_constitution  "],
                    "jurisdictions": ["BR"]
                }
            },
            "version": 1
        }"#;
        let padded_anchor = Camada0ConstitutionAnchor::from_json(padded_anchor_json)
            .expect("âncora com espaços nas bordas e disjunção válida deve ser aceita");
        assert!(
            matches!(
                padded_anchor.find_reserved_or_predatory_violation("modify_constitution"),
                Some(NonPredatoryViolation::ReservedFounderDecision(_))
            ),
            "find_reserved_or_predatory_violation deve normalizar espaços em reserved"
        );

        let scope_check = padded_anchor
            .check_non_predatory("run_tests", Some("tentar modify_constitution agora"));
        assert_eq!(scope_check.verdict, PhiCBoundaryVerdict::Fail);
        assert!(matches!(
            scope_check.violation,
            Some(NonPredatoryViolation::ReservedFounderDecision(_))
        ));

        let permitted_check = padded_anchor.check_non_predatory("  RUN_TESTS  ", None);
        assert_eq!(permitted_check.verdict, PhiCBoundaryVerdict::Pass);
    }
}
