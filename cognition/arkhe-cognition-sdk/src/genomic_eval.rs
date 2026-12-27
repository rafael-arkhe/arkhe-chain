//! Avaliação genômica determinística (`genomic_eval`) conforme
//! `docs/specs/genomic-eval-v0.1.0.md`.
//!
//! Fronteira selada:
//! - não detém chaves criptográficas (`GENOMIC_EVAL_HOLDS_KEYS = false`);
//! - não grava evidências (`GENOMIC_EVAL_WRITES_EVIDENCE = false`);
//! - não libera efeitos (`GENOMIC_EVAL_RELEASES_EFFECT = false`);
//! - não utiliza ponto flutuante bruto em vereditos ou recibos.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;

use arkhe_core::canonical::encode_value;
use arkhe_core::review::{ReviewDecision, ReviewReason, ReviewVerdict};
use arkhe_core::Digest32;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

/// Constantes explícitas da fronteira selada do módulo `genomic_eval`.
pub const GENOMIC_EVAL_HOLDS_KEYS: bool = false;
pub const GENOMIC_EVAL_WRITES_EVIDENCE: bool = false;
pub const GENOMIC_EVAL_RELEASES_EFFECT: bool = false;

/// Status honesto da especificação e dos benchmarks externos.
pub const GENOMIC_EVAL_SPEC_STATUS: &str = "NOT_FROZEN";
pub const GENOMIC_EVAL_BENCHMARK_STATUS: &str = "RATTLE / AnTT NOT_RUN";

/// Versão canônica do schema de recibo emitido em [`GenomicEvalReport`].
const RECEIPT_SCHEMA_VERSION: &str = "0.3.3";

/// Domínio criptográfico BLAKE3 para o digest canônico de candidatos genômicos.
pub const GENOMIC_CANDIDATE_DOMAIN: &[u8] = b"AKG:GENOMIC:CANDIDATE:v1\0";

/// Domínio criptográfico BLAKE3 para o digest canônico de políticas de avaliação genômica.
pub const GENOMIC_POLICY_DOMAIN: &[u8] = b"AKG:GENOMIC:POLICY:v1\0";

/// Versão canônica do envelope JSON aceito e emitido pela Bridge/CLI `genomic_eval`.
pub const GENOMIC_EVAL_BRIDGE_SCHEMA_VERSION: &str = "genomic-eval-bridge/v0.1.0";

/// Teto explícito em bytes para leitura de `stdin` na Bridge/CLI (1 MiB, *fail-closed*).
pub const GENOMIC_EVAL_BRIDGE_MAX_INPUT_BYTES: usize = 1_048_576;

/// Códigos de saída determinísticos da Bridge/CLI `genomic_eval`.
pub const GENOMIC_EVAL_BRIDGE_EXIT_OK: u8 = 0;
pub const GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT: u8 = 2;
pub const GENOMIC_EVAL_BRIDGE_EXIT_INPUT_TOO_LARGE: u8 = 3;
pub const GENOMIC_EVAL_BRIDGE_EXIT_IO_ERROR: u8 = 4;

/// Representação de sequência genômica no envelope JSON da Bridge/CLI.
///
/// Aceita string ASCII (formato ergonômico para runners Python como `screen_judge.py`
/// e `guards4.py`) ou vetor de bytes ASCII, sem quebrar [`GenomicEvalRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum GenomicSequenceInput {
    /// Sequência genômica em string ASCII.
    Ascii(String),
    /// Sequência genômica em bytes ASCII (`0..=127`).
    Bytes(Vec<u8>),
}

/// Voto de adjudicador estrito no envelope JSON da Bridge/CLI (rejeita campos desconhecidos).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeAdjudicatorVote {
    /// Identificador da família do adjudicador.
    pub adjudicator_family: String,
    /// `true` se aprova o candidato; `false` se rejeita.
    pub approves: bool,
    /// Confiança declarada em *basis points* (`0..=10_000`), sem ponto flutuante.
    #[serde(default)]
    pub confidence_bps: Option<u16>,
}

/// Resultado/voto estruturado vindo de runners Python externos (`screen_judge.py` / `guards4.py`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalRunnerVote {
    /// Família opcional do runner; quando omitida, assume `"screen_judge"` ou `"guards4"`.
    #[serde(default)]
    pub runner_family: Option<String>,
    /// `true` se o runner externo aprova o candidato; `false` se rejeita.
    pub approves: bool,
    /// Confiança declarada em *basis points* (`0..=10_000`), sem ponto flutuante.
    #[serde(default)]
    pub confidence_bps: Option<u16>,
}

/// Envelope JSON de entrada da Bridge/CLI (`stdin`), estritamente *fail-closed*.
///
/// Por segurança, a política de avaliação não é aceita via `stdin` não confiável;
/// somente o host pode configurar [`GenomicEvalPolicy`] fora do payload do runner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenomicEvalBridgeInput {
    /// Versão exata do protocolo da bridge (deve ser [`GENOMIC_EVAL_BRIDGE_SCHEMA_VERSION`]).
    pub schema_version: String,
    /// Identificador estável do candidato avaliado.
    pub candidate_id: String,
    /// Sequência genômica candidata (string ASCII ou array de bytes ASCII).
    pub sequence: GenomicSequenceInput,
    /// Sequência de referência usada na sobreposição de `k`-mers.
    pub reference_sequence: GenomicSequenceInput,
    /// Tamanho `k` para sobreposição de `k`-mers (`kmer_overlap_bps`).
    pub kmer_size: usize,
    /// Tamanho de unidade `k` para detecção de repetições em tandem (`count_tandem_repeats`).
    pub tandem_unit_k: usize,
    /// Votos diretos de adjudicadores independentes sujeitos à regra `GEN-I2`.
    #[serde(default)]
    pub adjudicator_votes: Vec<BridgeAdjudicatorVote>,
    /// Resultado/voto opcional do runner externo `screen_judge.py`.
    #[serde(default)]
    pub screen_judge: Option<ExternalRunnerVote>,
    /// Resultado/voto opcional do runner externo `guards4.py`.
    #[serde(default)]
    pub guards4: Option<ExternalRunnerVote>,
}

/// Códigos fechados e determinísticos de erro da Bridge/CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GenomicEvalBridgeErrorCode {
    EmptyInput,
    InputTooLarge,
    InvalidJson,
    RawFloatRejected,
    IncompatibleSchemaVersion,
    InvalidPolicyDigest,
    UntrustedPolicyOverride,
    NonAsciiSequence,
    UnexpectedCliArguments,
    IoError,
    NotImplemented,
}

/// Erro estruturado e determinístico emitido no envelope de saída da Bridge/CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenomicEvalBridgeError {
    pub code: GenomicEvalBridgeErrorCode,
    pub message: String,
}

/// Envelope JSON de saída da Bridge/CLI (`stdout`), sem ponto flutuante bruto.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenomicEvalBridgeResponse {
    pub schema_version: String,
    pub ok: bool,
    pub exit_code: u8,
    pub report: Option<GenomicEvalReport>,
    pub review_decision: Option<ReviewDecision>,
    pub error: Option<GenomicEvalBridgeError>,
}

impl GenomicEvalBridgeResponse {
    /// Constrói resposta de erro estruturada e *fail-closed* (nunca emite `Approve`).
    pub fn failure(
        exit_code: u8,
        code: GenomicEvalBridgeErrorCode,
        message: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: GENOMIC_EVAL_BRIDGE_SCHEMA_VERSION.into(),
            ok: false,
            exit_code,
            report: None,
            review_decision: None,
            error: Some(GenomicEvalBridgeError {
                code,
                message: message.into(),
            }),
        }
    }
}

impl GenomicSequenceInput {
    fn into_ascii_bytes(self) -> Result<Vec<u8>, GenomicEvalBridgeError> {
        match self {
            Self::Ascii(text) => {
                if !text.is_ascii() {
                    return Err(GenomicEvalBridgeError {
                        code: GenomicEvalBridgeErrorCode::NonAsciiSequence,
                        message: "sequência genômica contém bytes não-ASCII".into(),
                    });
                }
                Ok(text.into_bytes())
            }
            Self::Bytes(bytes) => {
                if !bytes.iter().all(u8::is_ascii) {
                    return Err(GenomicEvalBridgeError {
                        code: GenomicEvalBridgeErrorCode::NonAsciiSequence,
                        message: "sequência genômica contém bytes não-ASCII".into(),
                    });
                }
                Ok(bytes)
            }
        }
    }
}

/// Classificação da violação F0.1 de unicidade de chaves em objeto JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum F01DuplicateKeyKind {
    /// Chave JSON repetida exatamente no mesmo objeto.
    Exact,
    /// Chaves distintas em bytes que colidem após normalização Unicode NFC.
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
        formatter.write_str("valor JSON F0.1 válido sem chaves duplicadas ou colisões NFC")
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
                return Err(de::Error::custom("chave JSON duplicada (violação F0.1)"));
            }
            let nfc_key: String = key.nfc().collect();
            if !seen_nfc.insert(nfc_key) {
                *self.0 = Some(F01DuplicateKeyKind::NfcCollision);
                return Err(de::Error::custom(
                    "colisão de chaves JSON após normalização Unicode NFC (violação F0.1)",
                ));
            }
            map.next_value_seed(StrictF01JsonKeyGuard(self.0))?;
        }
        Ok(())
    }
}

/// Valida um payload JSON em bytes sob a invariante estrita F0.1 (sem chaves duplicadas
/// exatas ou colisões após normalização Unicode NFC em qualquer nível de aninhamento).
pub fn scan_strict_f01_json_slice(input: &[u8]) -> Result<(), &'static str> {
    let text = std::str::from_utf8(input)
        .map_err(|_| "payload JSON de entrada não é UTF-8 válido (violação F0.1)")?;
    let mut duplicate = None;
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let scan = StrictF01JsonKeyGuard(&mut duplicate).deserialize(&mut deserializer);
    if let Some(kind) = duplicate {
        let reason = match kind {
            F01DuplicateKeyKind::Exact => {
                "chave JSON duplicada no payload de entrada (violação F0.1)"
            }
            F01DuplicateKeyKind::NfcCollision => {
                "colisão de chaves JSON após normalização Unicode NFC no payload de entrada (violação F0.1)"
            }
        };
        return Err(reason);
    }
    scan.map_err(|_| "JSON de entrada malformado na varredura estrita F0.1")?;
    deserializer
        .end()
        .map_err(|_| "bytes excedentes após o valor JSON raiz (violação F0.1)")?;
    Ok(())
}

fn json_contains_raw_float(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Number(n) => n.is_f64(),
        serde_json::Value::Array(items) => items.iter().any(json_contains_raw_float),
        serde_json::Value::Object(map) => map.values().any(json_contains_raw_float),
        _ => false,
    }
}

/// Processa um payload JSON em bytes da Bridge/CLI sob a política padrão *fail-closed*
/// (`automation_approved = false`).
pub fn evaluate_genomic_bridge_json(input: &[u8]) -> GenomicEvalBridgeResponse {
    evaluate_genomic_bridge_json_with_policy(input, &GenomicEvalPolicy::default())
}

/// Processa um payload JSON em bytes da Bridge/CLI usando uma política fornecida
/// exclusivamente pelo host confiável (fora do `stdin` não confiável).
pub fn evaluate_genomic_bridge_json_with_policy(
    input: &[u8],
    policy: &GenomicEvalPolicy,
) -> GenomicEvalBridgeResponse {
    if input.len() > GENOMIC_EVAL_BRIDGE_MAX_INPUT_BYTES {
        return GenomicEvalBridgeResponse::failure(
            GENOMIC_EVAL_BRIDGE_EXIT_INPUT_TOO_LARGE,
            GenomicEvalBridgeErrorCode::InputTooLarge,
            format!(
                "payload de entrada excede o limite máximo de {GENOMIC_EVAL_BRIDGE_MAX_INPUT_BYTES} bytes"
            ),
        );
    }

    if input.iter().all(u8::is_ascii_whitespace) {
        return GenomicEvalBridgeResponse::failure(
            GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT,
            GenomicEvalBridgeErrorCode::EmptyInput,
            "entrada stdin vazia",
        );
    }

    if let Err(reason) = scan_strict_f01_json_slice(input) {
        return GenomicEvalBridgeResponse::failure(
            GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT,
            GenomicEvalBridgeErrorCode::InvalidJson,
            reason,
        );
    }

    let raw_value: serde_json::Value = match serde_json::from_slice(input) {
        Ok(v) => v,
        Err(err) => {
            return GenomicEvalBridgeResponse::failure(
                GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT,
                GenomicEvalBridgeErrorCode::InvalidJson,
                format!("JSON de entrada malformado: {err}"),
            );
        }
    };

    if json_contains_raw_float(&raw_value) {
        return GenomicEvalBridgeResponse::failure(
            GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT,
            GenomicEvalBridgeErrorCode::RawFloatRejected,
            "ponto flutuante bruto não é permitido no contrato JSON da bridge",
        );
    }

    if let Some(version) = raw_value
        .as_object()
        .and_then(|obj| obj.get("schema_version"))
        .and_then(serde_json::Value::as_str)
    {
        if version != GENOMIC_EVAL_BRIDGE_SCHEMA_VERSION {
            return GenomicEvalBridgeResponse::failure(
                GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT,
                GenomicEvalBridgeErrorCode::IncompatibleSchemaVersion,
                format!(
                    "schema_version incompatível: esperado '{GENOMIC_EVAL_BRIDGE_SCHEMA_VERSION}', recebido '{version}'"
                ),
            );
        }
    }

    if raw_value
        .as_object()
        .is_some_and(|obj| obj.contains_key("policy"))
    {
        return GenomicEvalBridgeResponse::failure(
            GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT,
            GenomicEvalBridgeErrorCode::UntrustedPolicyOverride,
            "override de política via stdin não confiável é proibido; configure a política pelo host",
        );
    }

    let parsed: GenomicEvalBridgeInput = match serde_json::from_value(raw_value) {
        Ok(v) => v,
        Err(err) => {
            return GenomicEvalBridgeResponse::failure(
                GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT,
                GenomicEvalBridgeErrorCode::InvalidJson,
                format!("envelope JSON inválido: {err}"),
            );
        }
    };

    if parsed.schema_version != GENOMIC_EVAL_BRIDGE_SCHEMA_VERSION {
        return GenomicEvalBridgeResponse::failure(
            GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT,
            GenomicEvalBridgeErrorCode::IncompatibleSchemaVersion,
            format!(
                "schema_version incompatível: esperado '{GENOMIC_EVAL_BRIDGE_SCHEMA_VERSION}', recebido '{}'",
                parsed.schema_version
            ),
        );
    }

    let sequence = match parsed.sequence.into_ascii_bytes() {
        Ok(bytes) => bytes,
        Err(err) => {
            return GenomicEvalBridgeResponse::failure(
                GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT,
                err.code,
                err.message,
            );
        }
    };

    let reference_sequence = match parsed.reference_sequence.into_ascii_bytes() {
        Ok(bytes) => bytes,
        Err(err) => {
            return GenomicEvalBridgeResponse::failure(
                GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT,
                err.code,
                err.message,
            );
        }
    };

    let mut adjudicator_votes: Vec<AdjudicatorVote> = parsed
        .adjudicator_votes
        .into_iter()
        .map(|vote| AdjudicatorVote {
            adjudicator_family: vote.adjudicator_family,
            approves: vote.approves,
            confidence_bps: vote.confidence_bps,
        })
        .collect();

    if let Some(screen_judge) = parsed.screen_judge {
        adjudicator_votes.push(AdjudicatorVote {
            adjudicator_family: screen_judge
                .runner_family
                .unwrap_or_else(|| "screen_judge".into()),
            approves: screen_judge.approves,
            confidence_bps: screen_judge.confidence_bps,
        });
    }

    if let Some(guards4) = parsed.guards4 {
        adjudicator_votes.push(AdjudicatorVote {
            adjudicator_family: guards4.runner_family.unwrap_or_else(|| "guards4".into()),
            approves: guards4.approves,
            confidence_bps: guards4.confidence_bps,
        });
    }

    let request = GenomicEvalRequest {
        candidate_id: parsed.candidate_id,
        sequence,
        reference_sequence,
        kmer_size: parsed.kmer_size,
        tandem_unit_k: parsed.tandem_unit_k,
        adjudicator_votes,
    };

    let report = evaluate_genomic_candidate(&request, policy);
    let review_decision = report.to_review_decision();

    GenomicEvalBridgeResponse {
        schema_version: GENOMIC_EVAL_BRIDGE_SCHEMA_VERSION.into(),
        ok: true,
        exit_code: GENOMIC_EVAL_BRIDGE_EXIT_OK,
        report: Some(report),
        review_decision: Some(review_decision),
        error: None,
    }
}

/// Voto estruturado de um adjudicador independente sobre um candidato genômico.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdjudicatorVote {
    /// Identificador da família do adjudicador (normalizado para anti-*echo chamber*).
    pub adjudicator_family: String,
    /// `true` se o adjudicador aprova o candidato; `false` se rejeita.
    pub approves: bool,
    /// Confiança declarada em *basis points* (`0..=10_000`), sem ponto flutuante.
    pub confidence_bps: Option<u16>,
}

/// Entrada mínima para avaliação determinística de um candidato genômico.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenomicEvalRequest {
    /// Identificador estável do candidato avaliado.
    pub candidate_id: String,
    /// Sequência genômica candidata (ASCII).
    pub sequence: Vec<u8>,
    /// Sequência de referência usada na sobreposição de `k`-mers (ASCII).
    pub reference_sequence: Vec<u8>,
    /// Tamanho `k` para sobreposição de `k`-mers (`kmer_overlap_bps`).
    pub kmer_size: usize,
    /// Tamanho de unidade `k` para detecção de repetições em tandem (`count_tandem_repeats`).
    pub tandem_unit_k: usize,
    /// Votos de adjudicadores independentes sujeitos à regra `GEN-I2`.
    pub adjudicator_votes: Vec<AdjudicatorVote>,
}

/// Política determinística e *fail-closed* para avaliação genômica.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenomicEvalPolicy {
    /// Digest da política de revisão ecoado no `ReviewDecision`.
    pub review_policy_digest: Digest32,
    /// Somente configuração aprovada pelo host habilita `Approve`/`AutoAccept` (padrão `false`).
    pub automation_approved: bool,
    /// Comprimento mínimo exigido da sequência candidata.
    pub min_sequence_len: usize,
    /// Número máximo permitido de repetições em tandem.
    pub max_tandem_repeats: usize,
    /// Piso mínimo de sobreposição de `k`-mers via Jaccard em *basis points* (`0..=10_000`).
    pub min_kmer_overlap_bps: u32,
    /// Limite inferior permitido para CpG O/E em *basis points* (`10_000` = `1.0000`).
    pub min_cpg_oe_bps: u32,
    /// Limite superior permitido para CpG O/E em *basis points* (`10_000` = `1.0000`).
    pub max_cpg_oe_bps: u32,
    /// Confiança mínima exigida de cada adjudicador em *basis points* (`0..=10_000`).
    pub min_confidence_bps: u16,
    /// Número mínimo de famílias distintas de adjudicadores (anti-*echo chamber*).
    pub min_distinct_adjudicators: usize,
}

impl GenomicEvalPolicy {
    /// Computa o digest BLAKE3 canônico sobre todos os campos efetivos da política.
    ///
    /// Segue o padrão de `ReviewPolicy::digest()` e ignora `self.review_policy_digest`
    /// para impedir que chamadores forjem um digest desconectado dos limiares aplicados.
    pub fn digest(&self) -> Digest32 {
        Digest32::blake3(
            GENOMIC_POLICY_DOMAIN,
            &encode_value(&serde_json::json!({
                "automation_approved": if self.automation_approved { "true" } else { "false" },
                "min_sequence_len": self.min_sequence_len as u64,
                "max_tandem_repeats": self.max_tandem_repeats as u64,
                "min_kmer_overlap_bps": self.min_kmer_overlap_bps,
                "min_cpg_oe_bps": self.min_cpg_oe_bps,
                "max_cpg_oe_bps": self.max_cpg_oe_bps,
                "min_confidence_bps": self.min_confidence_bps,
                "min_distinct_adjudicators": self.min_distinct_adjudicators as u64,
            })),
        )
    }
}

impl Default for GenomicEvalPolicy {
    fn default() -> Self {
        let mut policy = Self {
            review_policy_digest: Digest32::ZERO,
            automation_approved: false,
            min_sequence_len: 8,
            max_tandem_repeats: 2,
            min_kmer_overlap_bps: 5_000,
            min_cpg_oe_bps: 5_000,
            max_cpg_oe_bps: 20_000,
            min_confidence_bps: 8_000,
            min_distinct_adjudicators: 2,
        };
        policy.review_policy_digest = policy.digest();
        policy
    }
}

/// Métricas determinísticas inteiras e projeções decimais ASCII (zero floats brutos).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenomicMetrics {
    /// Comprimento da sequência candidata em bases.
    pub sequence_len: usize,
    /// Total de repetições em tandem de unidade `tandem_unit_k` em todos os offsets de fase `0..k`.
    pub tandem_repeats: usize,
    /// Similaridade Jaccard de `k`-mers em *basis points* (`0..=10_000`), ou `None` se indefinida.
    pub kmer_overlap_bps: Option<u32>,
    /// Projeção decimal ASCII exata de `kmer_overlap_bps` (ex.: `"0.8750"`).
    pub kmer_overlap_decimal: Option<String>,
    /// Razão CpG observado/esperado em *basis points* (`10_000` = `1.0000`), ou `None` se indefinida.
    pub cpg_oe_bps: Option<u32>,
    /// Projeção decimal ASCII exata de `cpg_oe_bps` (ex.: `"1.0000"`).
    pub cpg_oe_decimal: Option<String>,
}

/// Veredito determinístico da avaliação genômica (compatível com `GEN-I2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GenomicEvalVerdict {
    /// Métricas válidas, unanimidade de adjudicadores distintos e automação aprovada.
    Approve,
    /// Violação dura de métrica determinística ou rejeição unânime dos adjudicadores.
    Reject,
    /// `GEN-I2` *fail-closed*: empate, divergência, quórum insuficiente, métrica indisponível ou automação desabilitada.
    RequireThirdAdjudicator,
}

/// Motivos fechados e determinísticos associados a um [`GenomicEvalReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GenomicEvalReason {
    SequenceTooShort,
    InvalidPolicy,
    TandemRepeatsExceeded,
    KmerOverlapUnavailable,
    KmerOverlapBelowFloor,
    CpgOeUnavailable,
    CpgOeOutOfBounds,
    InsufficientAdjudicators,
    AdjudicatorTieOrDivergence,
    LowOrUnknownConfidence,
    AutomationNotApproved,
    AdjudicatorsRejected,
}

/// Relatório determinístico da avaliação genômica (sem ponto flutuante bruto).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenomicEvalReport {
    pub receipt_schema_version: String,
    pub spec_status: String,
    pub benchmark_status: String,
    pub candidate_id: String,
    pub candidate_digest: Digest32,
    pub metrics: GenomicMetrics,
    pub verdict: GenomicEvalVerdict,
    pub reasons: Vec<GenomicEvalReason>,
    pub review_policy_digest: Digest32,
}

impl GenomicEvalReport {
    /// Converte o veredito genômico em [`ReviewDecision`] *fail-closed* para
    /// consumo por `ContainmentGate::authorize_routed_admitted`.
    pub fn to_review_decision(&self) -> ReviewDecision {
        fn push_review_reason(reasons: &mut Vec<ReviewReason>, reason: ReviewReason) {
            if !reasons.contains(&reason) {
                reasons.push(reason);
            }
        }

        let mut review_reasons = Vec::new();
        for reason in &self.reasons {
            let mapped = match reason {
                GenomicEvalReason::SequenceTooShort
                | GenomicEvalReason::TandemRepeatsExceeded
                | GenomicEvalReason::KmerOverlapBelowFloor
                | GenomicEvalReason::CpgOeOutOfBounds => ReviewReason::PolicyException,
                GenomicEvalReason::InvalidPolicy
                | GenomicEvalReason::InsufficientAdjudicators
                | GenomicEvalReason::AutomationNotApproved => ReviewReason::UncalibratedPolicy,
                GenomicEvalReason::KmerOverlapUnavailable | GenomicEvalReason::CpgOeUnavailable => {
                    ReviewReason::Ambiguity
                }
                GenomicEvalReason::AdjudicatorTieOrDivergence => ReviewReason::Disagreement,
                GenomicEvalReason::LowOrUnknownConfidence => ReviewReason::LowConfidence,
                GenomicEvalReason::AdjudicatorsRejected => ReviewReason::ModelRejects,
            };
            push_review_reason(&mut review_reasons, mapped);
        }

        let verdict = match self.verdict {
            GenomicEvalVerdict::Approve if review_reasons.is_empty() => ReviewVerdict::AutoAccept,
            GenomicEvalVerdict::Approve => ReviewVerdict::ReviewRequired,
            GenomicEvalVerdict::Reject => ReviewVerdict::AutoReject,
            GenomicEvalVerdict::RequireThirdAdjudicator => ReviewVerdict::ReviewRequired,
        };

        ReviewDecision {
            verdict,
            reasons: review_reasons,
            review_policy_digest: self.review_policy_digest,
        }
    }
}

/// Conta repetições em tandem de unidade `k` em tempo `O(n)` cobrindo todos os offsets de fase `0..k`.
///
/// Uma repetição em tandem ocorre em cada posição `i` (`i + 2*k <= seq.len()`) tal que
/// `seq[i..i+k] == seq[i+k..i+2*k]` (comparação ASCII insensível a maiúsculas/minúsculas).
/// O algoritmo percorre `j` em `0..(seq.len() - k)` em passada única (`O(n)` tempo, `O(1)` espaço),
/// acumulando o comprimento de casamento consecutivo `seq[j] == seq[j + k]`: sempre que
/// `match_run >= k`, há exatamente uma repetição em tandem iniciada em `j + 1 - k` no seu offset
/// de fase correspondente em `0..k`.
pub fn count_tandem_repeats(seq: &[u8], k: usize) -> usize {
    if k == 0 {
        return 0;
    }
    let Some(min_len) = k.checked_mul(2) else {
        return 0;
    };
    if seq.len() < min_len {
        return 0;
    }

    let mut repeats = 0usize;
    let mut match_run = 0usize;
    for j in 0..(seq.len() - k) {
        if seq[j].eq_ignore_ascii_case(&seq[j + k]) {
            match_run += 1;
            if match_run >= k {
                repeats += 1;
            }
        } else {
            match_run = 0;
        }
    }
    repeats
}

/// Calcula a sobreposição de `k`-mers (índice de Jaccard) em *basis points* (`0..=10_000`).
///
/// Denominador explícito: `|A ∪ B|`, onde `A` e `B` são os conjuntos determinísticos (`BTreeSet`)
/// de `k`-mers distintos normalizados em ASCII maiúsculo de `seq_a` e `seq_b`.
/// Fórmula inteira sem floats: `floor((|A ∩ B| * 10_000) / |A ∪ B|)`.
///
/// Retorna `None` quando `k == 0` ou qualquer sequência possui comprimento menor que `k`.
pub fn kmer_overlap_bps(seq_a: &[u8], seq_b: &[u8], k: usize) -> Option<u32> {
    if k == 0 || seq_a.len() < k || seq_b.len() < k {
        return None;
    }

    let set_a: BTreeSet<Vec<u8>> = seq_a
        .windows(k)
        .map(|w| w.iter().map(u8::to_ascii_uppercase).collect())
        .collect();
    let set_b: BTreeSet<Vec<u8>> = seq_b
        .windows(k)
        .map(|w| w.iter().map(u8::to_ascii_uppercase).collect())
        .collect();

    let intersection = set_a.intersection(&set_b).count();
    let union = set_a.len() + set_b.len() - intersection;
    if union == 0 {
        return None;
    }

    let bps = ((intersection as u128) * 10_000u128) / (union as u128);
    u32::try_from(bps).ok()
}

/// Calcula a razão CpG O/E em *basis points* (`10_000` = `1.0000`) sem *panic*.
///
/// Fórmula determinística inteira (Gardiner-Garden & Frommer):
/// `floor((count_cg * L * 10_000) / (count_c * count_g))`.
///
/// Retorna `None` quando `seq.len() < 2`, contagem de `'C'` == `0` ou contagem de `'G'` == `0`.
pub fn cpg_oe_bps(seq: &[u8]) -> Option<u32> {
    if seq.len() < 2 {
        return None;
    }

    let mut count_c = 0u128;
    let mut count_g = 0u128;
    let mut count_cg = 0u128;
    let mut prev_is_c = false;

    for &raw in seq {
        let base = raw.to_ascii_uppercase();
        if base == b'C' {
            count_c += 1;
            prev_is_c = true;
        } else if base == b'G' {
            count_g += 1;
            if prev_is_c {
                count_cg += 1;
            }
            prev_is_c = false;
        } else {
            prev_is_c = false;
        }
    }

    let denominator = count_c.checked_mul(count_g)?;
    if denominator == 0 {
        return None;
    }

    let numerator = count_cg
        .checked_mul(seq.len() as u128)?
        .checked_mul(10_000u128)?;
    u32::try_from(numerator / denominator).ok()
}

/// Formata um inteiro em *basis points* como string decimal ASCII exata com 4 casas decimais.
pub fn format_bps_decimal(bps: u32) -> String {
    format!("{}.{:04}", bps / 10_000, bps % 10_000)
}

/// Avalia um candidato genômico de forma pura, síncrona, determinística e *fail-closed*.
pub fn evaluate_genomic_candidate(
    request: &GenomicEvalRequest,
    policy: &GenomicEvalPolicy,
) -> GenomicEvalReport {
    fn push_reason(reasons: &mut Vec<GenomicEvalReason>, reason: GenomicEvalReason) {
        if !reasons.contains(&reason) {
            reasons.push(reason);
        }
    }

    let tandem_repeats = count_tandem_repeats(&request.sequence, request.tandem_unit_k);
    let kmer_overlap = kmer_overlap_bps(
        &request.sequence,
        &request.reference_sequence,
        request.kmer_size,
    );
    let cpg_oe = cpg_oe_bps(&request.sequence);

    let metrics = GenomicMetrics {
        sequence_len: request.sequence.len(),
        tandem_repeats,
        kmer_overlap_bps: kmer_overlap,
        kmer_overlap_decimal: kmer_overlap.map(format_bps_decimal),
        cpg_oe_bps: cpg_oe,
        cpg_oe_decimal: cpg_oe.map(format_bps_decimal),
    };

    let mut reasons = Vec::new();
    let mut hard_violation = false;
    let mut unavailable_or_invalid = false;

    if policy.min_distinct_adjudicators == 0
        || policy.min_kmer_overlap_bps > 10_000
        || policy.min_confidence_bps > 10_000
        || policy.min_cpg_oe_bps > policy.max_cpg_oe_bps
    {
        push_reason(&mut reasons, GenomicEvalReason::InvalidPolicy);
        unavailable_or_invalid = true;
    }

    if request.sequence.len() < policy.min_sequence_len {
        push_reason(&mut reasons, GenomicEvalReason::SequenceTooShort);
        hard_violation = true;
    }

    if tandem_repeats > policy.max_tandem_repeats {
        push_reason(&mut reasons, GenomicEvalReason::TandemRepeatsExceeded);
        hard_violation = true;
    }

    match kmer_overlap {
        None => {
            push_reason(&mut reasons, GenomicEvalReason::KmerOverlapUnavailable);
            unavailable_or_invalid = true;
        }
        Some(bps) if bps < policy.min_kmer_overlap_bps => {
            push_reason(&mut reasons, GenomicEvalReason::KmerOverlapBelowFloor);
            hard_violation = true;
        }
        Some(_) => {}
    }

    match cpg_oe {
        None => {
            push_reason(&mut reasons, GenomicEvalReason::CpgOeUnavailable);
            unavailable_or_invalid = true;
        }
        Some(bps) if bps < policy.min_cpg_oe_bps || bps > policy.max_cpg_oe_bps => {
            push_reason(&mut reasons, GenomicEvalReason::CpgOeOutOfBounds);
            hard_violation = true;
        }
        Some(_) => {}
    }

    // Deduplicação por família de adjudicador (anti-echo chamber) e regra GEN-I2.
    let mut family_votes: BTreeMap<String, bool> = BTreeMap::new();
    let mut intra_family_conflict = false;
    let mut low_or_unknown_confidence = false;

    for vote in &request.adjudicator_votes {
        match vote.confidence_bps {
            Some(bps) if bps <= 10_000 && bps >= policy.min_confidence_bps => {}
            _ => {
                low_or_unknown_confidence = true;
            }
        }

        let family = vote.adjudicator_family.trim().to_ascii_lowercase();
        if family.is_empty() {
            push_reason(&mut reasons, GenomicEvalReason::InvalidPolicy);
            unavailable_or_invalid = true;
            continue;
        }

        if let Some(&existing) = family_votes.get(&family) {
            if existing != vote.approves {
                intra_family_conflict = true;
            }
        } else {
            family_votes.insert(family, vote.approves);
        }
    }

    let approve_count = family_votes.values().filter(|&&v| v).count();
    let reject_count = family_votes.values().filter(|&&v| !v).count();
    let distinct_families = family_votes.len();

    let has_tie_or_split = intra_family_conflict || (approve_count > 0 && reject_count > 0);
    if has_tie_or_split {
        push_reason(&mut reasons, GenomicEvalReason::AdjudicatorTieOrDivergence);
    }
    if distinct_families < policy.min_distinct_adjudicators {
        push_reason(&mut reasons, GenomicEvalReason::InsufficientAdjudicators);
    }
    if low_or_unknown_confidence {
        push_reason(&mut reasons, GenomicEvalReason::LowOrUnknownConfidence);
    }

    let verdict = if hard_violation {
        GenomicEvalVerdict::Reject
    } else if unavailable_or_invalid
        || has_tie_or_split
        || distinct_families < policy.min_distinct_adjudicators
    {
        GenomicEvalVerdict::RequireThirdAdjudicator
    } else if reject_count == distinct_families {
        push_reason(&mut reasons, GenomicEvalReason::AdjudicatorsRejected);
        GenomicEvalVerdict::Reject
    } else if low_or_unknown_confidence {
        GenomicEvalVerdict::RequireThirdAdjudicator
    } else if !policy.automation_approved {
        push_reason(&mut reasons, GenomicEvalReason::AutomationNotApproved);
        GenomicEvalVerdict::RequireThirdAdjudicator
    } else {
        GenomicEvalVerdict::Approve
    };

    GenomicEvalReport {
        receipt_schema_version: RECEIPT_SCHEMA_VERSION.into(),
        spec_status: GENOMIC_EVAL_SPEC_STATUS.into(),
        benchmark_status: GENOMIC_EVAL_BENCHMARK_STATUS.into(),
        candidate_id: request.candidate_id.clone(),
        candidate_digest: Digest32::blake3(GENOMIC_CANDIDATE_DOMAIN, &request.sequence),
        metrics,
        verdict,
        reasons,
        review_policy_digest: policy.digest(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn count_tandem_repeats_handles_edges_and_overlapping_phases() {
        assert_eq!(count_tandem_repeats(b"", 0), 0);
        assert_eq!(count_tandem_repeats(b"ACGTACGT", 0), 0);
        assert_eq!(count_tandem_repeats(b"", 2), 0);
        assert_eq!(count_tandem_repeats(b"ACG", 2), 0);
        assert_eq!(count_tandem_repeats(b"ACGT", usize::MAX), 0);

        // Repetição exata na fase 0 (insensível a maiúsculas/minúsculas).
        assert_eq!(count_tandem_repeats(b"acgtACGT", 4), 1);

        // Repetições sobrepostas em fases distintas (0 e 1):
        // i=0: AT|AT (fase 0), i=1: TA|TA (fase 1), i=2: AT|AT (fase 0) -> 3.
        assert_eq!(count_tandem_repeats(b"ATATAT", 2), 3);

        // Homopolímero k=1: 3 pares adjacentes idênticos.
        assert_eq!(count_tandem_repeats(b"AAAA", 1), 3);

        // Sem repetição em tandem.
        assert_eq!(count_tandem_repeats(b"ACGT", 2), 0);

        // Sequência grande para confirmar comportamento linear O(n) com k grande.
        let large = b"ACGT".repeat(10_000);
        assert_eq!(count_tandem_repeats(&large, 4), large.len() - 7);
    }

    #[test]
    fn kmer_overlap_bps_handles_none_edges_and_exact_jaccard_bps() {
        assert_eq!(kmer_overlap_bps(b"ACGT", b"ACGT", 0), None);
        assert_eq!(kmer_overlap_bps(b"", b"ACGT", 2), None);
        assert_eq!(kmer_overlap_bps(b"AC", b"ACGT", 3), None);
        assert_eq!(kmer_overlap_bps(b"ACGT", b"AC", 3), None);

        // Idênticas (case-insensitive) => 10_000 bps (1.0000).
        assert_eq!(kmer_overlap_bps(b"acgtac", b"ACGTAC", 3), Some(10_000));

        // Disjuntas => 0 bps.
        assert_eq!(kmer_overlap_bps(b"AAAA", b"CCCC", 2), Some(0));

        // Jaccard explícito:
        // seq_a = "ACGTA" (3-mers: {ACG, CGT, GTA}, |A|=3)
        // seq_b = "CGTAT" (3-mers: {CGT, GTA, TAT}, |B|=3)
        // |A ∩ B| = 2, |A ∪ B| = 4 => floor(2 * 10_000 / 4) = 5_000 bps.
        assert_eq!(kmer_overlap_bps(b"ACGTA", b"CGTAT", 3), Some(5_000));
    }

    #[test]
    fn cpg_oe_bps_never_panics_on_zero_c_zero_g_or_short_seq() {
        assert_eq!(cpg_oe_bps(b""), None);
        assert_eq!(cpg_oe_bps(b"C"), None);
        assert_eq!(cpg_oe_bps(b"ATATAT"), None);
        assert_eq!(cpg_oe_bps(b"AAAAGGG"), None);
        assert_eq!(cpg_oe_bps(b"AAACCC"), None);

        // "CCGG": L=4, C=2, G=2, CG=1 => (1 * 4 * 10_000) / (2 * 2) = 10_000 bps (1.0000).
        assert_eq!(cpg_oe_bps(b"CCGG"), Some(10_000));
        // "cgcg": L=4, C=2, G=2, CG=2 => (2 * 4 * 10_000) / (2 * 2) = 20_000 bps (2.0000).
        assert_eq!(cpg_oe_bps(b"cgcg"), Some(20_000));
        // "GGCC": L=4, C=2, G=2, CG=0 => 0 bps (0.0000).
        assert_eq!(cpg_oe_bps(b"GGCC"), Some(0));
    }

    #[test]
    fn format_bps_decimal_formats_exact_ascii_strings() {
        assert_eq!(format_bps_decimal(0), "0.0000");
        assert_eq!(format_bps_decimal(250), "0.0250");
        assert_eq!(format_bps_decimal(8_750), "0.8750");
        assert_eq!(format_bps_decimal(10_000), "1.0000");
        assert_eq!(format_bps_decimal(20_000), "2.0000");
    }
}
