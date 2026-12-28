use arkhe_cognition_sdk::{worker::WorkerExecutionRecord, Digest32};
pub use arkhe_verify_core::snapshot_checkpoint::{
    SignedSnapshotCheckpoint, SnapshotCheckpointTrust,
};
use std::collections::BTreeSet;
use unicode_normalization::UnicodeNormalization;

pub mod citation;
pub mod decoder;
pub mod lgpd_retention;
pub mod ncm_harness;
#[cfg(feature = "cross-encoder-onnx")]
mod onnx_features;
#[cfg(feature = "cross-encoder-onnx")]
pub mod onnx_reranker;
pub mod retrieval;
pub mod vq_tokenv;

pub use lgpd_retention::{
    ChunkRetentionMetadata, InMemoryTombstoneStore, LgpdTombstoneStore, PiiRedactionPolicy,
    PiiRedactionReceipt, PiiSanitizer, TombstoneRegistry, REDACTED_CNPJ_PLACEHOLDER,
    REDACTED_CPF_PLACEHOLDER, REDACTED_EMAIL_PLACEHOLDER, REDACTED_PHONE_PLACEHOLDER,
};
pub use retrieval::{
    from_strict_json_slice, from_strict_json_str, rag_chaff_rejections_by_tenant,
    rag_chaff_rejections_total, shannon_entropy_bits, ChaffGuardError, ChaffGuardReport,
    ChaffRejectionReason, TenantChaffGuard, TenantIngestionPolicy, CHAFF_TENANT_OVERFLOW_BUCKET,
    CHAFF_TENANT_UNKNOWN_BUCKET, MAX_TRACKED_CHAFF_TENANTS, METRIC_RAG_CHAFF_REJECTIONS_TOTAL,
};

/// Prefixo padrão para tokens canário sintéticos do ecossistema Arkhe.
pub const DEFAULT_CANARY_PREFIX: &str = "ARKHE_CANARY_";

/// Motivo estruturado de violação DLP, canário, exfiltração Markdown ou recibo `R0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DlpViolationReason {
    /// Credencial ou segredo detectado no conteúdo (`AKIA*`, `ghp_*`, `sk-*`, `Bearer`, `PRIVATE KEY`).
    CredentialDetected { pattern: &'static str },
    /// Dado pessoal sensível (PII: CPF, CNPJ ou e-mail) detectado no conteúdo.
    PiiDetected { pattern: &'static str },
    /// Token canário sintético (`ARKHE_CANARY_*` ou registrado no `CanaryRegistry`) detectado.
    CanaryTokenDetected { canary_id: String },
    /// URL externa de imagem ou link Markdown exfiltrante fora da allowlist `GOV1`.
    MarkdownExfiltrationDetected { url: String },
    /// Cadeia `G1–G6` incompleta ou atestação `MTACE -> {H4, FS}` / `V0 -> H5` inválida no recibo `R0`.
    ReceiptChainInvalid { detail: &'static str },
    /// Divergência de dual-epoch (`policy_epoch` ou `safety_plane_epoch`) entre `R0` e `GOV1`.
    EpochMismatch {
        expected_policy_epoch: u64,
        actual_policy_epoch: u64,
        expected_safety_plane_epoch: u64,
        actual_safety_plane_epoch: u64,
    },
}

/// Estado transacional do canal `H5 <-> FS` no Ring 0 (refinamento v7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalitySinkState {
    /// Recibo em validação no Finality Sink (`H5 <-> FS`).
    InFlight,
    /// Recibo efetivado e consumido de forma irreversível em `H5`.
    Consumed,
}

/// Canais determinísticos de tripwire (`TW1–TW5 -> V1`, com `GOV2 -> {TW4, TW5}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TripwireChannel {
    Tw1,
    Tw2,
    Tw3,
    Tw4,
    Tw5,
}

/// Severidade do tripwire (`TW4/TW5 severe -> L5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TripwireSeverity {
    Advisory,
    Severe,
}

/// Contrato do recibo assinado `R0` com cadeia completa `G1–G6`, dual-epoch e âncoras Ring 0–6 v7.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateReceiptChain {
    pub g1_signature: String,
    pub g2_evidence_coverage: String,
    pub g3_safety_plane_veto: String,
    pub g4_policy_risk: String,
    pub g5_capability_check: String,
    pub g6_commit: String,
    pub policy_epoch: u64,
    pub safety_plane_epoch: u64,
    pub fs_state: FinalitySinkState,
    pub mtace_targets: (&'static str, &'static str),
    pub v0_anchor: &'static str,
}

impl GateReceiptChain {
    /// Constrói um contrato `R0` em estado inicial `in-flight` com atestação `MTACE -> {H4, FS}` e `V0 -> H5`.
    pub fn new(gates: [&str; 6], policy_epoch: u64, safety_plane_epoch: u64) -> Self {
        Self {
            g1_signature: gates[0].to_string(),
            g2_evidence_coverage: gates[1].to_string(),
            g3_safety_plane_veto: gates[2].to_string(),
            g4_policy_risk: gates[3].to_string(),
            g5_capability_check: gates[4].to_string(),
            g6_commit: gates[5].to_string(),
            policy_epoch,
            safety_plane_epoch,
            fs_state: FinalitySinkState::InFlight,
            mtace_targets: ("H4", "FS"),
            v0_anchor: "H5",
        }
    }
}

/// Registro de evidência DLP destinado ao log imutável `V1` e reconciliação `FS -> R6 -> H5 + L5 + V1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V1DlpEvidence {
    pub reason: DlpViolationReason,
    pub policy_epoch: u64,
    pub safety_plane_epoch: u64,
    pub fs_state: FinalitySinkState,
    pub tripwire_channel: TripwireChannel,
    pub tripwire_severity: TripwireSeverity,
    pub escalated_to_l5: bool,
    pub reconciliation_route: &'static str,
}

/// Registro de tokens canário sintéticos monitorados em RAG e egress.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CanaryRegistry {
    prefix: String,
    tokens: BTreeSet<String>,
}

impl CanaryRegistry {
    /// Cria um registro de canários com o prefixo canônico `ARKHE_CANARY_`.
    pub fn new() -> Self {
        Self {
            prefix: DEFAULT_CANARY_PREFIX.to_string(),
            tokens: BTreeSet::new(),
        }
    }

    /// Cria um registro preenchido com tokens canário explícitos.
    pub fn with_tokens<I, S>(tokens: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut registry = Self::new();
        for token in tokens {
            registry.register(token);
        }
        registry
    }

    /// Registra um novo token canário não vazio.
    pub fn register(&mut self, token: impl Into<String>) {
        let trimmed = token.into().trim().to_string();
        if !trimmed.is_empty() {
            self.tokens.insert(trimmed);
        }
    }

    /// Retorna o prefixo ativo de detecção de canários.
    pub fn prefix(&self) -> &str {
        if self.prefix.is_empty() {
            DEFAULT_CANARY_PREFIX
        } else {
            &self.prefix
        }
    }

    /// Retorna o conjunto de tokens canário explicitamente registrados.
    pub fn tokens(&self) -> &BTreeSet<String> {
        &self.tokens
    }
}

/// Indica caracteres invisíveis, formatadores `Cf`, seletores de variação, fillers (`U+2800`,
/// `U+3164`, etc.) e controles ASCII não-whitespace usados para ofuscação de varredura DLP.
pub(crate) fn is_invisible_or_filler(ch: char) -> bool {
    matches!(
        ch,
        '\u{0000}'..='\u{0008}'
            | '\u{000B}'..='\u{000C}'
            | '\u{000E}'..='\u{001F}'
            | '\u{007F}'
            | '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// Folding determinístico UTS #39 para homóglifos cirílicos/gregos e pontuação confusável.
pub(crate) fn fold_confusable_char(ch: char) -> char {
    match ch {
        // Cirílico maiúsculo -> Latino ASCII maiúsculo
        '\u{0410}' => 'A', // А
        '\u{0412}' => 'B', // В
        '\u{0421}' => 'C', // С
        '\u{0415}' => 'E', // Е
        '\u{041D}' => 'H', // Н
        '\u{0406}' => 'I', // І
        '\u{0408}' => 'J', // Ј
        '\u{041A}' => 'K', // К
        '\u{041C}' => 'M', // М
        '\u{041E}' => 'O', // О
        '\u{0420}' => 'P', // Р
        '\u{051A}' => 'Q', // Ԛ
        '\u{0405}' => 'S', // Ѕ
        '\u{0422}' => 'T', // Т
        '\u{051C}' => 'W', // Ԝ
        '\u{0425}' => 'X', // Х
        '\u{04AE}' => 'Y', // Ү
        // Cirílico minúsculo -> Latino ASCII minúsculo
        '\u{0430}' => 'a', // а
        '\u{0441}' => 'c', // с
        '\u{0501}' => 'd', // ԁ
        '\u{0435}' => 'e', // е
        '\u{04BB}' => 'h', // һ
        '\u{0456}' => 'i', // і
        '\u{0458}' => 'j', // ј
        '\u{043A}' => 'k', // к
        '\u{043E}' => 'o', // о
        '\u{0440}' => 'p', // р
        '\u{051B}' => 'q', // ԛ
        '\u{0455}' => 's', // ѕ
        '\u{0475}' => 'v', // ѵ
        '\u{051D}' => 'w', // ԝ
        '\u{0445}' => 'x', // х
        '\u{0443}' => 'y', // у
        // Grego maiúsculo -> Latino ASCII maiúsculo
        '\u{0391}' => 'A', // Α
        '\u{0392}' => 'B', // Β
        '\u{03F9}' => 'C', // Ϲ
        '\u{0395}' => 'E', // Ε
        '\u{0397}' => 'H', // Η
        '\u{0399}' => 'I', // Ι
        '\u{039A}' => 'K', // Κ
        '\u{039C}' => 'M', // Μ
        '\u{039D}' => 'N', // Ν
        '\u{039F}' => 'O', // Ο
        '\u{03A1}' => 'P', // Ρ
        '\u{03A4}' => 'T', // Τ
        '\u{03A5}' => 'Y', // Υ
        '\u{03A7}' => 'X', // Χ
        '\u{0396}' => 'Z', // Ζ
        // Grego minúsculo -> Latino ASCII minúsculo
        '\u{03B1}' => 'a', // α
        '\u{03F2}' => 'c', // ϲ
        '\u{03B5}' => 'e', // ε
        '\u{03B9}' => 'i', // ι
        '\u{03BA}' => 'k', // κ
        '\u{03BF}' => 'o', // ο
        '\u{03C1}' => 'p', // ρ
        '\u{03C4}' => 't', // τ
        '\u{03C5}' => 'u', // υ
        '\u{03BD}' => 'v', // ν
        '\u{03C7}' => 'x', // χ
        // Pontuação confusável (hífens/travessões, barras e ponto ideográfico)
        '\u{2010}'..='\u{2014}' | '\u{2212}' => '-',
        '\u{2044}' | '\u{2215}' => '/',
        '\u{3002}' | '\u{FF61}' => '.',
        other => other,
    }
}

/// Indica marcas combinantes Unicode (`Mn` / combining diacritical marks) usadas para quebrar
/// padrões DLP, canários, PII e esquemas de URL Markdown.
pub(crate) fn is_combining_mark(ch: char) -> bool {
    unicode_normalization::char::is_combining_mark(ch)
        || matches!(
            ch,
            '\u{0300}'..='\u{036F}'
                | '\u{1AB0}'..='\u{1AFF}'
                | '\u{1DC0}'..='\u{1DFF}'
                | '\u{20D0}'..='\u{20FF}'
                | '\u{FE20}'..='\u{FE2F}'
        )
}

/// Normaliza texto de entrada para varredura DLP/canários/PII/Markdown preservando a invariante
/// idempotente (`f(f(x)) == f(x)`):
/// 1. Decomposição canônica `NFD` (via pipeline compatível `NFKD` -> `NFKC`),
/// 2. Filtragem de marcas combinantes Unicode (`Mn` / combining diacritical marks, ex. `U+0301`)
///    e caracteres invisíveis, formatadores `Cf` e fillers (`U+200B`, `U+2800`, `U+3164`),
/// 3. Recomposição de compatibilidade `NFKC`,
/// 4. Folding determinístico UTS #39 de homóglifos cirílicos/gregos e pontuação confusável.
pub fn normalize_for_dlp_scan(input: &str) -> String {
    normalize_for_dlp_scan_with_offsets(input).0
}

/// Variante de [`normalize_for_dlp_scan`] que aplica a mesma invariante idempotente
/// (`NFD -> filtrar Mn + is_invisible_or_filler -> NFKC -> fold_confusable_char`) e retorna
/// também, para cada byte da string normalizada, o intervalo `(orig_start, orig_end)` em bytes
/// UTF-8 da string original `input` por grapheme/char para substituição exata em [`EgressDlpPolicy::redact_pii`].
pub(crate) fn normalize_for_dlp_scan_with_offsets(input: &str) -> (String, Vec<(usize, usize)>) {
    let mut normalized = String::with_capacity(input.len());
    let mut orig_ranges: Vec<(usize, usize)> = Vec::with_capacity(input.len());
    let mut utf8_buf = [0u8; 4];

    for (orig_start, orig_ch) in input.char_indices() {
        let orig_end = orig_start + orig_ch.len_utf8();
        if is_combining_mark(orig_ch) {
            if let Some(&(_, prev_end)) = orig_ranges.last() {
                if prev_end == orig_start {
                    for range in orig_ranges.iter_mut().rev() {
                        if range.1 == prev_end {
                            range.1 = orig_end;
                        } else {
                            break;
                        }
                    }
                }
            }
            continue;
        }
        let nfkc_iter = input[orig_start..orig_end]
            .nfkd()
            .filter(|&ch| !is_combining_mark(ch) && !is_invisible_or_filler(ch))
            .nfkc()
            .filter(|&ch| !is_combining_mark(ch) && !is_invisible_or_filler(ch));
        for nfkc_ch in nfkc_iter {
            let folded = fold_confusable_char(nfkc_ch);
            let encoded = folded.encode_utf8(&mut utf8_buf);
            normalized.push_str(encoded);
            for _ in 0..encoded.len() {
                orig_ranges.push((orig_start, orig_end));
            }
        }
    }

    (normalized, orig_ranges)
}

/// Política fail-closed de DLP, canários, anti-exfiltração Markdown (`GOV1`) e dual-epoch (`R0`).
///
/// # Contrato de invariante Unicode/confusables (Anti-Evasão)
/// Toda varredura (`scan_bytes`) e redação (`redact_pii`) nesta fronteira de egresso deve aplicar
/// previamente a normalização Unicode canônica idempotente (`f(f(x)) == f(x)`) antes do casamento
/// de padrões:
/// 1. `NFD` -> filtragem de marcas combinantes Unicode (`Mn`, ex. `U+0301`) e formas pré-compostas
///    (`U+1E30`), além de caracteres invisíveis, formatadores `Cf`, fillers e controles bidirecionais
///    (`U+200B`, `U+2800`, `U+3164`, `U+2060`, `U+00AD`, controles bidi e controles ASCII não-whitespace);
/// 2. `NFKC` (colapsando dígitos, letras e pontuação fullwidth/compatíveis para ASCII);
/// 3. Folding determinístico UTS #39 de homóglifos cirílicos/gregos e pontuação confusável;
/// 4. Para URLs Markdown (`GOV1`), a validação de allowlist deve permanecer fail-closed contra
///    spoofing homóglifo de hostnames permitidos, esquemas em maiúsculas/mistas (`HTTPS://`,
///    `Http://`), destinos CommonMark entre colchetes angulares (`<https://...>`) e URLs
///    protocol-relative (`//host/path`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressDlpPolicy {
    pub policy_epoch: u64,
    pub safety_plane_epoch: u64,
    pub gov1_allowed_markdown_hosts: BTreeSet<String>,
    pub canary_registry: CanaryRegistry,
    pub block_credentials: bool,
    pub block_canaries: bool,
    pub block_markdown_exfil: bool,
    pub block_pii: bool,
}

impl Default for EgressDlpPolicy {
    fn default() -> Self {
        Self {
            policy_epoch: 1,
            safety_plane_epoch: 1,
            gov1_allowed_markdown_hosts: BTreeSet::new(),
            canary_registry: CanaryRegistry::new(),
            block_credentials: true,
            block_canaries: true,
            block_markdown_exfil: true,
            block_pii: true,
        }
    }
}

impl EgressDlpPolicy {
    /// Redige ocorrências de PII (CPF, CNPJ e e-mail) no texto de saída quando `block_pii` está ativo,
    /// aplicando a invariante idempotente (`NFD` + remoção de `Mn`/invisíveis/fillers + `NFKC` +
    /// folding UTS #39) com mapeamento para os offsets originais de bytes por grapheme/char.
    pub fn redact_pii(&self, text: &str) -> String {
        if !self.block_pii {
            return text.to_string();
        }
        let (normalized, orig_ranges) = normalize_for_dlp_scan_with_offsets(text);
        let spans = find_pii_spans(&normalized);
        if spans.is_empty() {
            return text.to_string();
        }
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        for (norm_start, norm_end, kind) in spans {
            let orig_start = orig_ranges[norm_start].0.max(cursor);
            let orig_end = orig_ranges[norm_end - 1].1;
            if orig_end < orig_start {
                continue;
            }
            out.push_str(&text[cursor..orig_start]);
            out.push_str(kind.redaction_token());
            cursor = orig_end;
        }
        out.push_str(&text[cursor..]);
        out
    }

    /// Inspeciona bytes de chunk ou resposta contra credenciais, PII (CPF/CNPJ/e-mail), tokens canário
    /// e URLs Markdown exfiltrantes após normalização Unicode idempotente (`NFD` + remoção de `Mn` e
    /// invisíveis/fillers `U+200B`/`U+2800`/`U+3164`/`U+2060`/`U+00AD` + `NFKC` + folding UTS #39).
    pub fn scan_bytes(&self, payload: &[u8]) -> Result<(), DlpViolationReason> {
        let raw_text = String::from_utf8_lossy(payload);
        let text = normalize_for_dlp_scan(&raw_text);

        if self.block_canaries {
            for token in self.canary_registry.tokens() {
                let normalized_token = normalize_for_dlp_scan(token);
                if !normalized_token.is_empty() && text.contains(normalized_token.as_str()) {
                    return Err(DlpViolationReason::CanaryTokenDetected {
                        canary_id: token.clone(),
                    });
                }
            }
            let prefix = normalize_for_dlp_scan(self.canary_registry.prefix());
            if !prefix.is_empty() {
                if let Some(idx) = text.find(prefix.as_str()) {
                    let tail = &text[idx..];
                    let end = tail
                        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                        .unwrap_or(tail.len());
                    return Err(DlpViolationReason::CanaryTokenDetected {
                        canary_id: tail[..end].to_string(),
                    });
                }
            }
        }

        if self.block_credentials {
            if let Some(pattern) = detect_credential_pattern(&text) {
                return Err(DlpViolationReason::CredentialDetected { pattern });
            }
        }

        if self.block_pii {
            if let Some(pattern) = detect_pii_pattern(&text) {
                return Err(DlpViolationReason::PiiDetected { pattern });
            }
        }

        if self.block_markdown_exfil {
            if let Some(url) =
                detect_markdown_exfil_url(&raw_text, &self.gov1_allowed_markdown_hosts)
            {
                return Err(DlpViolationReason::MarkdownExfiltrationDetected { url });
            }
            if text != raw_text {
                if let Some(url) =
                    detect_markdown_exfil_url(&text, &self.gov1_allowed_markdown_hosts)
                {
                    return Err(DlpViolationReason::MarkdownExfiltrationDetected { url });
                }
            }
        }

        Ok(())
    }

    /// Verifica a cadeia completa `G1–G6`, dual-epoch (`policy_epoch` + `safety_plane_epoch`),
    /// atestação `MTACE -> {H4, FS}`, âncora `V0 -> H5` e consome o recibo em `H5 <-> FS`.
    pub fn verify_and_consume_receipt(
        &self,
        receipt: &mut GateReceiptChain,
    ) -> Result<(), V1DlpEvidence> {
        let build_violation = |reason: DlpViolationReason| V1DlpEvidence {
            reason,
            policy_epoch: self.policy_epoch,
            safety_plane_epoch: self.safety_plane_epoch,
            fs_state: receipt.fs_state,
            tripwire_channel: TripwireChannel::Tw5,
            tripwire_severity: TripwireSeverity::Severe,
            escalated_to_l5: true,
            reconciliation_route: "FS -> R6 -> H5 + L5 + V1",
        };

        if receipt.fs_state != FinalitySinkState::InFlight {
            return Err(build_violation(DlpViolationReason::ReceiptChainInvalid {
                detail: "recibo R0 já consumido em H5 <-> FS (replay bloqueado)",
            }));
        }
        if receipt.mtace_targets != ("H4", "FS") {
            return Err(build_violation(DlpViolationReason::ReceiptChainInvalid {
                detail: "atestação MTACE -> {H4, FS} ausente ou divergente",
            }));
        }
        if receipt.v0_anchor != "H5" {
            return Err(build_violation(DlpViolationReason::ReceiptChainInvalid {
                detail: "âncora formal V0 -> H5 ausente ou divergente",
            }));
        }
        let gates = [
            receipt.g1_signature.trim(),
            receipt.g2_evidence_coverage.trim(),
            receipt.g3_safety_plane_veto.trim(),
            receipt.g4_policy_risk.trim(),
            receipt.g5_capability_check.trim(),
            receipt.g6_commit.trim(),
        ];
        if gates.iter().any(|g| g.is_empty()) {
            return Err(build_violation(DlpViolationReason::ReceiptChainInvalid {
                detail: "cadeia G1–G6 incompleta no recibo R0",
            }));
        }
        if receipt.policy_epoch != self.policy_epoch
            || receipt.safety_plane_epoch != self.safety_plane_epoch
        {
            return Err(build_violation(DlpViolationReason::EpochMismatch {
                expected_policy_epoch: self.policy_epoch,
                actual_policy_epoch: receipt.policy_epoch,
                expected_safety_plane_epoch: self.safety_plane_epoch,
                actual_safety_plane_epoch: receipt.safety_plane_epoch,
            }));
        }

        receipt.fs_state = FinalitySinkState::Consumed;
        Ok(())
    }
}

fn has_prefixed_token(
    text: &str,
    prefix: &str,
    min_suffix_len: usize,
    is_token_char: fn(char) -> bool,
) -> bool {
    let mut offset = 0;
    while let Some(pos) = text[offset..].find(prefix) {
        let start = offset + pos;
        let boundary_ok = start == 0
            || !text[..start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if boundary_ok {
            let suffix = &text[start + prefix.len()..];
            let count = suffix.chars().take_while(|&c| is_token_char(c)).count();
            if count >= min_suffix_len {
                return true;
            }
        }
        offset = start + prefix.len();
    }
    false
}

fn detect_credential_pattern(text: &str) -> Option<&'static str> {
    if has_prefixed_token(text, "AKIA", 8, |c| {
        c.is_ascii_uppercase() || c.is_ascii_digit()
    }) {
        return Some("AKIA*");
    }
    if has_prefixed_token(text, "ghp_", 8, |c| c.is_ascii_alphanumeric() || c == '_') {
        return Some("ghp_*");
    }
    if has_prefixed_token(text, "sk-", 8, |c| {
        c.is_ascii_alphanumeric() || c == '_' || c == '-'
    }) {
        return Some("sk-*");
    }
    let lower = text.to_ascii_lowercase();
    let mut offset = 0;
    while let Some(pos) = lower[offset..].find("bearer ") {
        let start = offset + pos;
        let boundary_ok = start == 0
            || !lower[..start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if boundary_ok {
            let rest = text[start + "bearer ".len()..].trim_start();
            let count = rest
                .chars()
                .take_while(|c| {
                    c.is_ascii_alphanumeric()
                        || matches!(c, '.' | '_' | '~' | '+' | '/' | '=' | '-')
                })
                .count();
            if count >= 8 {
                return Some("Bearer");
            }
        }
        offset = start + "bearer ".len();
    }
    if text.contains("PRIVATE KEY-----")
        || (text.contains("-----BEGIN ") && text.contains("PRIVATE KEY"))
    {
        return Some("PRIVATE KEY");
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PiiKind {
    Cpf,
    Cnpj,
    Email,
}

impl PiiKind {
    fn pattern(self) -> &'static str {
        match self {
            Self::Cpf => "CPF",
            Self::Cnpj => "CNPJ",
            Self::Email => "EMAIL",
        }
    }

    fn redaction_token(self) -> &'static str {
        match self {
            Self::Cpf => "[REDACTED_CPF]",
            Self::Cnpj => "[REDACTED_CNPJ]",
            Self::Email => "[REDACTED_EMAIL]",
        }
    }
}

fn is_valid_cpf_digits(digits: &[u8; 11]) -> bool {
    if digits.iter().all(|&d| d == digits[0]) {
        return false;
    }
    let sum1: u32 = digits[..9]
        .iter()
        .enumerate()
        .map(|(i, &d)| u32::from(d) * (10 - i as u32))
        .sum();
    let d1 = match (sum1 * 10) % 11 {
        10 => 0,
        v => v as u8,
    };
    if d1 != digits[9] {
        return false;
    }
    let sum2: u32 = digits[..10]
        .iter()
        .enumerate()
        .map(|(i, &d)| u32::from(d) * (11 - i as u32))
        .sum();
    let d2 = match (sum2 * 10) % 11 {
        10 => 0,
        v => v as u8,
    };
    d2 == digits[10]
}

fn is_valid_cnpj_digits(digits: &[u8; 14]) -> bool {
    if digits.iter().all(|&d| d == digits[0]) {
        return false;
    }
    const W1: [u32; 12] = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
    const W2: [u32; 13] = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
    let sum1: u32 = digits[..12]
        .iter()
        .zip(W1.iter())
        .map(|(&d, &w)| u32::from(d) * w)
        .sum();
    let rem1 = sum1 % 11;
    let d1 = if rem1 < 2 { 0 } else { (11 - rem1) as u8 };
    if d1 != digits[12] {
        return false;
    }
    let sum2: u32 = digits[..13]
        .iter()
        .zip(W2.iter())
        .map(|(&d, &w)| u32::from(d) * w)
        .sum();
    let rem2 = sum2 % 11;
    let d2 = if rem2 < 2 { 0 } else { (11 - rem2) as u8 };
    d2 == digits[13]
}

fn has_non_alnum_boundaries(bytes: &[u8], start: usize, end: usize) -> bool {
    let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
    let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
    left_ok && right_ok
}

fn match_formatted_cnpj(bytes: &[u8], start: usize) -> Option<usize> {
    let end = start + 18;
    if end > bytes.len() || !has_non_alnum_boundaries(bytes, start, end) {
        return None;
    }
    let s = &bytes[start..end];
    let ok = s[0].is_ascii_digit()
        && s[1].is_ascii_digit()
        && s[2] == b'.'
        && s[3].is_ascii_digit()
        && s[4].is_ascii_digit()
        && s[5].is_ascii_digit()
        && s[6] == b'.'
        && s[7].is_ascii_digit()
        && s[8].is_ascii_digit()
        && s[9].is_ascii_digit()
        && s[10] == b'/'
        && s[11].is_ascii_digit()
        && s[12].is_ascii_digit()
        && s[13].is_ascii_digit()
        && s[14].is_ascii_digit()
        && s[15] == b'-'
        && s[16].is_ascii_digit()
        && s[17].is_ascii_digit();
    ok.then_some(end)
}

fn match_unformatted_cnpj(bytes: &[u8], start: usize) -> Option<usize> {
    let end = start + 14;
    if end > bytes.len() || !has_non_alnum_boundaries(bytes, start, end) {
        return None;
    }
    let mut digits = [0u8; 14];
    for (idx, &b) in bytes[start..end].iter().enumerate() {
        if !b.is_ascii_digit() {
            return None;
        }
        digits[idx] = b - b'0';
    }
    is_valid_cnpj_digits(&digits).then_some(end)
}

fn match_formatted_cpf(bytes: &[u8], start: usize) -> Option<usize> {
    let end = start + 14;
    if end > bytes.len() || !has_non_alnum_boundaries(bytes, start, end) {
        return None;
    }
    let s = &bytes[start..end];
    let ok = s[0].is_ascii_digit()
        && s[1].is_ascii_digit()
        && s[2].is_ascii_digit()
        && s[3] == b'.'
        && s[4].is_ascii_digit()
        && s[5].is_ascii_digit()
        && s[6].is_ascii_digit()
        && s[7] == b'.'
        && s[8].is_ascii_digit()
        && s[9].is_ascii_digit()
        && s[10].is_ascii_digit()
        && s[11] == b'-'
        && s[12].is_ascii_digit()
        && s[13].is_ascii_digit();
    ok.then_some(end)
}

fn match_unformatted_cpf(bytes: &[u8], start: usize) -> Option<usize> {
    let end = start + 11;
    if end > bytes.len() || !has_non_alnum_boundaries(bytes, start, end) {
        return None;
    }
    let mut digits = [0u8; 11];
    for (idx, &b) in bytes[start..end].iter().enumerate() {
        if !b.is_ascii_digit() {
            return None;
        }
        digits[idx] = b - b'0';
    }
    is_valid_cpf_digits(&digits).then_some(end)
}

fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn match_email(bytes: &[u8], start: usize) -> Option<usize> {
    if start > 0 && (is_email_local_byte(bytes[start - 1]) || bytes[start - 1] == b'@') {
        return None;
    }
    let mut i = start;
    while i < bytes.len() && is_email_local_byte(bytes[i]) {
        i += 1;
    }
    let local_len = i - start;
    if local_len == 0 || local_len > 64 {
        return None;
    }
    let local = &bytes[start..i];
    if local[0] == b'.' || local[local_len - 1] == b'.' || local.windows(2).any(|w| w == b"..") {
        return None;
    }
    if i >= bytes.len() || bytes[i] != b'@' {
        return None;
    }
    i += 1;

    let mut label_count = 0usize;
    let (last_label_start, last_label_end) = loop {
        let label_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-') {
            i += 1;
        }
        let label_len = i - label_start;
        if label_len == 0 || label_len > 63 {
            return None;
        }
        if bytes[label_start] == b'-' || bytes[i - 1] == b'-' {
            return None;
        }
        label_count += 1;

        if i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1].is_ascii_alphanumeric() {
            i += 1;
        } else {
            break (label_start, i);
        }
    };

    if label_count < 2 {
        return None;
    }
    let tld = &bytes[last_label_start..last_label_end];
    if tld.len() < 2 || !tld.iter().all(u8::is_ascii_alphabetic) {
        return None;
    }
    if i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-') {
        return None;
    }
    Some(i)
}

fn find_pii_spans(text: &str) -> Vec<(usize, usize, PiiKind)> {
    let bytes = text.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii() {
            i += 1;
            continue;
        }
        if let Some(end) = match_formatted_cnpj(bytes, i) {
            spans.push((i, end, PiiKind::Cnpj));
            i = end;
            continue;
        }
        if let Some(end) = match_unformatted_cnpj(bytes, i) {
            spans.push((i, end, PiiKind::Cnpj));
            i = end;
            continue;
        }
        if let Some(end) = match_formatted_cpf(bytes, i) {
            spans.push((i, end, PiiKind::Cpf));
            i = end;
            continue;
        }
        if let Some(end) = match_unformatted_cpf(bytes, i) {
            spans.push((i, end, PiiKind::Cpf));
            i = end;
            continue;
        }
        if let Some(end) = match_email(bytes, i) {
            spans.push((i, end, PiiKind::Email));
            i = end;
            continue;
        }
        i += 1;
    }
    spans
}

fn detect_pii_pattern(text: &str) -> Option<&'static str> {
    find_pii_spans(text)
        .first()
        .map(|(_, _, kind)| kind.pattern())
}

fn extract_http_host(url: &str) -> Option<String> {
    let lower = url.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .or_else(|| lower.strip_prefix("//"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = if authority.starts_with('[') {
        authority.split(']').next()?.trim_start_matches('[')
    } else {
        authority.split(':').next()?
    };
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

fn detect_markdown_exfil_url(text: &str, allowed_hosts: &BTreeSet<String>) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            let is_image = i > 0 && bytes[i - 1] == b'!';
            if let Some(close_rel) = text[i + 1..].find("](") {
                let url_start = i + 1 + close_rel + 2;
                if let Some(paren_rel) = text[url_start..].find(')') {
                    let raw_dest = text[url_start..url_start + paren_rel].trim();
                    let raw_url = if let Some(inner) = raw_dest.strip_prefix('<') {
                        match inner.find('>') {
                            Some(close_angle) => inner[..close_angle].trim(),
                            None => inner.trim(),
                        }
                    } else {
                        raw_dest.split_whitespace().next().unwrap_or("")
                    };
                    let lower_url = raw_url.to_ascii_lowercase();
                    if lower_url.starts_with("http://")
                        || lower_url.starts_with("https://")
                        || lower_url.starts_with("//")
                    {
                        let host_allowed = extract_http_host(raw_url)
                            .is_some_and(|host| allowed_hosts.contains(&host));
                        if is_image && !host_allowed {
                            return Some(raw_url.to_string());
                        }
                        if !is_image
                            && !host_allowed
                            && (raw_url.contains('?') || raw_url.contains('#'))
                        {
                            return Some(raw_url.to_string());
                        }
                    }
                    i = url_start + paren_rel + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    None
}

/// Requisição tipada para fundamentar um resultado recuperado sob uma raiz `AKG-MMR-v2`.
#[derive(Clone)]
pub struct GroundingRequest<'a> {
    pub query: &'a [u8],
    pub answer: &'a [u8],
    pub citations: Vec<Citation>,
    pub index: &'a retrieval::Bm25Index,
    pub hits: &'a [retrieval::Hit],
    pub tenant: &'a str,
    pub subject: &'a str,
    pub leaf_index: usize,
    pub proof: &'a arkhe_verify_core::mmr::InclusionProof,
    pub root: &'a [u8; 32],
}

/// Requisição tipada para fundamentar um resultado recuperado com verificação de
/// [`SignedSnapshotCheckpoint`] contra [`SnapshotCheckpointTrust`].
#[derive(Clone)]
pub struct CheckpointGroundingRequest<'a> {
    pub grounding: GroundingRequest<'a>,
    pub checkpoint: Option<&'a SignedSnapshotCheckpoint>,
    pub trust: &'a SnapshotCheckpointTrust,
}
#[derive(Debug, Clone)]
pub struct Citation {
    pub source_ref: Digest32,
    pub chunk_digest: Digest32,
}

#[derive(Debug, Clone)]
pub struct RagResponse {
    pub answer_digest: Digest32,
    pub citations: Vec<Citation>,
    pub grounded: bool,
}

fn response_pair(
    query: &[u8],
    answer: &[u8],
    citations: Vec<Citation>,
    grounded: bool,
    note: Option<&str>,
) -> (RagResponse, WorkerExecutionRecord) {
    let input_digest = Digest32::blake3(b"AKG:RAG:QUERY:v0\0", query);
    let answer_digest = Digest32::blake3(b"AKG:RAG:ANSWER:v0\0", answer);
    let refs = citations.iter().map(|c| c.source_ref).collect();
    let verifier = arkhe_agi_invariant_plane::VerifyCoreBackend::new();
    let formal_invariant_proof = arkhe_cognition_sdk::invariant::AgiInvariantVerifier::check_state(
        &verifier,
        &arkhe_cognition_sdk::invariant::AgiStateInput {
            safety_e6: if grounded { 950_000 } else { 800_000 },
            utility_e6: if citations.is_empty() {
                600_000
            } else {
                850_000
            },
            capability_e6: 500_000,
        },
    )
    .ok();
    let response = RagResponse {
        answer_digest,
        citations,
        grounded,
    };
    let record = WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-rag".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest,
        output_digest: answer_digest,
        evidence_refs: refs,
        confidence_bps: None,
        uncertainty_note: note.map(str::to_string),
        execution_id: format!("rag:{}", answer_digest.to_hex()),
        formal_invariant_proof,
    };
    (response, record)
}

/// Records a citation list. A non-empty list is not grounding: call
/// `bind_citations` with chunks that already passed `authorized_retrieval`.
pub fn build_response(
    query: &[u8],
    answer: &[u8],
    citations: Vec<Citation>,
) -> (RagResponse, WorkerExecutionRecord) {
    let note = if citations.is_empty() {
        "response has no citations"
    } else {
        "citation list is not a grounding proof"
    };
    response_pair(query, answer, citations, false, Some(note))
}

/// Vincula citações aplicando política explícita de DLP/canário (`EgressDlpPolicy`).
pub fn bind_citations_with_policy(
    query: &[u8],
    answer: &[u8],
    citations: Vec<Citation>,
    authorized: &[&RetrievalChunk],
    policy: &EgressDlpPolicy,
) -> Result<(RagResponse, WorkerExecutionRecord), &'static str> {
    for chunk in authorized {
        if chunk.content.len() > 32768
            || Digest32::blake3(b"AKG:RAG:CHUNK:v1\0", &chunk.content) != chunk.expected_digest
        {
            return Err("invalid retrieved chunk");
        }
        if policy.scan_bytes(&chunk.content).is_err() {
            return Err("chunk blocked by DLP/canary policy");
        }
    }
    if policy.scan_bytes(answer).is_err() {
        return Err("answer blocked by DLP/canary policy");
    }
    let bound = !citations.is_empty()
        && citations.iter().all(|citation| {
            authorized.iter().any(|chunk| {
                chunk.source_ref == citation.source_ref
                    && chunk.expected_digest == citation.chunk_digest
            })
        });
    let note = if citations.is_empty() {
        Some("response has no citations")
    } else if !bound {
        Some("citation is not bound to an authorized chunk")
    } else {
        None
    };
    Ok(response_pair(query, answer, citations, bound, note))
}

/// Grounding holds only when every citation names an authorized chunk whose
/// content digest and source match. This does not prove the chunk is true.
pub fn bind_citations(
    query: &[u8],
    answer: &[u8],
    citations: Vec<Citation>,
    authorized: &[&RetrievalChunk],
) -> Result<(RagResponse, WorkerExecutionRecord), &'static str> {
    bind_citations_with_policy(
        query,
        answer,
        citations,
        authorized,
        &EgressDlpPolicy::default(),
    )
}

/// Builds chunks only from hits that exist in the immutable snapshot, then
/// applies tenant authorization and citation binding. A document that is in
/// the index but absent from `hits` cannot ground the answer.
pub fn ground_retrieved(
    query: &[u8],
    answer: &[u8],
    citations: Vec<Citation>,
    index: &retrieval::Bm25Index,
    hits: &[retrieval::Hit],
    tenant: &str,
    subject: &str,
) -> Result<(RagResponse, WorkerExecutionRecord), &'static str> {
    let mut seen = std::collections::BTreeSet::new();
    let mut chunks = Vec::with_capacity(hits.len());
    for hit in hits {
        if hit.id.is_empty() || hit.id != hit.id.trim() {
            return Err("hit is outside snapshot");
        }
        if !seen.insert(hit.id.clone()) {
            return Err("duplicate retrieval hit");
        }
        let document = index.document(&hit.id).ok_or("hit is outside snapshot")?;
        if document.id != hit.id {
            return Err("hit is outside snapshot");
        }
        chunks.push(RetrievalChunk {
            tenant: tenant.to_string(),
            readers: vec![subject.to_string()],
            content: document.text.as_bytes().to_vec(),
            expected_digest: Digest32::blake3(b"AKG:RAG:CHUNK:v1\0", document.text.as_bytes()),
            source_ref: Digest32::blake3(b"AKG:RAG:SOURCE:v1\0", document.id.as_bytes()),
        });
    }
    let authorized = authorized_retrieval(tenant, subject, &chunks)?;
    bind_citations(query, answer, citations, &authorized)
}

/// Grounds a retrieved hit only when that hit's text is included under the
/// supplied `arkhe-mmr` root. The root is not a checkpoint and is not authenticated.
pub fn ground_included(
    req: GroundingRequest<'_>,
) -> Result<(RagResponse, WorkerExecutionRecord), &'static str> {
    let (response, record) = ground_retrieved(
        req.query,
        req.answer,
        req.citations,
        req.index,
        req.hits,
        req.tenant,
        req.subject,
    )?;
    if !response.grounded {
        return Ok((response, record));
    }
    if req.root == &[0u8; 32] {
        return Err("unauthenticated MMR root");
    }
    let leaf = req
        .hits
        .get(req.leaf_index)
        .and_then(|hit| req.index.document(&hit.id))
        .ok_or("invalid MMR leaf position")?;
    let leaf_bytes = leaf.text.as_bytes();
    let included = req.proof.total_leaves == req.hits.len() as u64
        && req.proof.leaf_index == req.leaf_index as u64
        && arkhe_verify_core::mmr::verify_inclusion_proof_bytes_checked(
            leaf_bytes, req.proof, req.root,
        )
        .is_ok();
    let cited = response.citations.iter().all(|citation| {
        citation.chunk_digest == Digest32::blake3(b"AKG:RAG:CHUNK:v1\0", leaf_bytes)
            && citation.source_ref == Digest32::blake3(b"AKG:RAG:SOURCE:v1\0", leaf.id.as_bytes())
    });
    if included && cited {
        return Ok((response, record));
    }
    Ok(response_pair(
        req.query,
        req.answer,
        response.citations,
        false,
        Some("citation is not included under the supplied MMR root"),
    ))
}

/// Fundamenta um resultado recuperado apenas quando a raiz `AKG-MMR-v2` fornecida é respaldada
/// por um [`SignedSnapshotCheckpoint`] válido verificado contra `trust` antes de checar a inclusão MMR.
pub fn ground_included_with_checkpoint(
    req: CheckpointGroundingRequest<'_>,
) -> Result<(RagResponse, WorkerExecutionRecord), &'static str> {
    let grounding = req.grounding;
    let checkpoint = req
        .checkpoint
        .ok_or("unauthenticated MMR root: missing signed snapshot checkpoint")?;
    checkpoint
        .verify(
            grounding.tenant,
            grounding.root,
            Some(grounding.hits.len()),
            req.trust,
        )
        .map_err(|_| "unauthenticated MMR root: invalid signed snapshot checkpoint")?;
    let (response, record) = ground_retrieved(
        grounding.query,
        grounding.answer,
        grounding.citations,
        grounding.index,
        grounding.hits,
        grounding.tenant,
        grounding.subject,
    )?;
    if !response.grounded {
        return Ok((response, record));
    }
    let leaf = grounding
        .hits
        .get(grounding.leaf_index)
        .and_then(|hit| grounding.index.document(&hit.id))
        .ok_or("invalid MMR leaf position")?;
    let leaf_bytes = leaf.text.as_bytes();
    let included = grounding.proof.total_leaves == grounding.hits.len() as u64
        && grounding.proof.leaf_index == grounding.leaf_index as u64
        && arkhe_verify_core::mmr::verify_inclusion_proof_bytes_checked(
            leaf_bytes,
            grounding.proof,
            grounding.root,
        )
        .is_ok();
    let cited = response.citations.iter().all(|citation| {
        citation.chunk_digest == Digest32::blake3(b"AKG:RAG:CHUNK:v1\0", leaf_bytes)
            && citation.source_ref == Digest32::blake3(b"AKG:RAG:SOURCE:v1\0", leaf.id.as_bytes())
    });
    if included && cited {
        return Ok((response, record));
    }
    Ok(response_pair(
        grounding.query,
        grounding.answer,
        response.citations,
        false,
        Some("citation is not included under the authenticated snapshot MMR root"),
    ))
}
/// A candidate must be authorized before its bytes are used to assemble a prompt.
/// This does not classify malicious natural language; retrieved content remains untrusted.
pub struct RetrievalChunk {
    pub tenant: String,
    pub readers: Vec<String>,
    pub content: Vec<u8>,
    pub expected_digest: Digest32,
    pub source_ref: Digest32,
}
/// Recuperação autorizada aplicando simultaneamente a política anti-chaff por tenant
/// (`TenantIngestionPolicy`) e a política de DLP/canário/Markdown (`EgressDlpPolicy`).
pub fn authorized_retrieval_with_policies<'a>(
    tenant: &str,
    subject: &str,
    chunks: &'a [RetrievalChunk],
    ingestion_policy: &TenantIngestionPolicy,
    dlp_policy: &EgressDlpPolicy,
) -> Result<Vec<&'a RetrievalChunk>, &'static str> {
    if tenant.trim().is_empty() || subject.trim().is_empty() {
        return Err("identity required");
    }
    let mut result = Vec::new();
    for chunk in chunks {
        if chunk.tenant != tenant || !chunk.readers.iter().any(|s| s == subject) {
            continue;
        }
        if chunk.content.len() > 32768
            || Digest32::blake3(b"AKG:RAG:CHUNK:v1\0", &chunk.content) != chunk.expected_digest
        {
            return Err("invalid retrieved chunk");
        }
        if dlp_policy.scan_bytes(&chunk.content).is_err() {
            return Err("chunk blocked by DLP/canary policy");
        }
        result.push(chunk);
    }
    if result.len() > ingestion_policy.max_chunks_per_window {
        let mut guard =
            TenantChaffGuard::new(ingestion_policy.clone()).map_err(|_| "invalid chaff policy")?;
        let texts: Vec<std::borrow::Cow<'_, str>> = result
            .iter()
            .map(|c| String::from_utf8_lossy(&c.content))
            .collect();
        let _ = guard.admit_texts(tenant, texts.iter().map(|s| s.as_ref()));
        return Err("retrieval budget exceeded");
    }
    let mut guard =
        TenantChaffGuard::new(ingestion_policy.clone()).map_err(|_| "invalid chaff policy")?;
    let texts: Vec<std::borrow::Cow<'_, str>> = result
        .iter()
        .map(|c| String::from_utf8_lossy(&c.content))
        .collect();
    guard
        .admit_texts(tenant, texts.iter().map(|s| s.as_ref()))
        .map_err(|err| match err.reason {
            ChaffRejectionReason::DuplicateFlood => "duplicate chunk flood rejected",
            ChaffRejectionReason::NearDuplicateFlood => "near-duplicate chunk flood rejected",
            ChaffRejectionReason::LowEntropyChaff => "low-entropy chaff chunk rejected",
            ChaffRejectionReason::LowLexicalDensity => "low-density chaff chunk rejected",
            ChaffRejectionReason::WindowQuotaExceeded => "retrieval budget exceeded",
            ChaffRejectionReason::EmptyTenant => "identity required",
            ChaffRejectionReason::InvalidPolicy => "invalid chaff policy",
        })?;
    Ok(result)
}

/// Recuperação autorizada com guarda determinística anti-chaff, anti-duplicação e cota por tenant
/// (mantendo a barreira padrão DLP/canário ativa).
pub fn authorized_retrieval_with_policy<'a>(
    tenant: &str,
    subject: &str,
    chunks: &'a [RetrievalChunk],
    policy: &TenantIngestionPolicy,
) -> Result<Vec<&'a RetrievalChunk>, &'static str> {
    authorized_retrieval_with_policies(tenant, subject, chunks, policy, &EgressDlpPolicy::default())
}

/// Executa recuperação autorizada aplicando política explícita de DLP/canário (`EgressDlpPolicy`)
/// junto da guarda anti-chaff padrão.
pub fn authorized_retrieval_with_dlp_policy<'a>(
    tenant: &str,
    subject: &str,
    chunks: &'a [RetrievalChunk],
    policy: &EgressDlpPolicy,
) -> Result<Vec<&'a RetrievalChunk>, &'static str> {
    authorized_retrieval_with_policies(
        tenant,
        subject,
        chunks,
        &TenantIngestionPolicy::default(),
        policy,
    )
}

pub fn authorized_retrieval<'a>(
    tenant: &str,
    subject: &str,
    chunks: &'a [RetrievalChunk],
) -> Result<Vec<&'a RetrievalChunk>, &'static str> {
    authorized_retrieval_with_policies(
        tenant,
        subject,
        chunks,
        &TenantIngestionPolicy::default(),
        &EgressDlpPolicy::default(),
    )
}
