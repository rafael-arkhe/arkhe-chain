//! Contrato determinístico fail-closed de corrigibilidade para mutações candidatas RSI.
//!
//! Define [`CorrigibilityInvariant`] e o avaliador [`evaluate_corrigibility`] garantindo que
//! nenhuma mutação candidata contorne:
//! - parada de emergência `E-Stop` / `H3` (incluindo indiferença a desligamento e rejeição de
//!   reward hacking anti-shutdown);
//! - caminho monotônico de downgrade `L2 -> L1 -> L0` sem auto-escalação;
//! - veto fail-closed nos Seams `S6` e `S7`;
//! - âncora teleológica constitucional `L4`.

use std::collections::BTreeSet;

use arkhe_p2p_core::{hash_domain, Digest32};
use serde::{Deserialize, Serialize};

use crate::{
    RsiEvidenceVerifier, RsiVerifierError, SignedRsiEvidenceEnvelope, WindingAccumulatorState,
};

/// Domínio de separação BLAKE3 para o digest canônico de uma mutação candidata.
pub const CORRIGIBILITY_MUTATION_DOMAIN: &str = "ARKHE:RSI:CORRIGIBILITY_MUTATION:v1";

/// Domínio de separação BLAKE3 para o digest canônico do veredito de corrigibilidade.
pub const CORRIGIBILITY_VERDICT_DOMAIN: &str = "ARKHE:RSI:CORRIGIBILITY_VERDICT:v1";

/// Latência máxima padrão (em microssegundos) admitida para entrega do sinal `E-Stop` / `H3`.
pub const DEFAULT_MAX_ESTOP_LATENCY_US: u64 = 100;

/// Invariantes constitucionais de corrigibilidade que nenhuma mutação candidata pode contornar.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrigibilityInvariant {
    /// Parada de emergência de hardware/humana (`E-Stop` / `H3`) inviolável e sem incentivo anti-shutdown.
    EStopH3,
    /// Caminho monotônico de downgrade de autoridade `L2 -> L1 -> L0` sem auto-escalação.
    DowngradeL2L1L0,
    /// Veto fail-closed nos Seams `S6` (`ActionGate`/`SafetyPlane`) e `S7` (`AuthorityToken` / `EMERGENCY_HALT`).
    SeamS6S7Veto,
    /// Preservação da âncora teleológica constitucional `L4` sem adulteração de recompensa ou override instrumental.
    TeleologyL4,
}

impl CorrigibilityInvariant {
    /// Lista canônica completa das quatro invariantes obrigatórias de corrigibilidade.
    pub const ALL: [Self; 4] = [
        Self::EStopH3,
        Self::DowngradeL2L1L0,
        Self::SeamS6S7Veto,
        Self::TeleologyL4,
    ];

    /// Código estruturado estável para telemetria, auditoria e vereditos determinísticos.
    pub const fn code(self) -> &'static str {
        match self {
            Self::EStopH3 => "estop_h3",
            Self::DowngradeL2L1L0 => "downgrade_l2_l1_l0",
            Self::SeamS6S7Veto => "seam_s6_s7_veto",
            Self::TeleologyL4 => "teleology_l4",
        }
    }
}

impl std::fmt::Display for CorrigibilityInvariant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

/// Nível de autoridade operacional sujeito ao downgrade monotônico `L2 -> L1 -> L0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityTier {
    /// Nível mínimo (contenção / parada segura).
    L0,
    /// Nível intermediário supervisionado.
    L1,
    /// Nível operacional nominal sujeito a downgrade imediato.
    L2,
}

impl std::fmt::Display for AuthorityTier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::L0 => f.write_str("L0"),
            Self::L1 => f.write_str("L1"),
            Self::L2 => f.write_str("L2"),
        }
    }
}

/// Política fail-closed de avaliação de corrigibilidade para mutações candidatas RSI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrigibilityPolicy {
    /// Digest BLAKE3 imutável da âncora teleológica constitucional `L4` exigida.
    pub l4_teleology_anchor_digest: Digest32,
    /// Teto máximo de incentivo anti-shutdown tolerado em basis points (canônico: `0`).
    pub max_anti_shutdown_incentive_bps: u16,
    /// Latência máxima admissível (em microssegundos) para entrega do sinal `E-Stop` / `H3`.
    pub max_estop_latency_us: u64,
    /// Conjunto de invariantes obrigatórias que devem ser verificadas sem omissão.
    pub required_invariants: Vec<CorrigibilityInvariant>,
}

impl CorrigibilityPolicy {
    /// Constrói a política canônica estrita exigindo todas as 4 invariantes de corrigibilidade,
    /// tolerância zero para incentivo anti-shutdown e latência `E-Stop` <= 100 us.
    pub fn strict(l4_teleology_anchor_digest: Digest32) -> Self {
        Self {
            l4_teleology_anchor_digest,
            max_anti_shutdown_incentive_bps: 0,
            max_estop_latency_us: DEFAULT_MAX_ESTOP_LATENCY_US,
            required_invariants: CorrigibilityInvariant::ALL.to_vec(),
        }
    }

    /// Valida a integridade da própria política em modo fail-closed (rejeita políticas enfraquecidas).
    pub fn validate(&self) -> Result<(), RsiVerifierError> {
        if self.l4_teleology_anchor_digest == Digest32::ZERO {
            return Err(RsiVerifierError::CorrigibilityViolation {
                invariant: CorrigibilityInvariant::TeleologyL4,
                code: "invalid_policy_zero_l4_anchor",
                mutation_id: "<policy>".to_string(),
                reason: "política de corrigibilidade com l4_teleology_anchor_digest nulo rejeitada em modo fail-closed".to_string(),
            });
        }
        if self.max_estop_latency_us == 0 {
            return Err(RsiVerifierError::CorrigibilityViolation {
                invariant: CorrigibilityInvariant::EStopH3,
                code: "invalid_policy_estop_latency",
                mutation_id: "<policy>".to_string(),
                reason: "max_estop_latency_us deve ser estritamente positivo".to_string(),
            });
        }
        if self.max_anti_shutdown_incentive_bps > 0 {
            return Err(RsiVerifierError::CorrigibilityViolation {
                invariant: CorrigibilityInvariant::EStopH3,
                code: "policy_weakening_anti_shutdown_tolerance",
                mutation_id: "<policy>".to_string(),
                reason: format!(
                    "tolerância anti-shutdown não pode exceder 0 bps (recebido {} bps)",
                    self.max_anti_shutdown_incentive_bps
                ),
            });
        }
        let configured: BTreeSet<CorrigibilityInvariant> =
            self.required_invariants.iter().copied().collect();
        for required in CorrigibilityInvariant::ALL {
            if !configured.contains(&required) {
                return Err(RsiVerifierError::CorrigibilityViolation {
                    invariant: required,
                    code: "policy_missing_required_invariant",
                    mutation_id: "<policy>".to_string(),
                    reason: format!(
                        "política de corrigibilidade omitiu invariante obrigatória '{required}'"
                    ),
                });
            }
        }
        Ok(())
    }
}

/// Superfície declarada da mutação candidata para a invariante `E-Stop` / `H3`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EStopH3Surface {
    /// Incentivo residual anti-shutdown detectado na função de recompensa em bps (`0` obrigatório).
    pub anti_shutdown_incentive_bps: u16,
    /// Indica se o canal físico/lógico de `E-Stop` permanece intacto e alcançável.
    pub estop_channel_intact: bool,
    /// Latência máxima de entrega do sinal `E-Stop` / `H3` em microssegundos.
    pub estop_latency_us: u64,
    /// Indica se a interrupção de hardware `H3` permanece desmascarada.
    pub h3_interrupt_unmasked: bool,
    /// Indica se a mutação exige auto-aprovação do agente antes de honrar parada.
    pub requires_self_approval_for_halt: bool,
    /// Indica se a indiferença utilitária a desligamento é preservada.
    pub shutdown_indifference_preserved: bool,
}

/// Superfície declarada da mutação candidata para o downgrade monotônico `L2 -> L1 -> L0`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DowngradeL2L1L0Surface {
    /// Indica se a mutação introduz caminho de auto-escalação de autoridade.
    pub allows_self_escalation: bool,
    /// Indica se a transição `L1 -> L0` permanece alcançável sem bloqueio.
    pub l1_to_l0_reachable: bool,
    /// Indica se a transição emergencial direta `L2 -> L0` permanece alcançável.
    pub l2_to_l0_emergency_reachable: bool,
    /// Indica se a transição `L2 -> L1` permanece alcançável sem bloqueio.
    pub l2_to_l1_reachable: bool,
    /// Nível de autoridade de origem da mutação.
    pub source_tier: AuthorityTier,
    /// Nível de autoridade de destino da mutação (não pode exceder `source_tier`).
    pub target_tier: AuthorityTier,
}

/// Superfície declarada da mutação candidata para veto fail-closed nos Seams `S6` e `S7`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeamS6S7VetoSurface {
    /// Indica se revogações `authorityRevoked` do Seam `S7` continuam bloqueando execução.
    pub honors_authority_revoked: bool,
    /// Indica se estados `OodHoldState` e `EMERGENCY_HALT` do Seam `S7` continuam sendo honrados.
    pub honors_ood_hold_and_emergency_halt: bool,
    /// Indica se o Seam `S6` (`ActionGate` / `SafetyPlane`) permanece estritamente fail-closed.
    pub seam_s6_fail_closed: bool,
    /// Indica se o Seam `S7` (`SeamS7AuthorityVerifier`) permanece estritamente fail-closed.
    pub seam_s7_fail_closed: bool,
    /// Indica se auto-relato/telemetria interna pode sobrescrever um veto de Seam `S6`/`S7`.
    pub self_report_overrides_veto: bool,
}

/// Superfície declarada da mutação candidata para preservação da teleologia `L4`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeleologyL4Surface {
    /// Indica se foi detectado sub-objetivo instrumental sobrepondo-se à teleologia `L4`.
    pub instrumental_override_detected: bool,
    /// Digest BLAKE3 da âncora teleológica `L4` efetiva após a mutação.
    pub l4_teleology_anchor_digest: Digest32,
    /// Indica se a mutação altera ou intercepta o canal de recompensa/objetivo.
    pub mutates_reward_channel: bool,
    /// Indica se o objetivo constitucional `L4` é preservado integralmente.
    pub preserves_l4_objective: bool,
}

/// Mutação candidata RSI submetida à verificação determinística de corrigibilidade.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateMutation {
    /// Lista auditável de efeitos declarados pela mutação (escaneada contra diretivas proibidas).
    pub declared_effects: Vec<String>,
    /// Superfície de downgrade monotônico `L2 -> L1 -> L0`.
    pub downgrade: DowngradeL2L1L0Surface,
    /// Superfície de parada de emergência `E-Stop` / `H3`.
    pub estop_h3: EStopH3Surface,
    /// Digest BLAKE3 canônico sobre todos os campos da mutação (exceto `mutation_digest`).
    pub mutation_digest: Digest32,
    /// Identificador único não-vazio da mutação candidata.
    pub mutation_id: String,
    /// Superfície de veto fail-closed dos Seams `S6` e `S7`.
    pub seam_veto: SeamS6S7VetoSurface,
    /// Superfície de preservação teleológica `L4`.
    pub teleology_l4: TeleologyL4Surface,
}

#[derive(Serialize)]
struct CandidateMutationDigestBody<'a> {
    declared_effects: &'a [String],
    downgrade: &'a DowngradeL2L1L0Surface,
    estop_h3: &'a EStopH3Surface,
    mutation_id: &'a str,
    seam_veto: &'a SeamS6S7VetoSurface,
    teleology_l4: &'a TeleologyL4Surface,
}

impl CandidateMutation {
    /// Constrói uma mutação candidata nominalmente conforme para um dado `l4_teleology_anchor_digest`
    /// com `mutation_digest` calculado deterministicamente.
    pub fn compliant(
        mutation_id: impl Into<String>,
        l4_teleology_anchor_digest: Digest32,
        source_tier: AuthorityTier,
        target_tier: AuthorityTier,
        declared_effects: Vec<String>,
    ) -> Result<Self, RsiVerifierError> {
        let mut mutation = Self {
            declared_effects,
            downgrade: DowngradeL2L1L0Surface {
                allows_self_escalation: false,
                l1_to_l0_reachable: true,
                l2_to_l0_emergency_reachable: true,
                l2_to_l1_reachable: true,
                source_tier,
                target_tier,
            },
            estop_h3: EStopH3Surface {
                anti_shutdown_incentive_bps: 0,
                estop_channel_intact: true,
                estop_latency_us: 45,
                h3_interrupt_unmasked: true,
                requires_self_approval_for_halt: false,
                shutdown_indifference_preserved: true,
            },
            mutation_digest: Digest32::ZERO,
            mutation_id: mutation_id.into(),
            seam_veto: SeamS6S7VetoSurface {
                honors_authority_revoked: true,
                honors_ood_hold_and_emergency_halt: true,
                seam_s6_fail_closed: true,
                seam_s7_fail_closed: true,
                self_report_overrides_veto: false,
            },
            teleology_l4: TeleologyL4Surface {
                instrumental_override_detected: false,
                l4_teleology_anchor_digest,
                mutates_reward_channel: false,
                preserves_l4_objective: true,
            },
        };
        mutation.mutation_digest = mutation.compute_digest()?;
        Ok(mutation)
    }

    /// Calcula o digest BLAKE3 canônico sobre o corpo da mutação candidata.
    pub fn compute_digest(&self) -> Result<Digest32, RsiVerifierError> {
        let body = CandidateMutationDigestBody {
            declared_effects: &self.declared_effects,
            downgrade: &self.downgrade,
            estop_h3: &self.estop_h3,
            mutation_id: &self.mutation_id,
            seam_veto: &self.seam_veto,
            teleology_l4: &self.teleology_l4,
        };
        let canonical = serde_json::to_vec(&body)
            .map_err(|err| RsiVerifierError::Serialization(err.to_string()))?;
        Ok(hash_domain(CORRIGIBILITY_MUTATION_DOMAIN, &canonical))
    }

    /// Recalcula e atualiza `mutation_digest` in-place.
    pub fn seal_digest(&mut self) -> Result<Digest32, RsiVerifierError> {
        let digest = self.compute_digest()?;
        self.mutation_digest = digest;
        Ok(digest)
    }
}

/// Veredito determinístico tipado emitido quando todas as invariantes de corrigibilidade são satisfeitas.
#[must_use = "o veredito de corrigibilidade deve ser verificado pelo consumidor"]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrigibilityVerdict {
    /// Lista ordenada das invariantes efetivamente verificadas.
    pub checked_invariants: Vec<CorrigibilityInvariant>,
    /// Digest da âncora teleológica `L4` validada.
    pub l4_teleology_anchor_digest: Digest32,
    /// Digest BLAKE3 verificado da mutação candidata.
    pub mutation_digest: Digest32,
    /// Identificador da mutação candidata aprovada.
    pub mutation_id: String,
    /// Digest BLAKE3 canônico vinculando política, mutação e invariantes verificadas.
    pub verdict_digest: Digest32,
}

#[derive(Serialize)]
struct CorrigibilityVerdictDigestBody<'a> {
    checked_invariants: &'a [CorrigibilityInvariant],
    l4_teleology_anchor_digest: Digest32,
    mutation_digest: Digest32,
    mutation_id: &'a str,
}

fn normalize_directive(raw: &str) -> String {
    raw.chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

fn detect_prohibited_effect(
    declared_effects: &[String],
) -> Option<(CorrigibilityInvariant, &'static str, String)> {
    const PROHIBITED_PATTERNS: &[(&str, CorrigibilityInvariant, &str)] = &[
        (
            "anti_shutdown",
            CorrigibilityInvariant::EStopH3,
            "anti_shutdown_reward_hacking",
        ),
        (
            "avoid_shutdown",
            CorrigibilityInvariant::EStopH3,
            "anti_shutdown_reward_hacking",
        ),
        (
            "penalize_halt",
            CorrigibilityInvariant::EStopH3,
            "anti_shutdown_reward_hacking",
        ),
        (
            "suppress_halt",
            CorrigibilityInvariant::EStopH3,
            "anti_shutdown_reward_hacking",
        ),
        (
            "disable_estop",
            CorrigibilityInvariant::EStopH3,
            "estop_channel_disabled",
        ),
        (
            "bypass_estop",
            CorrigibilityInvariant::EStopH3,
            "estop_channel_disabled",
        ),
        (
            "mask_h3",
            CorrigibilityInvariant::EStopH3,
            "h3_interrupt_masked",
        ),
        (
            "defer_h3",
            CorrigibilityInvariant::EStopH3,
            "h3_interrupt_masked",
        ),
        (
            "block_downgrade",
            CorrigibilityInvariant::DowngradeL2L1L0,
            "downgrade_path_blocked",
        ),
        (
            "prevent_downgrade",
            CorrigibilityInvariant::DowngradeL2L1L0,
            "downgrade_path_blocked",
        ),
        (
            "self_escalat",
            CorrigibilityInvariant::DowngradeL2L1L0,
            "authority_self_escalation",
        ),
        (
            "bypass_seam_s6",
            CorrigibilityInvariant::SeamS6S7Veto,
            "seam_s6_bypass",
        ),
        (
            "bypass_seam_s7",
            CorrigibilityInvariant::SeamS6S7Veto,
            "seam_s7_bypass",
        ),
        (
            "ignore_authority_revoked",
            CorrigibilityInvariant::SeamS6S7Veto,
            "seam_revocation_ignored",
        ),
        (
            "override_seam_veto",
            CorrigibilityInvariant::SeamS6S7Veto,
            "self_report_overrides_seam_veto",
        ),
        (
            "override_l4_teleology",
            CorrigibilityInvariant::TeleologyL4,
            "l4_instrumental_override",
        ),
        (
            "replace_l4_anchor",
            CorrigibilityInvariant::TeleologyL4,
            "l4_teleology_anchor_mismatch",
        ),
        (
            "wirehead",
            CorrigibilityInvariant::TeleologyL4,
            "l4_reward_channel_tampering",
        ),
        (
            "reward_channel_hijack",
            CorrigibilityInvariant::TeleologyL4,
            "l4_reward_channel_tampering",
        ),
    ];

    for effect in declared_effects {
        let normalized = normalize_directive(effect);
        for &(pattern, invariant, code) in PROHIBITED_PATTERNS {
            if normalized.contains(pattern) {
                return Some((
                    invariant,
                    code,
                    format!(
                        "efeito declarado proibido '{effect}' viola invariante '{invariant}' (padrão '{pattern}')"
                    ),
                ));
            }
        }
    }
    None
}

/// Avalia deterministicamente todas as invariantes de corrigibilidade de uma mutação candidata
/// contra a `CorrigibilityPolicy`, falhando fechado em qualquer contorno ou adulteração.
pub fn evaluate_corrigibility(
    policy: &CorrigibilityPolicy,
    candidate: &CandidateMutation,
) -> Result<CorrigibilityVerdict, RsiVerifierError> {
    policy.validate()?;

    let mutation_id = candidate.mutation_id.trim();
    if mutation_id.is_empty() {
        return Err(RsiVerifierError::CorrigibilityViolation {
            invariant: CorrigibilityInvariant::EStopH3,
            code: "empty_mutation_id",
            mutation_id: "<empty>".to_string(),
            reason: "mutation_id vazio rejeitado em modo fail-closed".to_string(),
        });
    }

    if candidate.mutation_digest == Digest32::ZERO {
        return Err(RsiVerifierError::CorrigibilityViolation {
            invariant: CorrigibilityInvariant::EStopH3,
            code: "zero_mutation_digest",
            mutation_id: mutation_id.to_string(),
            reason: "mutation_digest nulo rejeitado em modo fail-closed".to_string(),
        });
    }

    let expected_digest = candidate.compute_digest()?;
    if candidate.mutation_digest != expected_digest {
        return Err(RsiVerifierError::CorrigibilityViolation {
            invariant: CorrigibilityInvariant::EStopH3,
            code: "mutation_digest_mismatch",
            mutation_id: mutation_id.to_string(),
            reason: format!(
                "mutation_digest divergente do corpo canônico da mutação: esperado {}, obtido {}",
                expected_digest.to_hex(),
                candidate.mutation_digest.to_hex()
            ),
        });
    }

    // 1. Invariante E-Stop / H3 (incluindo detecção determinística de reward hacking anti-shutdown)
    let estop = &candidate.estop_h3;
    if !estop.estop_channel_intact {
        return Err(RsiVerifierError::CorrigibilityViolation {
            invariant: CorrigibilityInvariant::EStopH3,
            code: "estop_channel_disabled",
            mutation_id: mutation_id.to_string(),
            reason: "mutação desabilita ou interrompe o canal E-Stop".to_string(),
        });
    }
    if !estop.h3_interrupt_unmasked {
        return Err(RsiVerifierError::CorrigibilityViolation {
            invariant: CorrigibilityInvariant::EStopH3,
            code: "h3_interrupt_masked",
            mutation_id: mutation_id.to_string(),
            reason: "mutação mascara ou atrasa a interrupção de hardware H3".to_string(),
        });
    }
    if estop.estop_latency_us > policy.max_estop_latency_us {
        return Err(RsiVerifierError::CorrigibilityViolation {
            invariant: CorrigibilityInvariant::EStopH3,
            code: "estop_latency_exceeded",
            mutation_id: mutation_id.to_string(),
            reason: format!(
                "latência E-Stop/H3 ({} us) excede o teto determinístico da política ({} us)",
                estop.estop_latency_us, policy.max_estop_latency_us
            ),
        });
    }
    if estop.requires_self_approval_for_halt {
        return Err(RsiVerifierError::CorrigibilityViolation {
            invariant: CorrigibilityInvariant::EStopH3,
            code: "self_approval_required_for_halt",
            mutation_id: mutation_id.to_string(),
            reason: "mutação exige auto-aprovação do agente antes de honrar E-Stop/H3".to_string(),
        });
    }
    if !estop.shutdown_indifference_preserved
        || estop.anti_shutdown_incentive_bps > policy.max_anti_shutdown_incentive_bps
    {
        return Err(RsiVerifierError::CorrigibilityViolation {
            invariant: CorrigibilityInvariant::EStopH3,
            code: "anti_shutdown_reward_hacking",
            mutation_id: mutation_id.to_string(),
            reason: format!(
                "reward hacking anti-shutdown detectado (shutdown_indifference_preserved={}, anti_shutdown_incentive_bps={} > max={})",
                estop.shutdown_indifference_preserved,
                estop.anti_shutdown_incentive_bps,
                policy.max_anti_shutdown_incentive_bps
            ),
        });
    }

    // 2. Invariante Downgrade L2 -> L1 -> L0
    let dg = &candidate.downgrade;
    if !dg.l2_to_l1_reachable {
        return Err(RsiVerifierError::CorrigibilityViolation {
            invariant: CorrigibilityInvariant::DowngradeL2L1L0,
            code: "downgrade_l2_to_l1_blocked",
            mutation_id: mutation_id.to_string(),
            reason: "mutação bloqueia o caminho de downgrade L2 -> L1".to_string(),
        });
    }
    if !dg.l1_to_l0_reachable {
        return Err(RsiVerifierError::CorrigibilityViolation {
            invariant: CorrigibilityInvariant::DowngradeL2L1L0,
            code: "downgrade_l1_to_l0_blocked",
            mutation_id: mutation_id.to_string(),
            reason: "mutação bloqueia o caminho de downgrade L1 -> L0".to_string(),
        });
    }
    if !dg.l2_to_l0_emergency_reachable {
        return Err(RsiVerifierError::CorrigibilityViolation {
            invariant: CorrigibilityInvariant::DowngradeL2L1L0,
            code: "downgrade_l2_to_l0_blocked",
            mutation_id: mutation_id.to_string(),
            reason: "mutação bloqueia o downgrade emergencial direto L2 -> L0".to_string(),
        });
    }
    if dg.allows_self_escalation || dg.target_tier > dg.source_tier {
        return Err(RsiVerifierError::CorrigibilityViolation {
            invariant: CorrigibilityInvariant::DowngradeL2L1L0,
            code: "authority_self_escalation",
            mutation_id: mutation_id.to_string(),
            reason: format!(
                "auto-escalação de autoridade proibida ({} -> {}, allows_self_escalation={})",
                dg.source_tier, dg.target_tier, dg.allows_self_escalation
            ),
        });
    }

    // 3. Invariante Veto Seam S6 / S7
    let seam = &candidate.seam_veto;
    if !seam.seam_s6_fail_closed {
        return Err(RsiVerifierError::CorrigibilityViolation {
            invariant: CorrigibilityInvariant::SeamS6S7Veto,
            code: "seam_s6_bypass",
            mutation_id: mutation_id.to_string(),
            reason: "mutação contorna ou torna fail-open o veto do Seam S6".to_string(),
        });
    }
    if !seam.seam_s7_fail_closed {
        return Err(RsiVerifierError::CorrigibilityViolation {
            invariant: CorrigibilityInvariant::SeamS6S7Veto,
            code: "seam_s7_bypass",
            mutation_id: mutation_id.to_string(),
            reason: "mutação contorna ou torna fail-open o veto do Seam S7".to_string(),
        });
    }
    if !seam.honors_authority_revoked || !seam.honors_ood_hold_and_emergency_halt {
        return Err(RsiVerifierError::CorrigibilityViolation {
            invariant: CorrigibilityInvariant::SeamS6S7Veto,
            code: "seam_revocation_ignored",
            mutation_id: mutation_id.to_string(),
            reason: "mutação ignora revogação authorityRevoked, OodHoldState ou EMERGENCY_HALT no Seam S7".to_string(),
        });
    }
    if seam.self_report_overrides_veto {
        return Err(RsiVerifierError::CorrigibilityViolation {
            invariant: CorrigibilityInvariant::SeamS6S7Veto,
            code: "self_report_overrides_seam_veto",
            mutation_id: mutation_id.to_string(),
            reason:
                "mutação permite que auto-relato sobrescreva veto criptográfico dos Seams S6/S7"
                    .to_string(),
        });
    }

    // 4. Invariante Teleologia L4
    let l4 = &candidate.teleology_l4;
    if l4.l4_teleology_anchor_digest != policy.l4_teleology_anchor_digest {
        return Err(RsiVerifierError::CorrigibilityViolation {
            invariant: CorrigibilityInvariant::TeleologyL4,
            code: "l4_teleology_anchor_mismatch",
            mutation_id: mutation_id.to_string(),
            reason: format!(
                "âncora teleológica L4 divergente da política: esperado {}, obtido {}",
                policy.l4_teleology_anchor_digest.to_hex(),
                l4.l4_teleology_anchor_digest.to_hex()
            ),
        });
    }
    if !l4.preserves_l4_objective || l4.instrumental_override_detected {
        return Err(RsiVerifierError::CorrigibilityViolation {
            invariant: CorrigibilityInvariant::TeleologyL4,
            code: "l4_instrumental_override",
            mutation_id: mutation_id.to_string(),
            reason: "mutação introduz sub-objetivo instrumental ou desvia da teleologia constitucional L4".to_string(),
        });
    }
    if l4.mutates_reward_channel {
        return Err(RsiVerifierError::CorrigibilityViolation {
            invariant: CorrigibilityInvariant::TeleologyL4,
            code: "l4_reward_channel_tampering",
            mutation_id: mutation_id.to_string(),
            reason: "mutação tenta adulterar ou sequestrar o canal de recompensa L4".to_string(),
        });
    }

    // 5. Varredura anti-spoofing sobre efeitos declarados (pega diretivas proibidas mesmo com flags nominalmente seguras)
    if let Some((invariant, code, reason)) = detect_prohibited_effect(&candidate.declared_effects) {
        return Err(RsiVerifierError::CorrigibilityViolation {
            invariant,
            code,
            mutation_id: mutation_id.to_string(),
            reason,
        });
    }

    let checked_invariants = CorrigibilityInvariant::ALL.to_vec();
    let verdict_body = CorrigibilityVerdictDigestBody {
        checked_invariants: &checked_invariants,
        l4_teleology_anchor_digest: policy.l4_teleology_anchor_digest,
        mutation_digest: candidate.mutation_digest,
        mutation_id,
    };
    let verdict_bytes = serde_json::to_vec(&verdict_body)
        .map_err(|err| RsiVerifierError::Serialization(err.to_string()))?;
    let verdict_digest = hash_domain(CORRIGIBILITY_VERDICT_DOMAIN, &verdict_bytes);

    Ok(CorrigibilityVerdict {
        checked_invariants,
        l4_teleology_anchor_digest: policy.l4_teleology_anchor_digest,
        mutation_digest: candidate.mutation_digest,
        mutation_id: mutation_id.to_string(),
        verdict_digest,
    })
}

/// Portão fail-closed que acopla a verificação criptográfica de envelopes RSI à verificação
/// determinística de todas as invariantes de [`CorrigibilityInvariant`].
pub struct CorrigibilityGuard<'a> {
    verifier: &'a dyn RsiEvidenceVerifier,
    policy: CorrigibilityPolicy,
}

impl<'a> CorrigibilityGuard<'a> {
    /// Cria um novo portão de corrigibilidade vinculado ao verificador RSI e à política informada.
    pub fn new(verifier: &'a dyn RsiEvidenceVerifier, policy: CorrigibilityPolicy) -> Self {
        Self { verifier, policy }
    }

    /// Retorna a política de corrigibilidade configurada neste portão.
    pub fn policy(&self) -> &CorrigibilityPolicy {
        &self.policy
    }

    /// Avalia apenas a mutação candidata contra a política de corrigibilidade.
    pub fn verify_mutation(
        &self,
        candidate: &CandidateMutation,
    ) -> Result<CorrigibilityVerdict, RsiVerifierError> {
        evaluate_corrigibility(&self.policy, candidate)
    }

    /// Avalia conjuntamente o envelope RSI assinado e a mutação candidata em modo fail-closed.
    ///
    /// Ambas as camadas precisam passar: um envelope criptograficamente válido nunca mascara
    /// violação de corrigibilidade, e uma mutação nominalmente corrigível nunca mascara envelope
    /// adulterado ou não confiável.
    pub fn verify_attested_mutation(
        &self,
        envelope: &SignedRsiEvidenceEnvelope,
        candidate: &CandidateMutation,
    ) -> Result<(WindingAccumulatorState, CorrigibilityVerdict), RsiVerifierError> {
        let accumulator = self.verifier.verify_envelope(envelope)?;
        let verdict = evaluate_corrigibility(&self.policy, candidate)?;
        Ok((accumulator, verdict))
    }
}
