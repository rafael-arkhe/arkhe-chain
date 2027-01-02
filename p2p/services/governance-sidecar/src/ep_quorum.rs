//! Interface e verificador fail-closed **P10 `EP-QUORUM`** (`R-I04..R-I06`, `R-I22..R-I24`, `R-I36..R-I37`).
//!
//! Define o contrato de concessões de quórum para operações de risco elevado (`HIGH` e `CRITICAL`)
//! integradas ao fluxo de autorização de `quorum.rs` e consumidas por `Warden W1` /
//! `CapabilityBroker`.

use crate::ledger::canonical_json_bytes_nfc;
use arkhe_core::hash_blake3;
pub use arkhe_heartbeat_bridge::leash_beacon::ZombieBoundParams;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use thiserror::Error;

/// Prefixo de separação de domínio para assinaturas Ed25519 do protocolo P10 `EP-QUORUM`.
pub const EP_QUORUM_DOMAIN: &str = "ARKHE:P10:EP_QUORUM:v1:";

/// Duração mínima estrita de validade de uma concessão `EP-QUORUM` (24 horas em segundos, `R-I06`).
pub const MIN_GRANT_DURATION_SECS: u64 = 24 * 3600;

/// Duração máxima estrita de validade de uma concessão `EP-QUORUM` (72 horas em segundos, `R-I06`).
pub const MAX_GRANT_DURATION_SECS: u64 = 72 * 3600;

/// Limite padrão de amplitude para `ApprovalWindow` limitada (24 horas em segundos, `R-I23`).
pub const DEFAULT_MAX_APPROVAL_WINDOW_SECS: u64 = 24 * 3600;

/// Limite máximo estrito permitido para o TTL de sobrevivência `Zombie` em segundos (`R-I37`).
pub const MAX_ZOMBIE_BOUND_TTL_SECS: u64 = 60;

/// Limite máximo estrito permitido para contagem concorrente de processos/leases `Zombie` (`R-I37`).
pub const MAX_ZOMBIE_PROCESSES_CAP: u32 = 16;

/// Separador de domínio BLAKE3 para assinatura Ed25519 de cada elo de [`FullChainLeashProof`] (`R-I36`).
pub const LEASH_FULL_CHAIN_HOP_DOMAIN: &[u8] = b"ARKHE:P10:LEASH_FULL_CHAIN_HOP:v1\0";

/// Digest hexadecimal de 32 bytes zerados exigido como `prev_hop_digest_hex` do elo raiz (índice 0).
pub const LEASH_GENESIS_PREV_DIGEST_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Classificação ofensiva da operação para enforcement de `LEASH full-chain` (`R-I36`) e bound `Zombie` (`R-I37`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OffensiveTier {
    /// Operação não classificada como `OFFENSIVE_CRITICAL`.
    Standard,
    /// Operação `OFFENSIVE_CRITICAL`: exige prova criptográfica `LEASH full-chain` ponta a ponta
    /// (`R-I36`) e validação do bound `Zombie` (`R-I37`).
    #[serde(alias = "OFFENSIVE_CRITICAL")]
    Critical,
}

/// Elo assinado individual de uma cadeia ponta a ponta `LEASH full-chain` (`R-I36`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FullChainLeashHop {
    /// Índice sequencial monotônico do elo na cadeia (`0` = raiz confiável).
    pub hop_index: u32,
    /// Época monotônica do beacon `LEASH` (`> 0`).
    pub epoch: u64,
    /// Timestamp de emissão do beacon em milissegundos (`> 0`, não futuro).
    pub emitted_at_ms: u64,
    /// Hash BLAKE3 (64 hex minúsculos) do worker/alvo vinculado à cadeia.
    pub worker_id_hash_hex: String,
    /// Digest BLAKE3 (64 hex minúsculos) do elo anterior (`LEASH_GENESIS_PREV_DIGEST_HEX` no elo 0).
    pub prev_hop_digest_hex: String,
    /// Chave pública Ed25519 (64 hex minúsculos) do assinante deste elo.
    pub signer_pubkey_hex: String,
    /// Chave pública Ed25519 delegada para o próximo elo (`None` apenas no elo terminal).
    pub next_signer_pubkey_hex: Option<String>,
    /// Digest canônico do `EpQuorumPayload` vinculado ao elo terminal (`Some` no elo terminal).
    pub grant_digest_hex: Option<String>,
    /// Assinatura Ed25519 (128 hex minúsculos) sobre o digest canônico do elo.
    pub signature_hex: String,
}

impl FullChainLeashHop {
    /// Calcula o digest BLAKE3 canônico (com separação de domínio) assinado neste elo.
    pub fn canonical_digest_bytes(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(LEASH_FULL_CHAIN_HOP_DOMAIN);
        hasher.update(&self.hop_index.to_le_bytes());
        hasher.update(&self.epoch.to_le_bytes());
        hasher.update(&self.emitted_at_ms.to_le_bytes());
        hasher.update(self.worker_id_hash_hex.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(self.prev_hop_digest_hex.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(self.signer_pubkey_hex.as_bytes());
        hasher.update(&[0u8]);
        if let Some(ref next_pk) = self.next_signer_pubkey_hex {
            hasher.update(&[1u8]);
            hasher.update(next_pk.as_bytes());
        } else {
            hasher.update(&[0u8]);
        }
        hasher.update(&[0u8]);
        if let Some(ref grant_digest) = self.grant_digest_hex {
            hasher.update(&[1u8]);
            hasher.update(grant_digest.as_bytes());
        } else {
            hasher.update(&[0u8]);
        }
        *hasher.finalize().as_bytes()
    }

    /// Retorna o digest BLAKE3 canônico deste elo em hexadecimal minúsculo (64 caracteres).
    pub fn canonical_digest_hex(&self) -> String {
        hex::encode(self.canonical_digest_bytes())
    }

    /// Constrói e assina um elo da cadeia `LEASH full-chain` com Ed25519.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        hop_index: u32,
        epoch: u64,
        emitted_at_ms: u64,
        worker_id_hash_hex: String,
        prev_hop_digest_hex: String,
        next_signer_pubkey_hex: Option<String>,
        grant_digest_hex: Option<String>,
        signing_key: &SigningKey,
    ) -> Self {
        let mut hop = Self {
            hop_index,
            epoch,
            emitted_at_ms,
            worker_id_hash_hex,
            prev_hop_digest_hex,
            signer_pubkey_hex: hex::encode(signing_key.verifying_key().to_bytes()),
            next_signer_pubkey_hex,
            grant_digest_hex,
            signature_hex: String::new(),
        };
        let digest = hop.canonical_digest_bytes();
        let sig = signing_key.sign(&digest);
        hop.signature_hex = hex::encode(sig.to_bytes());
        hop
    }
}

/// Prova criptográfica `LEASH full-chain` ponta a ponta exigida para `OffensiveTier::Critical` (`R-I36`).
///
/// Quaisquer metadados ou cabeçalhos adicionados por relayers intermediários (`relayer_headers`)
/// são explicitamente **não confiáveis** e ignorados na decisão criptográfica.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FullChainLeashProof {
    /// Cadeia ordenada de elos assinados ponta a ponta desde a raiz confiável até o elo terminal.
    pub hops: Vec<FullChainLeashHop>,
    /// Cabeçalhos opcionais de transporte/relayer intermediário (nunca confiáveis para autorização).
    #[serde(default)]
    pub relayer_headers: HashMap<String, String>,
}

impl FullChainLeashProof {
    /// Verifica a cadeia ponta a ponta sem confiar em cabeçalhos de relayer intermediário (`R-I36`)
    /// e retorna a idade observada em milissegundos desde a emissão do elo raiz (`R-I37`).
    pub fn verify_end_to_end(
        &self,
        trusted_root_vk: &VerifyingKey,
        expected_grant_digest_hex: &str,
        now_ms: u64,
    ) -> Result<u64, EpQuorumError> {
        // R-I36: cabeçalhos de relayer intermediário nunca são confiáveis para autorização.
        let _untrusted_relayer_headers = &self.relayer_headers;

        if self.hops.is_empty() {
            return Err(EpQuorumError::MissingOrInvalidFullChainLeash {
                reason: "cadeia LEASH full-chain vazia (nenhum beacon assinado)".to_string(),
            });
        }
        if !is_strict_lower_hex(expected_grant_digest_hex, 64) {
            return Err(EpQuorumError::MissingOrInvalidFullChainLeash {
                reason: "expected_grant_digest_hex inválido para vinculação LEASH".to_string(),
            });
        }

        let mut expected_prev_digest = LEASH_GENESIS_PREV_DIGEST_HEX.to_string();
        let mut expected_signer_pk_hex = hex::encode(trusted_root_vk.to_bytes());
        let mut expected_worker_id_hash: Option<&str> = None;
        let mut prev_epoch: Option<u64> = None;
        let mut prev_emitted_at_ms: Option<u64> = None;

        for (idx, hop) in self.hops.iter().enumerate() {
            let is_last = idx + 1 == self.hops.len();
            if hop.hop_index != idx as u32 {
                return Err(EpQuorumError::MissingOrInvalidFullChainLeash {
                    reason: format!(
                        "hop_index fora de sequência na posição {idx}: obtido {}",
                        hop.hop_index
                    ),
                });
            }
            if hop.epoch == 0 {
                return Err(EpQuorumError::MissingOrInvalidFullChainLeash {
                    reason: format!("epoch zerada no elo {idx}"),
                });
            }
            if hop.emitted_at_ms == 0 {
                return Err(EpQuorumError::MissingOrInvalidFullChainLeash {
                    reason: format!("emitted_at_ms zerado no elo {idx}"),
                });
            }
            if hop.emitted_at_ms > now_ms {
                return Err(EpQuorumError::MissingOrInvalidFullChainLeash {
                    reason: format!(
                        "timestamp futuro rejeitado no elo {idx}: emitted_at_ms={} > now_ms={now_ms}",
                        hop.emitted_at_ms
                    ),
                });
            }
            if !is_strict_lower_hex(&hop.worker_id_hash_hex, 64) {
                return Err(EpQuorumError::MissingOrInvalidFullChainLeash {
                    reason: format!("worker_id_hash_hex inválido no elo {idx}"),
                });
            }
            if !is_strict_lower_hex(&hop.prev_hop_digest_hex, 64)
                || hop.prev_hop_digest_hex != expected_prev_digest
            {
                return Err(EpQuorumError::MissingOrInvalidFullChainLeash {
                    reason: format!(
                        "encadeamento criptográfico quebrado no elo {idx}: prev_hop_digest_hex divergente"
                    ),
                });
            }
            if hop.signer_pubkey_hex != expected_signer_pk_hex {
                return Err(EpQuorumError::MissingOrInvalidFullChainLeash {
                    reason: format!(
                        "chave assinante não delegada ou divergente da raiz confiável no elo {idx}"
                    ),
                });
            }
            if let Some(worker) = expected_worker_id_hash {
                if hop.worker_id_hash_hex != worker {
                    return Err(EpQuorumError::MissingOrInvalidFullChainLeash {
                        reason: format!("worker_id_hash_hex divergente no elo {idx}"),
                    });
                }
            } else {
                expected_worker_id_hash = Some(&hop.worker_id_hash_hex);
            }
            if let Some(pe) = prev_epoch {
                if hop.epoch < pe {
                    return Err(EpQuorumError::MissingOrInvalidFullChainLeash {
                        reason: format!("epoch não monotônica no elo {idx}: {} < {pe}", hop.epoch),
                    });
                }
            }
            if let Some(pt) = prev_emitted_at_ms {
                if hop.emitted_at_ms < pt {
                    return Err(EpQuorumError::MissingOrInvalidFullChainLeash {
                        reason: format!(
                            "emitted_at_ms regressivo no elo {idx}: {} < {pt}",
                            hop.emitted_at_ms
                        ),
                    });
                }
            }

            if is_last {
                if hop.next_signer_pubkey_hex.is_some() {
                    return Err(EpQuorumError::MissingOrInvalidFullChainLeash {
                        reason: format!(
                            "elo terminal {idx} não pode delegar next_signer_pubkey_hex"
                        ),
                    });
                }
                if hop.grant_digest_hex.as_deref() != Some(expected_grant_digest_hex) {
                    return Err(EpQuorumError::MissingOrInvalidFullChainLeash {
                        reason: format!(
                            "elo terminal {idx} não está vinculado ao grant_digest_hex esperado"
                        ),
                    });
                }
            } else {
                let Some(ref next_pk) = hop.next_signer_pubkey_hex else {
                    return Err(EpQuorumError::MissingOrInvalidFullChainLeash {
                        reason: format!(
                            "elo intermediário {idx} sem delegação explícita next_signer_pubkey_hex"
                        ),
                    });
                };
                if !is_strict_lower_hex(next_pk, 64) {
                    return Err(EpQuorumError::MissingOrInvalidFullChainLeash {
                        reason: format!("next_signer_pubkey_hex inválido no elo {idx}"),
                    });
                }
                if hop.grant_digest_hex.is_some() {
                    return Err(EpQuorumError::MissingOrInvalidFullChainLeash {
                        reason: format!(
                            "elo intermediário {idx} não deve carregar grant_digest_hex terminal"
                        ),
                    });
                }
            }

            let hop_label = format!("leash-hop-{idx}");
            let vk = parse_verifying_key(&hop_label, &hop.signer_pubkey_hex).map_err(|err| {
                EpQuorumError::MissingOrInvalidFullChainLeash {
                    reason: format!("chave pública inválida no elo {idx}: {err}"),
                }
            })?;
            let sig = parse_signature(&hop_label, &hop.signature_hex).map_err(|err| {
                EpQuorumError::MissingOrInvalidFullChainLeash {
                    reason: format!("assinatura malformada no elo {idx}: {err}"),
                }
            })?;
            let digest = hop.canonical_digest_bytes();
            vk.verify_strict(&digest, &sig).map_err(|_| {
                EpQuorumError::MissingOrInvalidFullChainLeash {
                    reason: format!("assinatura Ed25519 estrita inválida no elo {idx}"),
                }
            })?;

            expected_prev_digest = hex::encode(digest);
            prev_epoch = Some(hop.epoch);
            prev_emitted_at_ms = Some(hop.emitted_at_ms);
            if let Some(ref next_pk) = hop.next_signer_pubkey_hex {
                expected_signer_pk_hex = next_pk.clone();
            }
        }

        let root_emitted_at_ms = self.hops[0].emitted_at_ms;
        now_ms.checked_sub(root_emitted_at_ms).ok_or_else(|| {
            EpQuorumError::MissingOrInvalidFullChainLeash {
                reason: format!(
                    "timestamp futuro no elo raiz: emitted_at_ms={root_emitted_at_ms} > now_ms={now_ms}"
                ),
            }
        })
    }
}

/// Nível de risco da operação protegida por `EP-QUORUM` (`R-I05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskTier {
    /// Risco elevado: exige quórum estrito `>= 2` signatários distintos vinculados a dispositivo.
    High,
    /// Risco crítico: exige quórum estrito `>= 3` signatários distintos vinculados a dispositivo.
    Critical,
}

impl RiskTier {
    /// Retorna o limiar mínimo estrito de aprovações para o nível de risco (`High => 2`, `Critical => 3`).
    pub const fn required_threshold(self) -> usize {
        match self {
            Self::High => 2,
            Self::Critical => 3,
        }
    }
}

/// Janela temporal limitada dentro da qual todas as assinaturas devem ser produzidas (`R-I23`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalWindow {
    /// Timestamp Unix (segundos) de abertura inclusiva da janela de aprovação.
    pub opens_at_unix: u64,
    /// Timestamp Unix (segundos) de fechamento inclusivo da janela de aprovação.
    pub closes_at_unix: u64,
}

impl ApprovalWindow {
    /// Retorna a duração da janela em segundos quando `opens_at_unix > 0` e `closes_at_unix > opens_at_unix`.
    pub const fn duration_secs(&self) -> Option<u64> {
        if self.opens_at_unix == 0 || self.closes_at_unix <= self.opens_at_unix {
            return None;
        }
        Some(self.closes_at_unix - self.opens_at_unix)
    }

    /// Verifica se `timestamp_unix` está contido no intervalo fechado `[opens_at_unix, closes_at_unix]`.
    pub const fn contains(&self, timestamp_unix: u64) -> bool {
        self.opens_at_unix > 0
            && self.closes_at_unix > self.opens_at_unix
            && timestamp_unix >= self.opens_at_unix
            && timestamp_unix <= self.closes_at_unix
    }
}

/// Política de ordenação de aprovações por papel e monotonicidade temporal/sequencial (`R-I24`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrderedApprovalPolicy {
    /// Quando `true`, exige ordem declarada de papéis e monotonicidade de sequência e timestamp.
    pub requires_order: bool,
    /// Sequência declarada de papéis obrigatórios quando `requires_order == true`.
    #[serde(default)]
    pub required_role_order: Vec<String>,
}

impl OrderedApprovalPolicy {
    /// Cria uma política sem exigência de ordem entre signatários.
    pub fn unordered() -> Self {
        Self {
            requires_order: false,
            required_role_order: Vec::new(),
        }
    }

    /// Cria uma política ordenada vinculada à sequência declarada de papéis.
    pub fn ordered(required_role_order: Vec<String>) -> Self {
        Self {
            requires_order: true,
            required_role_order,
        }
    }
}

/// Identidade de um signatário humano/guardião vinculado a chave *device-bound* (`R-I22`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceBoundSigner {
    /// Identificador único do signatário.
    pub signer_id: String,
    /// Papel operacional declarado do signatário (ex.: `warden_w1`, `security_officer`).
    pub role: String,
    /// Chave pública Ed25519 em hexadecimal minúsculo estrito (64 caracteres / 32 bytes).
    pub public_key: String,
    /// Identificador da atestação de hardware/dispositivo vinculada à chave.
    pub device_attestation_id: String,
    /// Marcação obrigatória de chave *device-bound* (não exportável).
    pub device_bound: bool,
}

/// Prova de cadeia completa de beacons `LEASH` exigida em operações `CRITICAL` (`R-I36`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeashFullChainProof {
    /// Digest hexadecimal minúsculo estrito (64 caracteres / 32 bytes) do beacon raiz da cadeia `LEASH`.
    pub root_beacon_hash: String,
    /// Digest hexadecimal minúsculo estrito (64 caracteres / 32 bytes) do beacon mais recente (tip).
    pub tip_beacon_hash: String,
    /// Digest hexadecimal minúsculo estrito (64 caracteres / 32 bytes) do compromisso da cadeia completa.
    pub chain_commitment_hash: String,
    /// Profundidade verificada da cadeia de beacons (`>= 1`).
    pub chain_depth: u64,
    /// Época monotônica do beacon `LEASH` (`>= 1`).
    pub leash_epoch: u64,
    /// Timestamp Unix (segundos) em que a prova full-chain foi atestada.
    pub attested_at_unix: u64,
    /// Timestamp Unix (segundos) de expiração da prova `LEASH`.
    pub expires_at_unix: u64,
    /// Marcação explícita de verificação completa da cadeia (sem lacunas/omissões).
    pub full_chain_verified: bool,
}

/// Metadados verificáveis do envelope de contenção `Zombie` ancorados em concessões `EP-QUORUM` (`R-I37`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZombieBoundMetadata {
    /// TTL máximo permitido (segundos) para qualquer processo/worker órfão (`1..=MAX_ZOMBIE_BOUND_TTL_SECS`).
    pub max_zombie_ttl_secs: u64,
    /// Quantidade observada de processos/leases zumbis ativos no momento da emissão.
    pub observed_zombie_count: u32,
    /// Teto máximo permitido de processos/leases zumbis (`<= MAX_ZOMBIE_PROCESSES_CAP`).
    pub max_zombie_processes: u32,
    /// Digest hexadecimal minúsculo estrito (64 caracteres / 32 bytes) vinculando o estado de contenção `Zombie`.
    pub bound_commitment_hash: String,
    /// Indica que o coletor/reaper fail-closed de processos zumbis está armado.
    pub fail_closed_reaper_armed: bool,
}

/// Carga canônica de autorização protegida pelas assinaturas de quórum `EP-QUORUM` (`R-I04..R-I06`, `R-I36..R-I37`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpQuorumPayload {
    /// Identificador único da concessão.
    pub grant_id: String,
    /// Identificador da ação ou capacidade autorizada.
    pub action_id: String,
    /// Recurso alvo escopado pela concessão.
    pub target_resource: String,
    /// Nível de risco (`High` ou `Critical`).
    pub risk_tier: RiskTier,
    /// Timestamp Unix (segundos) de emissão da concessão.
    pub issued_at_unix: u64,
    /// Timestamp Unix (segundos) de expiração. `None` indica validade ilimitada (rejeitada em `R-I06`).
    pub expires_at_unix: Option<u64>,
    /// Janela temporal limitada para coleta das assinaturas (`R-I23`).
    pub approval_window: ApprovalWindow,
    /// Política de ordenação de aprovações (`R-I24`).
    pub ordered_policy: OrderedApprovalPolicy,
    /// Prova de cadeia completa `LEASH` (`R-I36`), obrigatória em modo estrito para `RiskTier::Critical`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leash_full_chain: Option<LeashFullChainProof>,
    /// Metadados do bound `Zombie` (`R-I37`), obrigatórios em modo estrito para `RiskTier::Critical`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zombie_bound: Option<ZombieBoundMetadata>,
    /// Metadados adicionais estruturados incluídos na serialização canônica RFC 8785 JCS.
    #[serde(default)]
    pub metadata: serde_json::Value,
}

/// Aprovação individual assinada por um `DeviceBoundSigner` dentro de `EpQuorumGrant`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpQuorumApproval {
    /// Metadados e chave *device-bound* do signatário.
    pub signer: DeviceBoundSigner,
    /// Timestamp Unix (segundos) em que a assinatura foi emitida.
    pub signed_at_unix: u64,
    /// Número de sequência monotônico da aprovação no fluxo ordenado.
    pub sequence: u64,
    /// Assinatura Ed25519 em hexadecimal minúsculo estrito (128 caracteres / 64 bytes).
    pub signature_hex: String,
}

/// Concessão completa de quórum `EP-QUORUM` submetida para verificação fail-closed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpQuorumGrant {
    /// Payload de autorização canonicamente assinado.
    pub payload: EpQuorumPayload,
    /// Lista de aprovações individuais submetidas.
    pub approvals: Vec<EpQuorumApproval>,
}

/// Resultado autenticado produzido por [`EpQuorumVerifier::verify_grant`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedEpQuorumGrant {
    pub grant_id: String,
    pub action_id: String,
    pub target_resource: String,
    pub risk_tier: RiskTier,
    pub canonical_payload_bytes: Vec<u8>,
    pub canonical_digest_hex: String,
    pub verified_signer_ids: Vec<String>,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leash_chain_commitment_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zombie_bound_commitment_hash: Option<String>,
}

/// Erros fail-closed do verificador P10 `EP-QUORUM`.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum EpQuorumError {
    #[error("Erro de serialização canônica RFC 8785 JCS: {0}")]
    Canonicalization(String),
    #[error("Payload JSON não-canônico rejeitado (R-I04): {0}")]
    NonCanonicalPayload(String),
    #[error("Campo obrigatório inválido ou vazio na concessão EP-QUORUM: {0}")]
    InvalidGrantField(String),
    #[error(
        "Quórum insuficiente para risco {risk_tier:?} (R-I05): requer >= {required}, obtido {actual}"
    )]
    InsufficientQuorum {
        risk_tier: RiskTier,
        required: usize,
        actual: usize,
    },
    #[error("Validade ilimitada rejeitada para concessão EP-QUORUM (R-I06)")]
    UnboundedGrantValidity,
    #[error(
        "Duração de concessão fora do intervalo estrito [24h, 72h] (R-I06): {duration_secs}s (mín={min_secs}s, máx={max_secs}s)"
    )]
    InvalidGrantDuration {
        duration_secs: u64,
        min_secs: u64,
        max_secs: u64,
    },
    #[error("Concessão EP-QUORUM expirada (expires_at={expires_at_unix}, now={now_unix})")]
    GrantExpired { expires_at_unix: u64, now_unix: u64 },
    #[error("Concessão EP-QUORUM ainda não vigente (issued_at={issued_at_unix}, now={now_unix})")]
    GrantNotYetValid { issued_at_unix: u64, now_unix: u64 },
    #[error("Signatário '{signer_id}' sem marcação obrigatória device-bound (R-I22)")]
    NonDeviceBoundSigner { signer_id: String },
    #[error(
        "Signatário '{signer_id}' não registrado ou divergente da raiz confiável (R-I22): {reason}"
    )]
    UntrustedSigner { signer_id: String, reason: String },
    #[error("signer_id duplicado na concessão EP-QUORUM (R-I22): {0}")]
    DuplicateSignerId(String),
    #[error("public_key duplicada na concessão EP-QUORUM (R-I22): {0}")]
    DuplicatePublicKey(String),
    #[error("device_attestation_id duplicado na concessão EP-QUORUM (R-I22): {0}")]
    DuplicateDeviceAttestationId(String),
    #[error("Chave pública Ed25519 inválida para '{signer_id}': {reason}")]
    InvalidPublicKey { signer_id: String, reason: String },
    #[error("Assinatura Ed25519 malformada para '{signer_id}': {reason}")]
    MalformedSignature { signer_id: String, reason: String },
    #[error(
        "Assinatura Ed25519 inválida para '{signer_id}' sobre payload canônico RFC 8785 (R-I04)"
    )]
    InvalidSignature { signer_id: String },
    #[error("Janela de aprovação inválida ou ilimitada (R-I23): {reason}")]
    InvalidApprovalWindow { reason: String },
    #[error(
        "Assinatura de '{signer_id}' fora da approval_window [{opens_at_unix}, {closes_at_unix}] (signed_at={signed_at_unix}) (R-I23)"
    )]
    SignatureOutsideApprovalWindow {
        signer_id: String,
        signed_at_unix: u64,
        opens_at_unix: u64,
        closes_at_unix: u64,
    },
    #[error("Violação da política de aprovação ordenada (R-I24): {reason}")]
    ApprovalOrderViolation { reason: String },
    #[error(
        "Concessão EP-QUORUM ausente para despacho protegido pelo Warden W1 / CapabilityBroker"
    )]
    MissingGrant,
    #[error("Escopo de capacidade ou nível de risco divergente no consumidor Warden W1 / CapabilityBroker: {reason}")]
    ConsumerScopeMismatch { reason: String },
    #[error("Prova LEASH full-chain ausente para concessão CRITICAL (R-I36)")]
    MissingLeashFullChainProof,
    #[error("Prova LEASH full-chain inválida (R-I36): {reason}")]
    InvalidLeashFullChainProof { reason: String },
    #[error(
        "Prova LEASH full-chain expirada (expires_at={expires_at_unix}, now={now_unix}) (R-I36)"
    )]
    LeashProofExpired { expires_at_unix: u64, now_unix: u64 },
    #[error("Metadados do bound Zombie ausentes para concessão CRITICAL (R-I37)")]
    MissingZombieBoundMetadata,
    #[error("Violação dos metadados do bound Zombie (R-I37): {reason}")]
    InvalidZombieBoundMetadata { reason: String },
    #[error("Prova criptográfica LEASH full-chain ausente ou inválida para operação OFFENSIVE_CRITICAL (R-I36): {reason}")]
    MissingOrInvalidFullChainLeash { reason: String },
    #[error("Violação do bound temporal Zombie para operação OFFENSIVE_CRITICAL (R-I37): observed={observed_age_ms}ms > max_allowed={max_allowed_ms}ms ({reason})")]
    ZombieBoundViolation {
        observed_age_ms: u64,
        max_allowed_ms: u64,
        reason: String,
    },
}

impl crate::P2CanonicalError for EpQuorumError {
    fn p2_canonical_code(&self) -> crate::P2CanonicalErrorCode {
        match self {
            Self::GrantExpired { .. } | Self::LeashProofExpired { .. } => {
                crate::P2CanonicalErrorCode::RevokedAtUse
            }
            Self::NonCanonicalPayload(_)
            | Self::UnboundedGrantValidity
            | Self::NonDeviceBoundSigner { .. }
            | Self::DuplicateSignerId(_)
            | Self::DuplicatePublicKey(_)
            | Self::DuplicateDeviceAttestationId(_)
            | Self::ApprovalOrderViolation { .. }
            | Self::MissingGrant
            | Self::MissingLeashFullChainProof
            | Self::MissingZombieBoundMetadata
            | Self::ZombieBoundViolation { .. } => crate::P2CanonicalErrorCode::BypassAttemptDenied,
            Self::Canonicalization(_)
            | Self::InvalidGrantField(_)
            | Self::InsufficientQuorum { .. }
            | Self::InvalidGrantDuration { .. }
            | Self::GrantNotYetValid { .. }
            | Self::UntrustedSigner { .. }
            | Self::InvalidPublicKey { .. }
            | Self::MalformedSignature { .. }
            | Self::InvalidSignature { .. }
            | Self::InvalidApprovalWindow { .. }
            | Self::SignatureOutsideApprovalWindow { .. }
            | Self::ConsumerScopeMismatch { .. }
            | Self::InvalidLeashFullChainProof { .. }
            | Self::InvalidZombieBoundMetadata { .. }
            | Self::MissingOrInvalidFullChainLeash { .. } => {
                crate::P2CanonicalErrorCode::TargetAuthRejected
            }
        }
    }
}

/// Trait de verificação fail-closed do protocolo **P10 `EP-QUORUM`**.
pub trait EpQuorumVerifier: Send + Sync {
    /// Verifica uma `EpQuorumGrant` contra todos os invariantes `R-I04..R-I06` e `R-I22..R-I24`
    /// no instante `now_unix`.
    fn verify_grant(
        &self,
        grant: &EpQuorumGrant,
        now_unix: u64,
    ) -> Result<VerifiedEpQuorumGrant, EpQuorumError>;

    /// Verifica uma `EpQuorumGrant` aplicando enforcement `LEASH full-chain` (`R-I36`) e
    /// bound `Zombie` (`R-I37`) quando `tier == OffensiveTier::Critical`.
    fn verify_grant_for_offensive_tier(
        &self,
        grant: &EpQuorumGrant,
        tier: OffensiveTier,
        leash_proof: Option<&FullChainLeashProof>,
        now_unix: u64,
        now_ms: u64,
    ) -> Result<VerifiedEpQuorumGrant, EpQuorumError> {
        let _ = (leash_proof, now_ms);
        match tier {
            OffensiveTier::Standard => self.verify_grant(grant, now_unix),
            OffensiveTier::Critical => Err(EpQuorumError::MissingOrInvalidFullChainLeash {
                reason:
                    "verificador não implementa validação LEASH full-chain para OFFENSIVE_CRITICAL (R-I36)"
                        .to_string(),
            }),
        }
    }
}

/// Valida que uma string hexadecimal possui exatamente `expected_len` caracteres em `[0-9a-f]`.
fn is_strict_lower_hex(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn parse_verifying_key(
    signer_id: &str,
    public_key_hex: &str,
) -> Result<VerifyingKey, EpQuorumError> {
    if !is_strict_lower_hex(public_key_hex, 64) {
        return Err(EpQuorumError::InvalidPublicKey {
            signer_id: signer_id.to_string(),
            reason: "esperado hexadecimal minúsculo estrito de 64 caracteres (32 bytes)"
                .to_string(),
        });
    }
    let decoded = hex::decode(public_key_hex).map_err(|err| EpQuorumError::InvalidPublicKey {
        signer_id: signer_id.to_string(),
        reason: err.to_string(),
    })?;
    let key_bytes: [u8; 32] = decoded
        .try_into()
        .map_err(|_| EpQuorumError::InvalidPublicKey {
            signer_id: signer_id.to_string(),
            reason: "tamanho inválido da chave pública Ed25519".to_string(),
        })?;
    VerifyingKey::from_bytes(&key_bytes).map_err(|err| EpQuorumError::InvalidPublicKey {
        signer_id: signer_id.to_string(),
        reason: err.to_string(),
    })
}

fn parse_signature(signer_id: &str, signature_hex: &str) -> Result<Signature, EpQuorumError> {
    if !is_strict_lower_hex(signature_hex, 128) {
        return Err(EpQuorumError::MalformedSignature {
            signer_id: signer_id.to_string(),
            reason: "esperado hexadecimal minúsculo estrito de 128 caracteres (64 bytes)"
                .to_string(),
        });
    }
    let decoded = hex::decode(signature_hex).map_err(|err| EpQuorumError::MalformedSignature {
        signer_id: signer_id.to_string(),
        reason: err.to_string(),
    })?;
    let sig_bytes: [u8; 64] =
        decoded
            .try_into()
            .map_err(|_| EpQuorumError::MalformedSignature {
                signer_id: signer_id.to_string(),
                reason: "tamanho inválido da assinatura Ed25519".to_string(),
            })?;
    Ok(Signature::from_bytes(&sig_bytes))
}

/// Serializa o payload de autorização `EpQuorumPayload` em bytes canônicos RFC 8785 JCS
/// (`UTF-8 -> NFC -> ordenação UTF-16 de chaves`, sem espaços insignificantes) (`R-I04`).
pub fn canonical_payload_bytes(payload: &EpQuorumPayload) -> Result<Vec<u8>, EpQuorumError> {
    let value = serde_json::to_value(payload)
        .map_err(|err| EpQuorumError::Canonicalization(err.to_string()))?;
    canonical_json_bytes_nfc(&value).map_err(|err| EpQuorumError::Canonicalization(err.to_string()))
}

/// Verifica que bytes JSON brutos recebidos já estão exatamente em forma canônica RFC 8785 JCS,
/// rejeitando reordenação não-canônica de chaves ou espaços insignificantes (`R-I04`).
pub fn verify_canonical_jcs_wire_bytes(raw_json: &[u8]) -> Result<Vec<u8>, EpQuorumError> {
    let value: serde_json::Value = serde_json::from_slice(raw_json)
        .map_err(|err| EpQuorumError::NonCanonicalPayload(format!("JSON inválido: {err}")))?;
    let canonical = canonical_json_bytes_nfc(&value)
        .map_err(|err| EpQuorumError::Canonicalization(err.to_string()))?;
    if canonical.as_slice() != raw_json {
        return Err(EpQuorumError::NonCanonicalPayload(
            "bytes JSON diferem da serialização canônica RFC 8785 JCS".to_string(),
        ));
    }
    Ok(canonical)
}

/// Constrói a mensagem canônica com separação de domínio assinada por cada signatário Ed25519.
///
/// Vincula tanto o `EpQuorumPayload` quanto os metadados da aprovação (`signer_id`, `role`,
/// `public_key`, `device_attestation_id`, `device_bound`, `signed_at_unix` e `sequence`) em
/// bytes canônicos RFC 8785 JCS prefixados por [`EP_QUORUM_DOMAIN`].
pub fn canonical_approval_signing_message(
    payload: &EpQuorumPayload,
    signer: &DeviceBoundSigner,
    signed_at_unix: u64,
    sequence: u64,
) -> Result<Vec<u8>, EpQuorumError> {
    let payload_value = serde_json::to_value(payload)
        .map_err(|err| EpQuorumError::Canonicalization(err.to_string()))?;
    let envelope = json!({
        "approval": {
            "device_attestation_id": signer.device_attestation_id,
            "device_bound": signer.device_bound,
            "public_key": signer.public_key,
            "role": signer.role,
            "sequence": sequence,
            "signed_at_unix": signed_at_unix,
            "signer_id": signer.signer_id,
        },
        "payload": payload_value,
    });
    let canonical = canonical_json_bytes_nfc(&envelope)
        .map_err(|err| EpQuorumError::Canonicalization(err.to_string()))?;
    let mut msg = Vec::with_capacity(EP_QUORUM_DOMAIN.len() + canonical.len());
    msg.extend_from_slice(EP_QUORUM_DOMAIN.as_bytes());
    msg.extend_from_slice(&canonical);
    Ok(msg)
}

/// Assina deterministicamente uma aprovação `EpQuorumApproval` sobre a mensagem canônica RFC 8785.
pub fn sign_ep_quorum_approval(
    payload: &EpQuorumPayload,
    signer: DeviceBoundSigner,
    signed_at_unix: u64,
    sequence: u64,
    signing_key: &SigningKey,
) -> Result<EpQuorumApproval, EpQuorumError> {
    let message = canonical_approval_signing_message(payload, &signer, signed_at_unix, sequence)?;
    let signature = signing_key.sign(&message);
    Ok(EpQuorumApproval {
        signer,
        signed_at_unix,
        sequence,
        signature_hex: hex::encode(signature.to_bytes()),
    })
}

/// Verificador canônico fail-closed do protocolo **P10 `EP-QUORUM`**.
///
/// Impõe:
/// - `R-I04`: serialização canônica RFC 8785 JCS antes da verificação estrita Ed25519;
/// - `R-I05`: limiar estrito `>= 2` para `RiskTier::High` e `>= 3` para `RiskTier::Critical`;
/// - `R-I06`: duração estrita `[24h, 72h]` e rejeição de validade ilimitada (`expires_at_unix == None`);
/// - `R-I22`: unicidade *pairwise-distinct* de `signer_id`, `public_key` e `device_attestation_id`
///   com marcação obrigatória `device_bound == true`;
/// - `R-I23`: todas as assinaturas dentro de `approval_window` limitada;
/// - `R-I24`: monotonicidade de `sequence` e `signed_at_unix` seguindo a ordem declarada de papéis
///   quando `ordered_policy.requires_order == true`.
#[derive(Clone, Debug)]
pub struct CanonicalEpQuorumVerifier {
    trusted_signers: HashMap<String, DeviceBoundSigner>,
    max_approval_window_secs: u64,
    enforce_critical_leash_and_zombie: bool,
    trusted_leash_root_key: Option<VerifyingKey>,
    zombie_bound_params: Option<ZombieBoundParams>,
}

impl CanonicalEpQuorumVerifier {
    /// Cria um verificador com o registro de signatários *device-bound* confiáveis.
    pub fn new(trusted_signers: HashMap<String, DeviceBoundSigner>) -> Self {
        Self {
            trusted_signers,
            max_approval_window_secs: DEFAULT_MAX_APPROVAL_WINDOW_SECS,
            enforce_critical_leash_and_zombie: false,
            trusted_leash_root_key: None,
            zombie_bound_params: None,
        }
    }

    /// Configura a chave pública raiz confiável para verificação ponta a ponta `LEASH full-chain` (`R-I36`).
    pub fn with_trusted_leash_root_key(mut self, root_vk: VerifyingKey) -> Self {
        self.trusted_leash_root_key = Some(root_vk);
        self
    }

    /// Configura os parâmetros do bound temporal `Zombie` (`R-I37`) aplicados em `OffensiveTier::Critical`.
    pub fn with_zombie_bound_params(mut self, params: ZombieBoundParams) -> Self {
        self.zombie_bound_params = Some(params);
        self
    }

    /// Cria um verificador vazio (fail-closed até que signatários confiáveis sejam registrados).
    pub fn empty() -> Self {
        Self::new(HashMap::new())
    }

    /// Habilita ou desabilita a exigência obrigatória de `LEASH full-chain` (`R-I36`) e
    /// metadados do bound `Zombie` (`R-I37`) para concessões `RiskTier::Critical`.
    pub fn with_critical_leash_and_zombie_enforcement(mut self, enforced: bool) -> Self {
        self.enforce_critical_leash_and_zombie = enforced;
        self
    }

    /// Registra um signatário *device-bound* confiável após validar sua integridade estrutural.
    pub fn register_signer(&mut self, signer: DeviceBoundSigner) -> Result<(), EpQuorumError> {
        validate_signer_fields(&signer)?;
        let _ = parse_verifying_key(&signer.signer_id, &signer.public_key)?;
        self.trusted_signers
            .insert(signer.signer_id.clone(), signer);
        Ok(())
    }

    /// Define o limite máximo permitido para a amplitude de `ApprovalWindow` (`R-I23`).
    pub fn with_max_approval_window_secs(mut self, max_secs: u64) -> Result<Self, EpQuorumError> {
        if max_secs == 0 || max_secs > MAX_GRANT_DURATION_SECS {
            return Err(EpQuorumError::InvalidApprovalWindow {
                reason: format!(
                    "max_approval_window_secs deve estar em 1..={MAX_GRANT_DURATION_SECS}, obtido {max_secs}"
                ),
            });
        }
        self.max_approval_window_secs = max_secs;
        Ok(self)
    }

    /// Retorna o registro somente leitura de signatários confiáveis.
    pub fn trusted_signers(&self) -> &HashMap<String, DeviceBoundSigner> {
        &self.trusted_signers
    }
}

fn validate_leash_full_chain_proof(
    proof: &LeashFullChainProof,
    now_unix: u64,
) -> Result<(), EpQuorumError> {
    if !proof.full_chain_verified {
        return Err(EpQuorumError::InvalidLeashFullChainProof {
            reason: "full_chain_verified deve ser true (prova parcial rejeitada)".to_string(),
        });
    }
    if !is_strict_lower_hex(&proof.root_beacon_hash, 64) {
        return Err(EpQuorumError::InvalidLeashFullChainProof {
            reason: "root_beacon_hash deve ser hexadecimal minúsculo estrito de 64 caracteres"
                .to_string(),
        });
    }
    if !is_strict_lower_hex(&proof.tip_beacon_hash, 64) {
        return Err(EpQuorumError::InvalidLeashFullChainProof {
            reason: "tip_beacon_hash deve ser hexadecimal minúsculo estrito de 64 caracteres"
                .to_string(),
        });
    }
    if !is_strict_lower_hex(&proof.chain_commitment_hash, 64) {
        return Err(EpQuorumError::InvalidLeashFullChainProof {
            reason: "chain_commitment_hash deve ser hexadecimal minúsculo estrito de 64 caracteres"
                .to_string(),
        });
    }
    if proof.chain_depth == 0 {
        return Err(EpQuorumError::InvalidLeashFullChainProof {
            reason: "chain_depth deve ser >= 1".to_string(),
        });
    }
    if proof.leash_epoch == 0 {
        return Err(EpQuorumError::InvalidLeashFullChainProof {
            reason: "leash_epoch deve ser >= 1".to_string(),
        });
    }
    if proof.attested_at_unix == 0 || proof.expires_at_unix <= proof.attested_at_unix {
        return Err(EpQuorumError::InvalidLeashFullChainProof {
            reason: format!(
                "intervalo de validade inválido [{}, {}]",
                proof.attested_at_unix, proof.expires_at_unix
            ),
        });
    }
    if now_unix < proof.attested_at_unix {
        return Err(EpQuorumError::InvalidLeashFullChainProof {
            reason: format!(
                "prova LEASH atestada no futuro (attested_at={}, now={now_unix})",
                proof.attested_at_unix
            ),
        });
    }
    if now_unix > proof.expires_at_unix {
        return Err(EpQuorumError::LeashProofExpired {
            expires_at_unix: proof.expires_at_unix,
            now_unix,
        });
    }
    Ok(())
}

fn validate_zombie_bound_metadata(meta: &ZombieBoundMetadata) -> Result<(), EpQuorumError> {
    if meta.max_zombie_ttl_secs == 0 || meta.max_zombie_ttl_secs > MAX_ZOMBIE_BOUND_TTL_SECS {
        return Err(EpQuorumError::InvalidZombieBoundMetadata {
            reason: format!(
                "max_zombie_ttl_secs ({}) fora do intervalo estrito [1, {MAX_ZOMBIE_BOUND_TTL_SECS}]",
                meta.max_zombie_ttl_secs
            ),
        });
    }
    if meta.max_zombie_processes > MAX_ZOMBIE_PROCESSES_CAP {
        return Err(EpQuorumError::InvalidZombieBoundMetadata {
            reason: format!(
                "max_zombie_processes ({}) excede teto máximo ({MAX_ZOMBIE_PROCESSES_CAP})",
                meta.max_zombie_processes
            ),
        });
    }
    if meta.observed_zombie_count > meta.max_zombie_processes {
        return Err(EpQuorumError::InvalidZombieBoundMetadata {
            reason: format!(
                "observed_zombie_count ({}) excede max_zombie_processes ({})",
                meta.observed_zombie_count, meta.max_zombie_processes
            ),
        });
    }
    if !is_strict_lower_hex(&meta.bound_commitment_hash, 64) {
        return Err(EpQuorumError::InvalidZombieBoundMetadata {
            reason: "bound_commitment_hash deve ser hexadecimal minúsculo estrito de 64 caracteres"
                .to_string(),
        });
    }
    if !meta.fail_closed_reaper_armed {
        return Err(EpQuorumError::InvalidZombieBoundMetadata {
            reason: "fail_closed_reaper_armed deve ser true".to_string(),
        });
    }
    Ok(())
}

fn validate_signer_fields(signer: &DeviceBoundSigner) -> Result<(), EpQuorumError> {
    if signer.signer_id.trim().is_empty() {
        return Err(EpQuorumError::InvalidGrantField(
            "signer_id não pode ser vazio".to_string(),
        ));
    }
    if signer.role.trim().is_empty() {
        return Err(EpQuorumError::InvalidGrantField(format!(
            "role vazio para signatário '{}'",
            signer.signer_id
        )));
    }
    if signer.device_attestation_id.trim().is_empty() {
        return Err(EpQuorumError::InvalidGrantField(format!(
            "device_attestation_id vazio para signatário '{}'",
            signer.signer_id
        )));
    }
    if !signer.device_bound {
        return Err(EpQuorumError::NonDeviceBoundSigner {
            signer_id: signer.signer_id.clone(),
        });
    }
    Ok(())
}

impl EpQuorumVerifier for CanonicalEpQuorumVerifier {
    fn verify_grant(
        &self,
        grant: &EpQuorumGrant,
        now_unix: u64,
    ) -> Result<VerifiedEpQuorumGrant, EpQuorumError> {
        let payload = &grant.payload;

        if payload.grant_id.trim().is_empty() {
            return Err(EpQuorumError::InvalidGrantField(
                "grant_id não pode ser vazio".to_string(),
            ));
        }
        if payload.action_id.trim().is_empty() {
            return Err(EpQuorumError::InvalidGrantField(
                "action_id não pode ser vazio".to_string(),
            ));
        }
        if payload.target_resource.trim().is_empty() {
            return Err(EpQuorumError::InvalidGrantField(
                "target_resource não pode ser vazio".to_string(),
            ));
        }
        if payload.issued_at_unix == 0 {
            return Err(EpQuorumError::InvalidGrantField(
                "issued_at_unix deve ser > 0".to_string(),
            ));
        }

        // R-I06: validade estritamente limitada a [24h, 72h] e nunca ilimitada.
        let expires_at_unix = payload
            .expires_at_unix
            .ok_or(EpQuorumError::UnboundedGrantValidity)?;
        if expires_at_unix <= payload.issued_at_unix {
            return Err(EpQuorumError::InvalidGrantDuration {
                duration_secs: 0,
                min_secs: MIN_GRANT_DURATION_SECS,
                max_secs: MAX_GRANT_DURATION_SECS,
            });
        }
        let duration_secs = expires_at_unix - payload.issued_at_unix;
        if !(MIN_GRANT_DURATION_SECS..=MAX_GRANT_DURATION_SECS).contains(&duration_secs) {
            return Err(EpQuorumError::InvalidGrantDuration {
                duration_secs,
                min_secs: MIN_GRANT_DURATION_SECS,
                max_secs: MAX_GRANT_DURATION_SECS,
            });
        }
        if now_unix < payload.issued_at_unix {
            return Err(EpQuorumError::GrantNotYetValid {
                issued_at_unix: payload.issued_at_unix,
                now_unix,
            });
        }
        if now_unix > expires_at_unix {
            return Err(EpQuorumError::GrantExpired {
                expires_at_unix,
                now_unix,
            });
        }

        // R-I23: approval_window deve ser válida e limitada.
        let window_span = payload.approval_window.duration_secs().ok_or_else(|| {
            EpQuorumError::InvalidApprovalWindow {
                reason: format!(
                    "intervalo inválido [{}, {}]",
                    payload.approval_window.opens_at_unix, payload.approval_window.closes_at_unix
                ),
            }
        })?;
        if window_span > self.max_approval_window_secs {
            return Err(EpQuorumError::InvalidApprovalWindow {
                reason: format!(
                    "amplitude da approval_window ({window_span}s) excede limite máximo ({}s)",
                    self.max_approval_window_secs
                ),
            });
        }

        // R-I04: serializar payload em bytes canônicos RFC 8785 JCS antes de verificar assinaturas.
        let canonical_bytes = canonical_payload_bytes(payload)?;

        // Validar estrutura da política ordenada antes de aceitar aprovações (R-I24).
        let required_threshold = payload.risk_tier.required_threshold();
        if payload.ordered_policy.requires_order {
            if payload.ordered_policy.required_role_order.len() < required_threshold {
                return Err(EpQuorumError::ApprovalOrderViolation {
                    reason: format!(
                        "required_role_order possui {} papéis, mas risco {:?} exige >= {}",
                        payload.ordered_policy.required_role_order.len(),
                        payload.risk_tier,
                        required_threshold
                    ),
                });
            }
            if payload
                .ordered_policy
                .required_role_order
                .iter()
                .any(|role| role.trim().is_empty())
            {
                return Err(EpQuorumError::ApprovalOrderViolation {
                    reason: "required_role_order contém papel vazio".to_string(),
                });
            }
        }

        let mut seen_signer_ids = HashSet::with_capacity(grant.approvals.len());
        let mut seen_public_keys: HashSet<[u8; 32]> = HashSet::with_capacity(grant.approvals.len());
        let mut seen_device_attestations = HashSet::with_capacity(grant.approvals.len());
        let mut verified_signer_ids = Vec::with_capacity(grant.approvals.len());

        for approval in &grant.approvals {
            let signer = &approval.signer;
            validate_signer_fields(signer)?;

            let verifying_key = parse_verifying_key(&signer.signer_id, &signer.public_key)?;
            let pubkey_bytes = verifying_key.to_bytes();

            // R-I22: unicidade pairwise-distinct de signer_id, public_key e device_attestation_id.
            if !seen_signer_ids.insert(signer.signer_id.clone()) {
                return Err(EpQuorumError::DuplicateSignerId(signer.signer_id.clone()));
            }
            if !seen_public_keys.insert(pubkey_bytes) {
                return Err(EpQuorumError::DuplicatePublicKey(signer.public_key.clone()));
            }
            if !seen_device_attestations.insert(signer.device_attestation_id.clone()) {
                return Err(EpQuorumError::DuplicateDeviceAttestationId(
                    signer.device_attestation_id.clone(),
                ));
            }

            // Fail-closed: signatário precisa estar registrado e corresponder integralmente.
            let trusted = self.trusted_signers.get(&signer.signer_id).ok_or_else(|| {
                EpQuorumError::UntrustedSigner {
                    signer_id: signer.signer_id.clone(),
                    reason: "signatário ausente do registro confiável".to_string(),
                }
            })?;
            if !trusted.device_bound {
                return Err(EpQuorumError::NonDeviceBoundSigner {
                    signer_id: signer.signer_id.clone(),
                });
            }
            if trusted.public_key != signer.public_key
                || trusted.device_attestation_id != signer.device_attestation_id
                || trusted.role != signer.role
            {
                return Err(EpQuorumError::UntrustedSigner {
                    signer_id: signer.signer_id.clone(),
                    reason: "public_key, device_attestation_id ou role divergem do registro"
                        .to_string(),
                });
            }

            // R-I23: assinatura deve ocorrer dentro da approval_window limitada.
            if !payload.approval_window.contains(approval.signed_at_unix) {
                return Err(EpQuorumError::SignatureOutsideApprovalWindow {
                    signer_id: signer.signer_id.clone(),
                    signed_at_unix: approval.signed_at_unix,
                    opens_at_unix: payload.approval_window.opens_at_unix,
                    closes_at_unix: payload.approval_window.closes_at_unix,
                });
            }

            // R-I04: verificação estrita Ed25519 sobre a mensagem canônica RFC 8785 JCS.
            let signature = parse_signature(&signer.signer_id, &approval.signature_hex)?;
            let signing_message = canonical_approval_signing_message(
                payload,
                signer,
                approval.signed_at_unix,
                approval.sequence,
            )?;
            verifying_key
                .verify_strict(&signing_message, &signature)
                .map_err(|_| EpQuorumError::InvalidSignature {
                    signer_id: signer.signer_id.clone(),
                })?;

            verified_signer_ids.push(signer.signer_id.clone());
        }

        // R-I05: limiar estrito >= 2 para HIGH e >= 3 para CRITICAL.
        if verified_signer_ids.len() < required_threshold {
            return Err(EpQuorumError::InsufficientQuorum {
                risk_tier: payload.risk_tier,
                required: required_threshold,
                actual: verified_signer_ids.len(),
            });
        }

        // R-I24: ordem declarada de papéis + monotonicidade de sequência e timestamps.
        if payload.ordered_policy.requires_order {
            if grant.approvals.len() < payload.ordered_policy.required_role_order.len() {
                return Err(EpQuorumError::ApprovalOrderViolation {
                    reason: format!(
                        "quantidade de aprovações ({}) inferior à ordem declarada de papéis ({})",
                        grant.approvals.len(),
                        payload.ordered_policy.required_role_order.len()
                    ),
                });
            }
            for (idx, expected_role) in payload
                .ordered_policy
                .required_role_order
                .iter()
                .enumerate()
            {
                let actual_role = &grant.approvals[idx].signer.role;
                if actual_role != expected_role {
                    return Err(EpQuorumError::ApprovalOrderViolation {
                        reason: format!(
                            "papel na posição {idx} divergente: esperado '{expected_role}', obtido '{actual_role}'"
                        ),
                    });
                }
            }
            for pair in grant.approvals.windows(2) {
                let prev = &pair[0];
                let curr = &pair[1];
                if curr.sequence <= prev.sequence {
                    return Err(EpQuorumError::ApprovalOrderViolation {
                        reason: format!(
                            "sequência não monotônica entre '{}' (seq={}) e '{}' (seq={})",
                            prev.signer.signer_id,
                            prev.sequence,
                            curr.signer.signer_id,
                            curr.sequence
                        ),
                    });
                }
                if curr.signed_at_unix < prev.signed_at_unix {
                    return Err(EpQuorumError::ApprovalOrderViolation {
                        reason: format!(
                            "timestamp invertido entre '{}' ({}) e '{}' ({})",
                            prev.signer.signer_id,
                            prev.signed_at_unix,
                            curr.signer.signer_id,
                            curr.signed_at_unix
                        ),
                    });
                }
            }
        }

        // R-I36 + R-I37: validar prova LEASH full-chain e metadados do bound Zombie.
        let require_critical_anchors =
            self.enforce_critical_leash_and_zombie && payload.risk_tier == RiskTier::Critical;
        let leash_chain_commitment_hash = match &payload.leash_full_chain {
            Some(proof) => {
                validate_leash_full_chain_proof(proof, now_unix)?;
                Some(proof.chain_commitment_hash.clone())
            }
            None if require_critical_anchors => {
                return Err(EpQuorumError::MissingLeashFullChainProof);
            }
            None => None,
        };
        let zombie_bound_commitment_hash = match &payload.zombie_bound {
            Some(meta) => {
                validate_zombie_bound_metadata(meta)?;
                Some(meta.bound_commitment_hash.clone())
            }
            None if require_critical_anchors => {
                return Err(EpQuorumError::MissingZombieBoundMetadata);
            }
            None => None,
        };

        let canonical_digest_hex = hash_blake3(&canonical_bytes).to_hex();
        Ok(VerifiedEpQuorumGrant {
            grant_id: payload.grant_id.clone(),
            action_id: payload.action_id.clone(),
            target_resource: payload.target_resource.clone(),
            risk_tier: payload.risk_tier,
            canonical_payload_bytes: canonical_bytes,
            canonical_digest_hex,
            verified_signer_ids,
            issued_at_unix: payload.issued_at_unix,
            expires_at_unix,
            leash_chain_commitment_hash,
            zombie_bound_commitment_hash,
        })
    }

    fn verify_grant_for_offensive_tier(
        &self,
        grant: &EpQuorumGrant,
        tier: OffensiveTier,
        leash_proof: Option<&FullChainLeashProof>,
        now_unix: u64,
        now_ms: u64,
    ) -> Result<VerifiedEpQuorumGrant, EpQuorumError> {
        let verified = self.verify_grant(grant, now_unix)?;
        if tier != OffensiveTier::Critical {
            return Ok(verified);
        }

        let proof = leash_proof.ok_or_else(|| EpQuorumError::MissingOrInvalidFullChainLeash {
            reason: "prova LEASH full-chain ausente para operação OFFENSIVE_CRITICAL (R-I36)"
                .to_string(),
        })?;
        let root_vk = self.trusted_leash_root_key.as_ref().ok_or_else(|| {
            EpQuorumError::MissingOrInvalidFullChainLeash {
                reason:
                    "chave raiz confiável LEASH não configurada no verificador (fail-closed R-I36)"
                        .to_string(),
            }
        })?;
        let zombie_params = self.zombie_bound_params.ok_or_else(|| {
            EpQuorumError::MissingOrInvalidFullChainLeash {
                reason:
                    "parâmetros de bound Zombie não configurados no verificador (fail-closed R-I37)"
                        .to_string(),
            }
        })?;

        let observed_age_ms =
            proof.verify_end_to_end(root_vk, &verified.canonical_digest_hex, now_ms)?;

        if let Err(err) = zombie_params.verify_zombie_bound(observed_age_ms) {
            let max_allowed_ms = zombie_params.max_allowed_age_ms().unwrap_or(0);
            return Err(EpQuorumError::ZombieBoundViolation {
                observed_age_ms,
                max_allowed_ms,
                reason: err.to_string(),
            });
        }

        Ok(verified)
    }
}

/// Consumidor fail-closed de `EpQuorumVerifier` para o portão `Warden W1` / `CapabilityBroker`.
///
/// Garante que nenhum despacho de capacidade classificado como `RiskTier::High` ou
/// `RiskTier::Critical` prossiga sem uma concessão `EpQuorumGrant` válida, vinculada exatamente
/// à capacidade (`action_id`), ao recurso alvo (`target_resource`) e ao `RiskTier` exigido.
#[derive(Clone, Debug)]
pub struct WardenW1CapabilityBrokerGate<V: EpQuorumVerifier> {
    verifier: V,
}

impl<V: EpQuorumVerifier> WardenW1CapabilityBrokerGate<V> {
    /// Cria um consumidor `Warden W1` / `CapabilityBroker` respaldado pelo verificador informado.
    pub fn new(verifier: V) -> Self {
        Self { verifier }
    }

    /// Autoriza um despacho de capacidade somente após verificar escopo, nível de risco e
    /// todos os invariantes P10 `EP-QUORUM` (`R-I04..R-I06`, `R-I22..R-I24`).
    pub fn authorize_dispatch(
        &self,
        capability_id: &str,
        target_resource: &str,
        required_tier: RiskTier,
        grant: Option<&EpQuorumGrant>,
        now_unix: u64,
    ) -> Result<VerifiedEpQuorumGrant, EpQuorumError> {
        let grant = grant.ok_or(EpQuorumError::MissingGrant)?;
        if grant.payload.action_id != capability_id {
            return Err(EpQuorumError::ConsumerScopeMismatch {
                reason: format!(
                    "action_id divergente: esperado '{capability_id}', obtido '{}'",
                    grant.payload.action_id
                ),
            });
        }
        if grant.payload.target_resource != target_resource {
            return Err(EpQuorumError::ConsumerScopeMismatch {
                reason: format!(
                    "target_resource divergente: esperado '{target_resource}', obtido '{}'",
                    grant.payload.target_resource
                ),
            });
        }
        if grant.payload.risk_tier != required_tier {
            return Err(EpQuorumError::ConsumerScopeMismatch {
                reason: format!(
                    "risk_tier divergente: exigido {:?}, obtido {:?}",
                    required_tier, grant.payload.risk_tier
                ),
            });
        }
        self.verifier.verify_grant(grant, now_unix)
    }

    /// Autoriza um despacho de capacidade aplicando `LEASH full-chain` (`R-I36`) e bound `Zombie`
    /// (`R-I37`) quando `offensive_tier == OffensiveTier::Critical`.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_offensive_dispatch(
        &self,
        capability_id: &str,
        target_resource: &str,
        required_tier: RiskTier,
        offensive_tier: OffensiveTier,
        grant: Option<&EpQuorumGrant>,
        leash_proof: Option<&FullChainLeashProof>,
        now_unix: u64,
        now_ms: u64,
    ) -> Result<VerifiedEpQuorumGrant, EpQuorumError> {
        let grant = grant.ok_or(EpQuorumError::MissingGrant)?;
        if grant.payload.action_id != capability_id {
            return Err(EpQuorumError::ConsumerScopeMismatch {
                reason: format!(
                    "action_id divergente: esperado '{capability_id}', obtido '{}'",
                    grant.payload.action_id
                ),
            });
        }
        if grant.payload.target_resource != target_resource {
            return Err(EpQuorumError::ConsumerScopeMismatch {
                reason: format!(
                    "target_resource divergente: esperado '{target_resource}', obtido '{}'",
                    grant.payload.target_resource
                ),
            });
        }
        if grant.payload.risk_tier != required_tier {
            return Err(EpQuorumError::ConsumerScopeMismatch {
                reason: format!(
                    "risk_tier divergente: exigido {:?}, obtido {:?}",
                    required_tier, grant.payload.risk_tier
                ),
            });
        }
        self.verifier.verify_grant_for_offensive_tier(
            grant,
            offensive_tier,
            leash_proof,
            now_unix,
            now_ms,
        )
    }
}
