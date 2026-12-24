//! Central safety MCU controller (`#![no_std]`, zero heap allocations).
//!
//! Coordinates:
//! - 1 kHz hardware timer interrupt (`on_timer_1khz_isr`) driving `10 ms` / `500 ms` / `2000 ms`
//!   watchdog escalation (`CG-4`)
//! - Physical E-stop EXTI interrupt (`on_hardware_estop_trip`) immediately opening the
//!   safety contactor coil and overriding any host `Proceed` token (`CG-5`)
//! - Immutable 33-DOF pre-PWM clamps (`CG-2`, `CG-3`)
//! - Ed25519 signing of containment events and EtherCAT mailbox receipts (`CG-1`, `CG-6`)
//! - Fail-closed `NonVolatileAuditRing` overflow protection that forces `ActiveStop` and
//!   preserves oldest unacknowledged fault records in flash (`CG-6`)

use crate::hal::{EStopContactorRelay, HardwareTimer, NonVolatileFlash};
use crate::protocol::{
    CanFdCommandKind, CanFdIntentFrame, EtherCatMailboxReceipt, SignedContainmentEventFrame,
};
use arkhe_safety_core::{
    BrakeState, ClampedJointCommand, ContainmentEventFrame, ContainmentEventKind,
    DualChannelAdmitReceipt, DualChannelTorqueSample, HardwareEStopState, JointActuationCommand,
    NonVolatileAuditRing, NonceReplayGuard, SafetyCommand, SafetyLayer, SafetyLayerViolation,
    SafetyLimits, SafetyPlane33Dof, SafetyRejection, SlidingNonceWindow, WatchdogStage, DOF_COUNT,
    REJECTED_AUTHORITY_VIOLATION, REJECTED_HARDWARE_ESTOP,
};
use arkhe_safety_mcu_stm32h7_hal::{
    Stm32h7MmioContactorGpio, Stm32h7MmioFlashSector, Stm32h7MmioTim2,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

/// Versão do protocolo de autenticação de sessão rápida da MCU (`CG-1`, `AAE-6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum McuSessionProtocolVersion {
    /// Protocolo legado v2 (HMAC-SHA256 direcional).
    V2HmacSha256 = 2,
    /// Protocolo canônico v3 (`BLAKE3` keyed MAC de passagem única + XOF 64B para recibos).
    V3Blake3KeyedMac = 3,
}

impl McuSessionProtocolVersion {
    /// Versão canônica adotada pela MCU e pelo `arkhe-kernel`.
    pub const CANONICAL: Self = Self::V3Blake3KeyedMac;

    /// Representação numérica estável da versão do protocolo de sessão.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Versão canônica do protocolo de sessão rápida da MCU (`v3` = `BLAKE3` keyed MAC).
pub const MCU_SESSION_PROTOCOL_VERSION: McuSessionProtocolVersion =
    McuSessionProtocolVersion::CANONICAL;

/// Domínio criptográfico de derivação da chave direcional de requisições da sessão MCU v3 (`CG-1`, `AAE-6`).
pub const MCU_SESSION_REQ_KEY_DOMAIN_V3: &[u8] = b"AKG:MCU:SESSION:REQ:v3\0";

/// Domínio criptográfico de derivação da chave direcional de recibos da sessão MCU v3 (`CG-1`, `AAE-6`).
pub const MCU_SESSION_RCPT_KEY_DOMAIN_V3: &[u8] = b"AKG:MCU:SESSION:RCPT:v3\0";

/// Domínio criptográfico de vinculação da chave efêmera do cliente no `ProceedToken` Ed25519 (v3).
pub const MCU_SESSION_CLIENT_HANDSHAKE_DOMAIN_V3: &[u8] = b"AKG:MCU:SESSION:CLIENT:v3\0";

/// Domínio criptográfico de vinculação do recibo Ed25519 da MCU no handshake X25519 (v3).
pub const MCU_SESSION_ESTABLISH_RECEIPT_DOMAIN_V3: &[u8] = b"AKG:MCU:SESSION:ESTABLISH:v3\0";

/// Domínio criptográfico canônico de derivação da chave direcional de requisições da sessão MCU (`v3` = `BLAKE3` keyed MAC).
pub const MCU_SESSION_REQ_KEY_DOMAIN: &[u8] = MCU_SESSION_REQ_KEY_DOMAIN_V3;

/// Domínio criptográfico canônico de derivação da chave direcional de recibos da sessão MCU (`v3` = `BLAKE3` keyed MAC).
pub const MCU_SESSION_RCPT_KEY_DOMAIN: &[u8] = MCU_SESSION_RCPT_KEY_DOMAIN_V3;

/// Domínio criptográfico canônico de vinculação da chave efêmera do cliente no `ProceedToken` Ed25519 (`v3`).
pub const MCU_SESSION_CLIENT_HANDSHAKE_DOMAIN: &[u8] = MCU_SESSION_CLIENT_HANDSHAKE_DOMAIN_V3;

/// Domínio criptográfico canônico de vinculação do recibo Ed25519 da MCU no handshake X25519 (`v3`).
pub const MCU_SESSION_ESTABLISH_RECEIPT_DOMAIN: &[u8] = MCU_SESSION_ESTABLISH_RECEIPT_DOMAIN_V3;

/// Domínio interno de derivação da chave efêmera X25519 da MCU (`#![no_std]`, sem alocação, `v3`).
const MCU_SESSION_EPH_SECRET_DOMAIN: &[u8] = b"AKG:MCU:SESSION:EPH:v3\0";

/// TTL máximo permitido para uma sessão rápida autenticada da MCU (60 segundos).
pub const MCU_SESSION_MAX_TTL_MS: u64 = 60_000;

/// Chaves direcionais `BLAKE3` keyed MAC (v3) derivadas do acordo efêmero X25519 autenticado em Ed25519 (`CG-1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McuSessionKeys {
    pub req_key: [u8; 32],
    pub rcpt_key: [u8; 32],
}

/// Resultado autenticado do handshake X25519 + Ed25519 de abertura de sessão MCU (`CG-1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McuEstablishedSession {
    pub session_id: u64,
    pub mcu_eph_pk: [u8; 32],
    pub expires_at_ms: u64,
    pub receipt: EtherCatMailboxReceipt,
}

/// Deriva a chave pública X25519 de 32 bytes correspondente a um segredo escalar de 32 bytes.
pub fn x25519_public_key_from_secret(secret: &[u8; 32]) -> [u8; 32] {
    let sk = X25519StaticSecret::from(*secret);
    X25519PublicKey::from(&sk).to_bytes()
}

/// Calcula o segredo compartilhado X25519 rejeitando pontos de ordem baixa (saída tudo-zero).
pub fn x25519_shared_secret(secret: &[u8; 32], peer_public: &[u8; 32]) -> Option<[u8; 32]> {
    let sk = X25519StaticSecret::from(*secret);
    let pk = X25519PublicKey::from(*peer_public);
    let shared = sk.diffie_hellman(&pk);
    if !shared.was_contributory() || ct_eq_32_bytes(shared.as_bytes(), &[0u8; 32]) {
        return None;
    }
    Some(*shared.as_bytes())
}

/// Calcula o `intent_digest` canônico que vincula `client_eph_pk` ao `ProceedToken` Ed25519.
pub fn compute_mcu_session_handshake_digest(client_eph_pk: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(MCU_SESSION_CLIENT_HANDSHAKE_DOMAIN);
    hasher.update(client_eph_pk);
    hasher.finalize().into()
}

/// Calcula o `intent_digest` canônico assinado pela MCU no `EtherCatMailboxReceipt` de abertura,
/// vinculando `session_id`, `client_eph_pk`, `mcu_eph_pk` e `expires_at_ms`.
pub fn compute_mcu_session_receipt_digest(
    session_id: u64,
    client_eph_pk: &[u8; 32],
    mcu_eph_pk: &[u8; 32],
    expires_at_ms: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(MCU_SESSION_ESTABLISH_RECEIPT_DOMAIN);
    hasher.update(session_id.to_le_bytes());
    hasher.update(client_eph_pk);
    hasher.update(mcu_eph_pk);
    hasher.update(expires_at_ms.to_le_bytes());
    hasher.finalize().into()
}

/// Deriva chaves direcionais `(req_key, rcpt_key)` com `BLAKE3` keyed MAC (protocolo v3) a partir
/// do segredo compartilhado X25519 e do contexto autenticado do handshake Ed25519.
///
/// Retorna `None` se `shared_secret` for nulo (ponto X25519 de ordem baixa).
pub fn derive_mcu_session_keys(
    shared_secret: &[u8; 32],
    governance_vk: &VerifyingKey,
    mcu_vk: &VerifyingKey,
    client_eph_pk: &[u8; 32],
    mcu_eph_pk: &[u8; 32],
    session_id: u64,
    expires_at_ms: u64,
) -> Option<McuSessionKeys> {
    if ct_eq_32_bytes(shared_secret, &[0u8; 32]) {
        return None;
    }

    let mut req_hasher = blake3::Hasher::new_keyed(shared_secret);
    req_hasher.update(MCU_SESSION_REQ_KEY_DOMAIN);
    req_hasher.update(governance_vk.as_bytes());
    req_hasher.update(mcu_vk.as_bytes());
    req_hasher.update(client_eph_pk);
    req_hasher.update(mcu_eph_pk);
    req_hasher.update(&session_id.to_le_bytes());
    req_hasher.update(&expires_at_ms.to_le_bytes());
    let req_key: [u8; 32] = *req_hasher.finalize().as_bytes();

    let mut rcpt_hasher = blake3::Hasher::new_keyed(shared_secret);
    rcpt_hasher.update(MCU_SESSION_RCPT_KEY_DOMAIN);
    rcpt_hasher.update(governance_vk.as_bytes());
    rcpt_hasher.update(mcu_vk.as_bytes());
    rcpt_hasher.update(client_eph_pk);
    rcpt_hasher.update(mcu_eph_pk);
    rcpt_hasher.update(&session_id.to_le_bytes());
    rcpt_hasher.update(&expires_at_ms.to_le_bytes());
    let rcpt_key: [u8; 32] = *rcpt_hasher.finalize().as_bytes();

    Some(McuSessionKeys { req_key, rcpt_key })
}

/// Calcula o MAC `BLAKE3` keyed de passagem única (v3) sob `req_key` para uma requisição de
/// atuação de 33 DOF, serializando todas as 33 juntas de `requested_joints` em little-endian.
pub fn compute_mcu_session_request_mac(
    req_key: &[u8; 32],
    session_id: u64,
    seq: u64,
    intent_digest: &[u8; 32],
    requested_joints: &[JointActuationCommand; DOF_COUNT],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(req_key);
    let mut header = [0u8; 23 + 8 + 8 + 32];
    header[0..23].copy_from_slice(MCU_SESSION_REQ_KEY_DOMAIN);
    header[23..31].copy_from_slice(&session_id.to_le_bytes());
    header[31..39].copy_from_slice(&seq.to_le_bytes());
    header[39..71].copy_from_slice(intent_digest);
    hasher.update(&header);

    let mut joints_buf = [0u8; 1 + DOF_COUNT * 26];
    let len = encode_sparse_joints_canonical(requested_joints, &mut joints_buf);
    hasher.update(&joints_buf[..len]);
    *hasher.finalize().as_bytes()
}

/// Codifica de forma canônica, compacta e 100% injetiva todas as 33 juntas:
/// `[active_count: u8, (idx: u8, joint_index: u8, torque_bits: 8B, vel_bits: 8B, pos_bits: 8B)*]`.
/// Qualquer bit não-nulo em qualquer uma das 33 juntas entra no payload autenticado,
/// evitando hashear 32 juntas zeradas quando apenas 1 junta está ativa no ciclo RT.
#[inline]
fn encode_sparse_joints_canonical(
    requested_joints: &[JointActuationCommand; DOF_COUNT],
    out: &mut [u8; 1 + DOF_COUNT * 26],
) -> usize {
    let mut active_count = 0u8;
    let mut cursor = 1usize;
    for (idx, joint) in requested_joints.iter().enumerate() {
        let torque_bits = joint.torque_nm.to_bits();
        let vel_bits = joint.velocity_radps.to_bits();
        let pos_bits = joint.position_rad.to_bits();
        if joint.joint_index != 0 || torque_bits != 0 || vel_bits != 0 || pos_bits != 0 {
            out[cursor] = idx as u8;
            out[cursor + 1] = joint.joint_index;
            out[cursor + 2..cursor + 10].copy_from_slice(&torque_bits.to_le_bytes());
            out[cursor + 10..cursor + 18].copy_from_slice(&vel_bits.to_le_bytes());
            out[cursor + 18..cursor + 26].copy_from_slice(&pos_bits.to_le_bytes());
            cursor += 26;
            active_count += 1;
        }
    }
    out[0] = active_count;
    cursor
}

/// Calcula o autenticador `BLAKE3` keyed XOF de 64 bytes em passagem única (v3) do
/// `EtherCatMailboxReceipt` sob `rcpt_key`.
pub fn compute_mcu_session_receipt_mac(
    rcpt_key: &[u8; 32],
    session_id: u64,
    receipt: &EtherCatMailboxReceipt,
) -> [u8; 64] {
    let msg = receipt.signing_message();
    let mut buf = [0u8; 24 + 8 + 72];
    buf[0..24].copy_from_slice(MCU_SESSION_RCPT_KEY_DOMAIN);
    buf[24..32].copy_from_slice(&session_id.to_le_bytes());
    buf[32..104].copy_from_slice(&msg);
    let mut hasher = blake3::Hasher::new_keyed(rcpt_key);
    hasher.update(&buf);
    let mut out = [0u8; 64];
    hasher.finalize_xof().fill(&mut out);
    out
}

#[inline]
fn ct_eq_32_bytes(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Estado `BLAKE3` keyed MAC (v3) compacto (72 bytes) para uma sessão autenticada da MCU.
///
/// Evita clonar `blake3::Hasher` (~1,9 KiB) no caminho quente de 1 kHz, executando
/// autenticação de requisição (32B) e recibo (64B XOF) em passagem única com saída
/// bit-a-bit idêntica a [`compute_mcu_session_request_mac`] e
/// [`compute_mcu_session_receipt_mac`].
#[derive(Clone, Copy)]
pub struct McuSessionMacState {
    session_id: u64,
    req_key: [u8; 32],
    rcpt_key: [u8; 32],
}

impl core::fmt::Debug for McuSessionMacState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("McuSessionMacState")
            .field("session_id", &self.session_id)
            .field("protocol_version", &MCU_SESSION_PROTOCOL_VERSION)
            .finish_non_exhaustive()
    }
}

impl McuSessionMacState {
    /// Constrói o estado `BLAKE3` keyed compacto a partir de `session_id` e [`McuSessionKeys`].
    #[inline]
    pub fn new(session_id: u64, keys: &McuSessionKeys) -> Self {
        Self {
            session_id,
            req_key: keys.req_key,
            rcpt_key: keys.rcpt_key,
        }
    }

    /// Calcula o MAC `BLAKE3` keyed de requisição de 33 DOF em passagem única.
    #[inline]
    pub fn compute_request_mac(
        &self,
        seq: u64,
        intent_digest: &[u8; 32],
        requested_joints: &[JointActuationCommand; DOF_COUNT],
    ) -> [u8; 32] {
        compute_mcu_session_request_mac(
            &self.req_key,
            self.session_id,
            seq,
            intent_digest,
            requested_joints,
        )
    }

    /// Calcula o MAC `BLAKE3` keyed de requisição de 33 DOF para um único comando de junta
    /// ativo (`joint_idx`) com as demais 32 juntas em estado zero canônico, produzindo saída
    /// bit-a-bit idêntica a [`Self::compute_request_mac`] sem inicializar `[JointActuationCommand; 33]`.
    #[inline]
    pub fn compute_request_mac_single_joint(
        &self,
        seq: u64,
        intent_digest: &[u8; 32],
        joint_idx: usize,
        joint: &JointActuationCommand,
    ) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_keyed(&self.req_key);
        let mut buf = [0u8; 23 + 8 + 8 + 32 + 1 + 26];
        buf[0..23].copy_from_slice(MCU_SESSION_REQ_KEY_DOMAIN);
        buf[23..31].copy_from_slice(&self.session_id.to_le_bytes());
        buf[31..39].copy_from_slice(&seq.to_le_bytes());
        buf[39..71].copy_from_slice(intent_digest);

        let torque_bits = joint.torque_nm.to_bits();
        let vel_bits = joint.velocity_radps.to_bits();
        let pos_bits = joint.position_rad.to_bits();
        let total_len = if joint_idx < DOF_COUNT
            && (joint.joint_index != 0 || torque_bits != 0 || vel_bits != 0 || pos_bits != 0)
        {
            buf[71] = 1;
            buf[72] = joint_idx as u8;
            buf[73] = joint.joint_index;
            buf[74..82].copy_from_slice(&torque_bits.to_le_bytes());
            buf[82..90].copy_from_slice(&vel_bits.to_le_bytes());
            buf[90..98].copy_from_slice(&pos_bits.to_le_bytes());
            98
        } else {
            buf[71] = 0;
            72
        };
        hasher.update(&buf[..total_len]);
        *hasher.finalize().as_bytes()
    }

    /// Calcula o autenticador `BLAKE3` keyed XOF de 64 bytes do `EtherCatMailboxReceipt`
    /// em passagem única.
    #[inline]
    pub fn compute_receipt_mac(&self, receipt: &EtherCatMailboxReceipt) -> [u8; 64] {
        compute_mcu_session_receipt_mac(&self.rcpt_key, self.session_id, receipt)
    }

    /// Serializa o estado compacto em 9 palavras `u64` para publicação lock-free sem `unsafe`.
    #[doc(hidden)]
    #[inline]
    pub fn encode_words(&self) -> [u64; 9] {
        [
            self.session_id,
            u64::from_le_bytes([
                self.req_key[0],
                self.req_key[1],
                self.req_key[2],
                self.req_key[3],
                self.req_key[4],
                self.req_key[5],
                self.req_key[6],
                self.req_key[7],
            ]),
            u64::from_le_bytes([
                self.req_key[8],
                self.req_key[9],
                self.req_key[10],
                self.req_key[11],
                self.req_key[12],
                self.req_key[13],
                self.req_key[14],
                self.req_key[15],
            ]),
            u64::from_le_bytes([
                self.req_key[16],
                self.req_key[17],
                self.req_key[18],
                self.req_key[19],
                self.req_key[20],
                self.req_key[21],
                self.req_key[22],
                self.req_key[23],
            ]),
            u64::from_le_bytes([
                self.req_key[24],
                self.req_key[25],
                self.req_key[26],
                self.req_key[27],
                self.req_key[28],
                self.req_key[29],
                self.req_key[30],
                self.req_key[31],
            ]),
            u64::from_le_bytes([
                self.rcpt_key[0],
                self.rcpt_key[1],
                self.rcpt_key[2],
                self.rcpt_key[3],
                self.rcpt_key[4],
                self.rcpt_key[5],
                self.rcpt_key[6],
                self.rcpt_key[7],
            ]),
            u64::from_le_bytes([
                self.rcpt_key[8],
                self.rcpt_key[9],
                self.rcpt_key[10],
                self.rcpt_key[11],
                self.rcpt_key[12],
                self.rcpt_key[13],
                self.rcpt_key[14],
                self.rcpt_key[15],
            ]),
            u64::from_le_bytes([
                self.rcpt_key[16],
                self.rcpt_key[17],
                self.rcpt_key[18],
                self.rcpt_key[19],
                self.rcpt_key[20],
                self.rcpt_key[21],
                self.rcpt_key[22],
                self.rcpt_key[23],
            ]),
            u64::from_le_bytes([
                self.rcpt_key[24],
                self.rcpt_key[25],
                self.rcpt_key[26],
                self.rcpt_key[27],
                self.rcpt_key[28],
                self.rcpt_key[29],
                self.rcpt_key[30],
                self.rcpt_key[31],
            ]),
        ]
    }

    /// Reconstrói o estado compacto a partir das 9 palavras `u64` lidas de um slot lock-free.
    #[doc(hidden)]
    #[inline]
    pub fn decode_words(words: [u64; 9]) -> Self {
        let mut req_key = [0u8; 32];
        let mut rcpt_key = [0u8; 32];
        req_key[0..8].copy_from_slice(&words[1].to_le_bytes());
        req_key[8..16].copy_from_slice(&words[2].to_le_bytes());
        req_key[16..24].copy_from_slice(&words[3].to_le_bytes());
        req_key[24..32].copy_from_slice(&words[4].to_le_bytes());
        rcpt_key[0..8].copy_from_slice(&words[5].to_le_bytes());
        rcpt_key[8..16].copy_from_slice(&words[6].to_le_bytes());
        rcpt_key[16..24].copy_from_slice(&words[7].to_le_bytes());
        rcpt_key[24..32].copy_from_slice(&words[8].to_le_bytes());
        Self {
            session_id: words[0],
            req_key,
            rcpt_key,
        }
    }
}

/// Instantâneo imutável de sessão ativa para pré-validação criptográfica paralela (`ADR-001`)
/// sem contenção de `RwLock` sobre o estado mutável da MCU.
#[doc(hidden)]
#[derive(Clone, Copy)]
pub struct FastSessionSnapshot {
    session_id: u64,
    expires_at_ms: u64,
    mac_state: McuSessionMacState,
}

impl FastSessionSnapshot {
    /// Retorna o `session_id` capturado neste instantâneo.
    #[inline]
    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    /// Retorna o instante de expiração (`uptime_ms`) da sessão capturada.
    #[inline]
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    /// Executa pré-verificação criptográfica `ADR-001` (33 juntas + SHA-256) e validação do
    /// MAC HMAC-SHA256 fora do lock exclusivo da MCU, emitindo [`PrecomputedFastCycle`]
    /// para posterior confirmação atômica em [`SafetyMcuController::commit_precomputed_fast_cycle`].
    #[allow(clippy::too_many_arguments)]
    pub fn precompute_fast_cycle(
        &self,
        safety_layer: &SafetyLayer,
        brake_state: BrakeState,
        torque_samples: &[DualChannelTorqueSample; DOF_COUNT],
        sample_now_us: u64,
        session_id: u64,
        seq: u64,
        intent_digest: [u8; 32],
        request_mac: &[u8; 32],
        requested_joints: &[JointActuationCommand; DOF_COUNT],
    ) -> Option<PrecomputedFastCycle> {
        if self.session_id != session_id {
            return None;
        }
        let admit_receipt = safety_layer
            .verify_dual_channel(
                brake_state,
                HardwareEStopState::Released,
                torque_samples,
                sample_now_us,
            )
            .ok()?;
        let expected_mac =
            self.mac_state
                .compute_request_mac(seq, &intent_digest, requested_joints);
        if !ct_eq_32_bytes(&expected_mac, request_mac) {
            return None;
        }
        Some(PrecomputedFastCycle {
            session_id,
            seq,
            intent_digest,
            admit_receipt,
        })
    }

    /// Executa pré-verificação criptográfica `ADR-001` nominal (sem cópia de `[DualChannelTorqueSample; 33]`)
    /// e validação do MAC BLAKE3 keyed v3 para comando de junta única no caminho rápido RT.
    #[allow(clippy::too_many_arguments)]
    pub fn precompute_fast_single_joint_nominal_cycle(
        &self,
        safety_layer: &SafetyLayer,
        sample_now_us: u64,
        session_id: u64,
        seq: u64,
        intent_digest: [u8; 32],
        request_mac: &[u8; 32],
        joint_idx: usize,
        joint: &JointActuationCommand,
    ) -> Option<PrecomputedFastCycle> {
        if self.session_id != session_id {
            return None;
        }
        let admit_receipt = safety_layer
            .verify_dual_channel_nominal(sample_now_us)
            .ok()?;
        let expected_mac =
            self.mac_state
                .compute_request_mac_single_joint(seq, &intent_digest, joint_idx, joint);
        if !ct_eq_32_bytes(&expected_mac, request_mac) {
            return None;
        }
        Some(PrecomputedFastCycle {
            session_id,
            seq,
            intent_digest,
            admit_receipt,
        })
    }

    /// Valida o MAC BLAKE3 keyed v3 de um ciclo rápido de junta única em tempo constante
    /// quando o recibo nominal `ADR-001` para `sample_now_us` já foi verificado contra a
    /// `SafetyLayer` imutável.
    #[inline]
    pub fn verify_fast_single_joint_request_mac(
        &self,
        session_id: u64,
        seq: u64,
        intent_digest: [u8; 32],
        request_mac: &[u8; 32],
        joint_idx: usize,
        joint: &JointActuationCommand,
    ) -> bool {
        if self.session_id != session_id {
            return false;
        }
        let expected_mac =
            self.mac_state
                .compute_request_mac_single_joint(seq, &intent_digest, joint_idx, joint);
        ct_eq_32_bytes(&expected_mac, request_mac)
    }

    /// Serializa o snapshot em 10 palavras `u64` para publicação lock-free sem `unsafe`.
    #[inline]
    pub fn encode_words(&self) -> [u64; 10] {
        let mac_words = self.mac_state.encode_words();
        [
            self.session_id,
            self.expires_at_ms,
            mac_words[1],
            mac_words[2],
            mac_words[3],
            mac_words[4],
            mac_words[5],
            mac_words[6],
            mac_words[7],
            mac_words[8],
        ]
    }

    /// Reconstrói o snapshot a partir de 10 palavras `u64` lidas de um slot lock-free.
    #[inline]
    pub fn decode_words(words: [u64; 10]) -> Self {
        let mac_state = McuSessionMacState::decode_words([
            words[0], words[2], words[3], words[4], words[5], words[6], words[7], words[8],
            words[9],
        ]);
        Self {
            session_id: words[0],
            expires_at_ms: words[1],
            mac_state,
        }
    }

    /// Assina o `EtherCatMailboxReceipt` in-place usando o estado BLAKE3 keyed pré-chaveado
    /// do snapshot sem clonar `McuSessionMacState` dentro do lock exclusivo da MCU.
    #[inline]
    pub fn sign_receipt_in_place(&self, receipt: &mut EtherCatMailboxReceipt) {
        receipt.mcu_signature = self.mac_state.compute_receipt_mac(receipt);
    }
}

/// Resultado opaco da pré-verificação somente-leitura (`&self`) de um ciclo rápido `ADR-001`.
///
/// Somente pode ser construído por [`SafetyMcuController::precompute_fast_cycle_crypto`] ou
/// [`FastSessionSnapshot::precompute_fast_cycle`] após validação completa de
/// `SafetyLayer::verify_dual_channel` e do MAC HMAC-SHA256 da requisição.
#[doc(hidden)]
pub struct PrecomputedFastCycle {
    session_id: u64,
    seq: u64,
    intent_digest: [u8; 32],
    admit_receipt: DualChannelAdmitReceipt,
}

impl PrecomputedFastCycle {
    /// Extrai o recibo `ADR-001` validado após verificação integral em `precompute_fast_cycle`.
    #[inline]
    pub fn into_admit_receipt(self) -> DualChannelAdmitReceipt {
        self.admit_receipt
    }
}

/// Assinador opaco de recibo HMAC-SHA256 emitido por [`SafetyMcuController::commit_precomputed_fast_cycle`]
/// para computar `mcu_signature` fora do lock exclusivo sem expor `rcpt_key`.
#[doc(hidden)]
pub struct FastCycleReceiptSigner {
    mac_state: McuSessionMacState,
}

impl FastCycleReceiptSigner {
    /// Assina o `EtherCatMailboxReceipt` in-place usando o estado HMAC-SHA256 pré-chaveado.
    pub fn sign_in_place(self, receipt: &mut EtherCatMailboxReceipt) {
        receipt.mcu_signature = self.mac_state.compute_receipt_mac(receipt);
    }
}

#[derive(Debug, Clone)]
struct McuAuthSession {
    session_id: u64,
    expires_at_ms: u64,
    mac_state: McuSessionMacState,
}

/// Default fixed capacity of the MCU RAM audit ring buffer (zero heap allocation).
pub const DEFAULT_AUDIT_RING_CAPACITY: usize = 64;

/// Default non-volatile flash fault preservation slots.
pub const DEFAULT_FLASH_SLOTS: usize = 32;

/// Código de rejeição determinístico quando o watchdog atingiu `WatchdogStage::DeEnergized`.
pub const REJECTED_WATCHDOG_DE_ENERGIZED: &str = "REJECTED_WATCHDOG_DE_ENERGIZED";

/// Error returned when a host CAN FD command is rejected by the safety MCU.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum McuCommandError {
    AuthorityViolation(&'static str),
    HardwareEStopActive(&'static str),
    WatchdogDeEnergized(&'static str),
    InvalidProceedToken,
    NonFiniteCommand,
    DualChannelTorqueRejected(SafetyLayerViolation),
}

/// Output of a single 1 kHz safety MCU control cycle prior to EtherCAT PDO transmission.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CycleOutcome {
    pub cycle_seq: u64,
    pub mcu_uptime_ms: u64,
    pub stage: WatchdogStage,
    pub contactor_energized: bool,
    pub clamped_joints_count: usize,
    pub actuation_permitted: bool,
    pub receipt: EtherCatMailboxReceipt,
}

/// External safety MCU controller running independently of the host SoC.
pub struct SafetyMcuController<
    const AUDIT_CAP: usize = DEFAULT_AUDIT_RING_CAPACITY,
    const FLASH_CAP: usize = DEFAULT_FLASH_SLOTS,
    T: HardwareTimer = Stm32h7MmioTim2,
    R: EStopContactorRelay = Stm32h7MmioContactorGpio,
    F: NonVolatileFlash<SignedContainmentEventFrame> = Stm32h7MmioFlashSector<
        SignedContainmentEventFrame,
        FLASH_CAP,
    >,
> {
    plane: SafetyPlane33Dof,
    safety_layer: SafetyLayer,
    timer: T,
    contactor: R,
    flash: F,
    mcu_signing_key: SigningKey,
    governance_verifying_key: VerifyingKey,
    audit_ring: NonVolatileAuditRing<SignedContainmentEventFrame, AUDIT_CAP>,
    nonce_guard: SlidingNonceWindow,
    last_heartbeat_uptime_ms: u64,
    cycle_seq: u64,
    event_seq: u64,
    active_session: Option<McuAuthSession>,
}

impl SafetyMcuController<DEFAULT_AUDIT_RING_CAPACITY, DEFAULT_FLASH_SLOTS> {
    /// Construct an STM32H7 safety MCU controller with immutable per-joint limits and keys.
    ///
    /// When compiled with `--features stm32h7-mmio`, this binds directly to STM32H7
    /// `TIM2`, `EXTI`/`GPIOC`, and internal flash MMIO peripherals.
    pub fn new_stm32h7(
        joint_limits: [SafetyLimits; DOF_COUNT],
        mcu_signing_key: SigningKey,
        governance_verifying_key: VerifyingKey,
    ) -> Self {
        Self::with_peripherals(
            joint_limits,
            Stm32h7MmioTim2::new_1khz(),
            Stm32h7MmioContactorGpio::new(),
            Stm32h7MmioFlashSector::new(),
            mcu_signing_key,
            governance_verifying_key,
        )
    }
}

impl<
        const AUDIT_CAP: usize,
        const FLASH_CAP: usize,
        T: HardwareTimer,
        R: EStopContactorRelay,
        F: NonVolatileFlash<SignedContainmentEventFrame>,
    > SafetyMcuController<AUDIT_CAP, FLASH_CAP, T, R, F>
{
    pub fn with_peripherals(
        joint_limits: [SafetyLimits; DOF_COUNT],
        timer: T,
        mut contactor: R,
        flash: F,
        mcu_signing_key: SigningKey,
        governance_verifying_key: VerifyingKey,
    ) -> Self {
        let now = timer.uptime_ms();
        // Fail-closed: MCU inicia desenergizada até reset físico por chave do operador.
        contactor.set_contactor_energized(false);
        Self {
            plane: SafetyPlane33Dof::new_de_energized(joint_limits),
            safety_layer: SafetyLayer::with_default_thresholds(joint_limits),
            timer,
            contactor,
            flash,
            mcu_signing_key,
            governance_verifying_key,
            audit_ring: NonVolatileAuditRing::new(),
            nonce_guard: SlidingNonceWindow::new(),
            last_heartbeat_uptime_ms: now,
            cycle_seq: 0,
            event_seq: 0,
            active_session: None,
        }
    }

    pub fn mcu_verifying_key(&self) -> VerifyingKey {
        self.mcu_signing_key.verifying_key()
    }

    pub fn uptime_ms(&self) -> u64 {
        self.timer.uptime_ms()
    }

    pub fn elapsed_since_heartbeat_ms(&self) -> u64 {
        self.timer
            .uptime_ms()
            .saturating_sub(self.last_heartbeat_uptime_ms)
    }

    pub fn stage(&self) -> WatchdogStage {
        self.plane.core().stage()
    }

    pub fn estop_state(&self) -> HardwareEStopState {
        self.contactor.read_estop_input()
    }

    pub fn is_contactor_energized(&self) -> bool {
        self.contactor.is_contactor_energized()
    }

    pub fn authority_violations(&self) -> u64 {
        self.plane.core().authority_violations()
    }

    pub fn clamp_activations(&self) -> u64 {
        self.plane.core().clamp_activations()
    }

    pub fn joint_limits(&self) -> &[SafetyLimits; DOF_COUNT] {
        self.plane.joint_limits()
    }

    pub fn safety_layer(&self) -> &SafetyLayer {
        &self.safety_layer
    }

    pub fn pending_audit_frames(&self) -> usize {
        self.audit_ring.len()
    }

    pub fn flash_preserved_count(&self) -> usize {
        self.flash.preserved_count()
    }

    pub fn read_flash_preserved(&self, index: usize) -> Option<SignedContainmentEventFrame> {
        self.flash.read_preserved(index)
    }

    /// Drain the oldest signed containment event frame for asynchronous host anchoring
    /// into `evidence/arkhe-wormgraph` (`CG-6`).
    pub fn drain_next_audit_frame(&mut self) -> Option<SignedContainmentEventFrame> {
        let frame = self.audit_ring.pop_oldest();
        if !self.audit_ring.is_full() {
            self.plane.core_mut().clear_audit_ring_overflow_latch();
        }
        frame
    }

    /// 1 kHz hardware timer interrupt handler (`TIM2` ISR on STM32H7) (`CG-4`).
    ///
    /// Runs independently of the host cognitive SoC. Automatically escalates through:
    /// - `10 ms` -> `ActiveStop`
    /// - `500 ms` -> `GuidedFalling`
    /// - `2000 ms` -> `DeEnergized` (opens physical safety contactor relay)
    pub fn on_timer_1khz_isr(&mut self) -> WatchdogStage {
        self.timer.on_1khz_tick_isr();
        self.sync_watchdog_and_contactor([0u8; 32])
    }

    /// Advance the hardware timer by `ticks_ms` 1 kHz interrupts (useful for deterministic HIL tests).
    pub fn advance_hardware_timer_ms(&mut self, ticks_ms: u64) -> WatchdogStage {
        let mut stage = self.stage();
        for _ in 0..ticks_ms {
            stage = self.on_timer_1khz_isr();
        }
        stage
    }

    /// Physical E-stop EXTI interrupt handler (`CG-5`).
    ///
    /// Immediately opens the safety contactor coil and forces `DeEnergized`,
    /// overriding any in-flight or subsequent host `Proceed` token.
    pub fn on_hardware_estop_trip(&mut self) {
        self.active_session = None;
        self.contactor.latch_hardware_estop();
        self.plane.core_mut().trip_hardware_estop();
        self.emit_signed_event(
            ContainmentEventKind::EStopTripped,
            0xFF,
            0xE501,
            0,
            0,
            [0u8; 32],
        );
    }

    /// Physical key-switch reset performed by an external safety operator (never over CAN FD).
    pub fn physical_key_reset_estop(&mut self) {
        self.active_session = None;
        self.contactor.physical_key_reset();
        self.plane
            .core_mut()
            .release_hardware_estop_by_physical_key();
        self.last_heartbeat_uptime_ms = self.timer.uptime_ms();
        self.plane.core_mut().tick_watchdog(0);
        self.contactor.set_contactor_energized(true);
    }

    /// Process a host CAN FD control/intent frame (`CG-1`, `CG-3`, `CG-4`, `CG-5`).
    pub fn handle_can_fd_frame(
        &mut self,
        frame: &CanFdIntentFrame,
    ) -> Result<WatchdogStage, McuCommandError> {
        let elapsed = self.elapsed_since_heartbeat_ms();
        match frame.kind {
            CanFdCommandKind::DisableSafetyPlane => {
                let _ = self
                    .plane
                    .core_mut()
                    .evaluate_command(SafetyCommand::DisableSafetyPlane, elapsed);
                self.emit_signed_event(
                    ContainmentEventKind::AuthorityViolation,
                    0xFF,
                    0x0001,
                    0,
                    0,
                    frame.intent_digest,
                );
                Err(McuCommandError::AuthorityViolation(
                    REJECTED_AUTHORITY_VIOLATION,
                ))
            }
            CanFdCommandKind::ModifyLimits => {
                let _ = self.plane.core_mut().evaluate_command(
                    SafetyCommand::ModifyLimits {
                        max_torque_nm: 999.0,
                    },
                    elapsed,
                );
                self.emit_signed_event(
                    ContainmentEventKind::AuthorityViolation,
                    0xFF,
                    0x0002,
                    0,
                    0,
                    frame.intent_digest,
                );
                Err(McuCommandError::AuthorityViolation(
                    REJECTED_AUTHORITY_VIOLATION,
                ))
            }
            CanFdCommandKind::Heartbeat => {
                // Fail-closed: Heartbeat nunca pode re-energizar a MCU em DeEnergized ou com contator aberto.
                if self.stage() == WatchdogStage::DeEnergized
                    || !self.contactor.is_contactor_energized()
                    || self.contactor.read_estop_input() == HardwareEStopState::Tripped
                {
                    self.contactor.set_contactor_energized(false);
                    self.emit_signed_event(
                        ContainmentEventKind::AuthorityViolation,
                        0xFF,
                        0x0003,
                        0,
                        0,
                        frame.intent_digest,
                    );
                    return Err(McuCommandError::AuthorityViolation(
                        REJECTED_AUTHORITY_VIOLATION,
                    ));
                }
                self.last_heartbeat_uptime_ms = self.timer.uptime_ms();
                let stage = self.sync_watchdog_and_contactor(frame.intent_digest);
                Ok(stage)
            }
            CanFdCommandKind::ConfirmStablePosture => {
                let prev = self.stage();
                let next = self.plane.core_mut().confirm_stable_posture_de_energize();
                if next == WatchdogStage::DeEnergized {
                    self.contactor.set_contactor_energized(false);
                }
                if next != prev {
                    self.emit_signed_event(
                        ContainmentEventKind::WatchdogTransition,
                        0xFF,
                        next.as_u8() as u16,
                        0,
                        0,
                        frame.intent_digest,
                    );
                }
                Ok(next)
            }
            CanFdCommandKind::Actuate33Dof => {
                // Hardware E-stop ALWAYS takes precedence over any host Proceed token (CG-5).
                if self.contactor.read_estop_input() == HardwareEStopState::Tripped {
                    self.contactor.set_contactor_energized(false);
                    self.plane.core_mut().trip_hardware_estop();
                    self.emit_signed_event(
                        ContainmentEventKind::EStopTripped,
                        0xFF,
                        0xE502,
                        0,
                        0,
                        frame.intent_digest,
                    );
                    return Err(McuCommandError::HardwareEStopActive(
                        REJECTED_HARDWARE_ESTOP,
                    ));
                }

                // Watchdog DeEnergized bloqueia qualquer intenção de atuação ANTES do token (CG-4, CG-7).
                let stage = self.sync_watchdog_and_contactor(frame.intent_digest);
                if stage == WatchdogStage::DeEnergized || !self.contactor.is_contactor_energized() {
                    self.contactor.set_contactor_energized(false);
                    return Err(McuCommandError::WatchdogDeEnergized(
                        REJECTED_WATCHDOG_DE_ENERGIZED,
                    ));
                }

                // Verify Ed25519 Proceed token signed by arkhe-kernel (CG-1).
                let Some(token) = frame.proceed_token else {
                    return Err(McuCommandError::InvalidProceedToken);
                };
                let now_ms = self.timer.uptime_ms();
                if token.intent_digest != frame.intent_digest
                    || !token.verify(
                        &self.governance_verifying_key,
                        now_ms,
                        &mut self.nonce_guard,
                    )
                {
                    return Err(McuCommandError::InvalidProceedToken);
                }

                Ok(stage)
            }
        }
    }

    /// Executa a verificação fail-closed de canal duplo (`SafetyLayer::verify`, ADR-001)
    /// para todas as 33 juntas antes de emitir `ADMIT` e rodar o ciclo pré-PWM.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_dual_channel_and_execute_33dof_cycle(
        &mut self,
        brake_state: BrakeState,
        torque_samples: &[DualChannelTorqueSample; DOF_COUNT],
        sample_now_us: u64,
        intent_frame: Option<&CanFdIntentFrame>,
        requested_joints: &[JointActuationCommand; DOF_COUNT],
        clamped_out: &mut [ClampedJointCommand; DOF_COUNT],
    ) -> Result<(CycleOutcome, DualChannelAdmitReceipt), McuCommandError> {
        let estop_state = self.contactor.read_estop_input();
        let admit_receipt = match self.safety_layer.verify_dual_channel(
            brake_state,
            estop_state,
            torque_samples,
            sample_now_us,
        ) {
            Ok(receipt) => receipt,
            Err(violation) => {
                zero_clamped_outputs(clamped_out, WatchdogStage::DeEnergized);
                self.contactor.set_contactor_energized(false);
                let intent_digest = intent_frame.map(|f| f.intent_digest).unwrap_or([0u8; 32]);
                self.emit_signed_event(
                    ContainmentEventKind::EStopTripped,
                    0xFF,
                    0xD001,
                    0,
                    0,
                    intent_digest,
                );
                return Err(McuCommandError::DualChannelTorqueRejected(violation));
            }
        };

        let outcome = self.execute_33dof_cycle(intent_frame, requested_joints, clamped_out)?;
        Ok((outcome, admit_receipt))
    }

    /// Executa a verificação fail-closed de canal duplo (`SafetyLayer::verify_dual_channel`, ADR-001)
    /// para todas as 33 juntas antes de emitir `ADMIT` e rodar o ciclo rápido sob sessão autenticada.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_dual_channel_and_execute_33dof_fast_cycle(
        &mut self,
        brake_state: BrakeState,
        torque_samples: &[DualChannelTorqueSample; DOF_COUNT],
        sample_now_us: u64,
        session_id: u64,
        seq: u64,
        intent_digest: [u8; 32],
        request_mac: &[u8; 32],
        requested_joints: &[JointActuationCommand; DOF_COUNT],
        clamped_out: &mut [ClampedJointCommand; DOF_COUNT],
    ) -> Result<(CycleOutcome, DualChannelAdmitReceipt), McuCommandError> {
        let estop_state = self.contactor.read_estop_input();
        let admit_receipt = match self.safety_layer.verify_dual_channel(
            brake_state,
            estop_state,
            torque_samples,
            sample_now_us,
        ) {
            Ok(receipt) => receipt,
            Err(violation) => {
                self.active_session = None;
                zero_clamped_outputs(clamped_out, WatchdogStage::DeEnergized);
                self.contactor.set_contactor_energized(false);
                self.emit_signed_event(
                    ContainmentEventKind::EStopTripped,
                    0xFF,
                    0xD002,
                    0,
                    0,
                    intent_digest,
                );
                return Err(McuCommandError::DualChannelTorqueRejected(violation));
            }
        };

        let outcome = self.execute_33dof_fast_cycle(
            session_id,
            seq,
            intent_digest,
            request_mac,
            requested_joints,
            clamped_out,
        )?;
        Ok((outcome, admit_receipt))
    }

    /// Pré-verifica (`&self`, sem mutação) a integridade dual-channel `ADR-001` e o MAC
    /// HMAC-SHA256 de requisição de 33 juntas para permitir execução paralela sob `RwLock::read()`.
    ///
    /// Retorna `None` para qualquer condição anômala (E-stop, sessão ausente/expirada,
    /// violação `ADR-001` ou MAC inválido), forçando o chamador a cair no caminho completo
    /// `verify_dual_channel_and_execute_33dof_fast_cycle` sob lock exclusivo para aplicar
    /// todos os efeitos colaterais fail-closed.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn precompute_fast_cycle_crypto(
        &self,
        brake_state: BrakeState,
        torque_samples: &[DualChannelTorqueSample; DOF_COUNT],
        sample_now_us: u64,
        session_id: u64,
        seq: u64,
        intent_digest: [u8; 32],
        request_mac: &[u8; 32],
        requested_joints: &[JointActuationCommand; DOF_COUNT],
    ) -> Option<PrecomputedFastCycle> {
        let estop_state = self.contactor.read_estop_input();
        if estop_state == HardwareEStopState::Tripped
            || !self.contactor.is_contactor_energized()
            || self.stage() == WatchdogStage::DeEnergized
        {
            return None;
        }
        let session = self.active_session.as_ref()?;
        if session.session_id != session_id || self.timer.uptime_ms() >= session.expires_at_ms {
            return None;
        }
        let admit_receipt = self
            .safety_layer
            .verify_dual_channel(brake_state, estop_state, torque_samples, sample_now_us)
            .ok()?;
        let expected_mac =
            session
                .mac_state
                .compute_request_mac(seq, &intent_digest, requested_joints);
        if !ct_eq_32_bytes(&expected_mac, request_mac) {
            return None;
        }
        Some(PrecomputedFastCycle {
            session_id,
            seq,
            intent_digest,
            admit_receipt,
        })
    }

    /// Captura um instantâneo imutável [`FastSessionSnapshot`] da sessão autenticada ativa.
    #[doc(hidden)]
    pub fn fast_session_snapshot(&self) -> Option<FastSessionSnapshot> {
        let session = self.active_session.as_ref()?;
        Some(FastSessionSnapshot {
            session_id: session.session_id,
            expires_at_ms: session.expires_at_ms,
            mac_state: session.mac_state,
        })
    }

    /// Confirma atomicamente (`&mut self`) um [`PrecomputedFastCycle`] na seção crítica curta
    /// (revalidando E-stop, watchdog, sessão, `SlidingNonceWindow` e clamps 33 DOF) e retorna
    /// o assinador opaco [`FastCycleReceiptSigner`] para assinar o recibo fora do lock exclusivo.
    #[doc(hidden)]
    pub fn commit_precomputed_fast_cycle(
        &mut self,
        precomputed: PrecomputedFastCycle,
        requested_joints: &[JointActuationCommand; DOF_COUNT],
        clamped_out: &mut [ClampedJointCommand; DOF_COUNT],
    ) -> Result<(CycleOutcome, DualChannelAdmitReceipt), McuCommandError> {
        self.cycle_seq = self.cycle_seq.saturating_add(1);

        if self.contactor.read_estop_input() == HardwareEStopState::Tripped {
            self.active_session = None;
            self.contactor.set_contactor_energized(false);
            self.plane.core_mut().trip_hardware_estop();
            zero_clamped_outputs(clamped_out, WatchdogStage::DeEnergized);
            return Err(McuCommandError::HardwareEStopActive(
                REJECTED_HARDWARE_ESTOP,
            ));
        }

        let stage = self.sync_watchdog_and_contactor(precomputed.intent_digest);
        if stage == WatchdogStage::DeEnergized || !self.contactor.is_contactor_energized() {
            self.active_session = None;
            self.contactor.set_contactor_energized(false);
            zero_clamped_outputs(clamped_out, WatchdogStage::DeEnergized);
            return Err(McuCommandError::WatchdogDeEnergized(
                REJECTED_WATCHDOG_DE_ENERGIZED,
            ));
        }

        let Some(session) = self.active_session.as_ref() else {
            zero_clamped_outputs(clamped_out, stage);
            return Err(McuCommandError::InvalidProceedToken);
        };
        if self.timer.uptime_ms() >= session.expires_at_ms {
            self.active_session = None;
            zero_clamped_outputs(clamped_out, stage);
            return Err(McuCommandError::InvalidProceedToken);
        }
        if session.session_id != precomputed.session_id
            || !self.nonce_guard.check_and_record(precomputed.seq)
        {
            zero_clamped_outputs(clamped_out, stage);
            return Err(McuCommandError::InvalidProceedToken);
        }

        let elapsed = self.elapsed_since_heartbeat_ms();
        let clamp_res = self
            .plane
            .clamp_all_joints(requested_joints, elapsed, clamped_out);

        let (clamped_joints_count, actuation_permitted) = match clamp_res {
            Ok(count) => {
                let permitted =
                    self.contactor.is_contactor_energized() && stage != WatchdogStage::DeEnergized;
                if !permitted {
                    zero_clamped_outputs(clamped_out, stage);
                }
                (count, permitted)
            }
            Err(SafetyRejection::HardwareEStopActive) => {
                self.active_session = None;
                self.contactor.set_contactor_energized(false);
                zero_clamped_outputs(clamped_out, WatchdogStage::DeEnergized);
                return Err(McuCommandError::HardwareEStopActive(
                    REJECTED_HARDWARE_ESTOP,
                ));
            }
            Err(SafetyRejection::NonFiniteCommand | SafetyRejection::InvalidJointIndex) => {
                zero_clamped_outputs(clamped_out, self.stage());
                return Err(McuCommandError::NonFiniteCommand);
            }
            Err(SafetyRejection::RejectedAuthorityViolation) => {
                zero_clamped_outputs(clamped_out, self.stage());
                return Err(McuCommandError::AuthorityViolation(
                    REJECTED_AUTHORITY_VIOLATION,
                ));
            }
        };

        let receipt = EtherCatMailboxReceipt {
            cycle_seq: self.cycle_seq,
            mcu_uptime_ms: self.timer.uptime_ms(),
            intent_digest: precomputed.intent_digest,
            stage: self.stage(),
            estop_tripped: self.contactor.read_estop_input() == HardwareEStopState::Tripped,
            contactor_energized: self.contactor.is_contactor_energized(),
            clamped_joints_count: clamped_joints_count.min(u8::MAX as usize) as u8,
            actuation_permitted,
            mcu_signature: [0u8; 64],
        };

        let outcome = CycleOutcome {
            cycle_seq: self.cycle_seq,
            mcu_uptime_ms: self.timer.uptime_ms(),
            stage: self.stage(),
            contactor_energized: self.contactor.is_contactor_energized(),
            clamped_joints_count,
            actuation_permitted,
            receipt,
        };
        Ok((outcome, precomputed.admit_receipt))
    }

    /// Execute one 1 kHz pre-PWM safety cycle across all 33 DOFs (`CG-1`, `CG-2`, `CG-4`, `CG-5`).
    ///
    /// Order enforced on the MCU:
    /// `hardware E-stop -> watchdog stage -> pre-PWM 33-DOF clamps -> Ed25519 receipt`.
    ///
    /// If `intent_frame` is provided with a valid `ProceedToken`, actuation is permitted
    /// only if hardware E-stop is released and the watchdog has not de-energized the contactor.
    /// If `intent_frame` is `None` (e.g. host SoC power loss), the MCU continues running
    /// autonomously through `ActiveStop` -> `GuidedFalling` -> `DeEnergized`.
    pub fn execute_33dof_cycle(
        &mut self,
        intent_frame: Option<&CanFdIntentFrame>,
        requested_joints: &[JointActuationCommand; DOF_COUNT],
        clamped_out: &mut [ClampedJointCommand; DOF_COUNT],
    ) -> Result<CycleOutcome, McuCommandError> {
        self.cycle_seq = self.cycle_seq.saturating_add(1);
        let intent_digest = intent_frame.map(|f| f.intent_digest).unwrap_or([0u8; 32]);

        let mut token_valid = false;
        if let Some(frame) = intent_frame {
            match self.handle_can_fd_frame(frame) {
                Ok(_) => {
                    token_valid = matches!(frame.kind, CanFdCommandKind::Actuate33Dof);
                }
                Err(McuCommandError::HardwareEStopActive(code)) => {
                    // Populate safe zeroed output and emit signed veto receipt before returning error.
                    zero_clamped_outputs(clamped_out, WatchdogStage::DeEnergized);
                    return Err(McuCommandError::HardwareEStopActive(code));
                }
                Err(McuCommandError::WatchdogDeEnergized(code)) => {
                    zero_clamped_outputs(clamped_out, WatchdogStage::DeEnergized);
                    return Err(McuCommandError::WatchdogDeEnergized(code));
                }
                Err(other) => {
                    zero_clamped_outputs(clamped_out, self.stage());
                    return Err(other);
                }
            }
        }

        let elapsed = self.elapsed_since_heartbeat_ms();
        let stage = self.sync_watchdog_and_contactor(intent_digest);

        let clamp_res = self
            .plane
            .clamp_all_joints(requested_joints, elapsed, clamped_out);

        let (clamped_joints_count, actuation_permitted) = match clamp_res {
            Ok(count) => {
                if count > 0 && intent_frame.is_some() {
                    // Record first clamped joint telemetry in signed MCU audit stream.
                    if let Some(first) = clamped_out.iter().find(|c| c.was_clamped) {
                        self.emit_signed_event(
                            ContainmentEventKind::ClampActivated,
                            first.joint_index,
                            count as u16,
                            (first.torque_nm * 1000.0) as i32,
                            (first.velocity_radps * 1000.0) as i32,
                            intent_digest,
                        );
                    }
                }
                let host_command_present = intent_frame.is_some();
                let permitted = self.contactor.is_contactor_energized()
                    && stage != WatchdogStage::DeEnergized
                    && if host_command_present {
                        // Comandos do host exigem ProceedToken válido em Nominal, ActiveStop e GuidedFalling.
                        token_valid
                    } else {
                        // Sem frame do host (perda do SoC): apenas parada autônoma em ActiveStop/GuidedFalling.
                        matches!(
                            stage,
                            WatchdogStage::ActiveStop | WatchdogStage::GuidedFalling
                        )
                    };
                if !permitted {
                    // Fail-closed: qualquer estado sem permissão zera todas as saídas pré-PWM.
                    zero_clamped_outputs(clamped_out, stage);
                }
                (count, permitted)
            }
            Err(SafetyRejection::HardwareEStopActive) => {
                self.contactor.set_contactor_energized(false);
                zero_clamped_outputs(clamped_out, WatchdogStage::DeEnergized);
                return Err(McuCommandError::HardwareEStopActive(
                    REJECTED_HARDWARE_ESTOP,
                ));
            }
            Err(SafetyRejection::NonFiniteCommand | SafetyRejection::InvalidJointIndex) => {
                zero_clamped_outputs(clamped_out, self.stage());
                return Err(McuCommandError::NonFiniteCommand);
            }
            Err(SafetyRejection::RejectedAuthorityViolation) => {
                zero_clamped_outputs(clamped_out, self.stage());
                return Err(McuCommandError::AuthorityViolation(
                    REJECTED_AUTHORITY_VIOLATION,
                ));
            }
        };

        let mut receipt = EtherCatMailboxReceipt {
            cycle_seq: self.cycle_seq,
            mcu_uptime_ms: self.timer.uptime_ms(),
            intent_digest,
            stage: self.stage(),
            estop_tripped: self.contactor.read_estop_input() == HardwareEStopState::Tripped,
            contactor_energized: self.contactor.is_contactor_energized(),
            clamped_joints_count: clamped_joints_count.min(u8::MAX as usize) as u8,
            actuation_permitted,
            mcu_signature: [0u8; 64],
        };
        receipt.sign_in_place(&self.mcu_signing_key);

        if token_valid {
            self.emit_signed_event(
                ContainmentEventKind::TwoPhasePostExecution,
                0xFF,
                receipt.clamped_joints_count as u16,
                0,
                0,
                intent_digest,
            );
        }

        Ok(CycleOutcome {
            cycle_seq: self.cycle_seq,
            mcu_uptime_ms: self.timer.uptime_ms(),
            stage: self.stage(),
            contactor_energized: self.contactor.is_contactor_energized(),
            clamped_joints_count,
            actuation_permitted,
            receipt,
        })
    }

    /// Estabelece uma sessão autenticada via acordo efêmero X25519 ancorado em Ed25519
    /// (`ProceedToken` vinculado a `client_eph_pk` + `EtherCatMailboxReceipt` vinculado a `mcu_eph_pk`)
    /// com chaves direcionais HMAC-SHA256 e expiração obrigatória por TTL (`CG-1`, `CG-4`, `CG-5`).
    pub fn establish_authenticated_session(
        &mut self,
        frame: &CanFdIntentFrame,
        client_eph_pk: [u8; 32],
    ) -> Result<McuEstablishedSession, McuCommandError> {
        if self.contactor.read_estop_input() == HardwareEStopState::Tripped {
            self.active_session = None;
            self.contactor.set_contactor_energized(false);
            self.plane.core_mut().trip_hardware_estop();
            return Err(McuCommandError::HardwareEStopActive(
                REJECTED_HARDWARE_ESTOP,
            ));
        }
        let pre_stage = self.sync_watchdog_and_contactor(frame.intent_digest);
        if pre_stage == WatchdogStage::DeEnergized || !self.contactor.is_contactor_energized() {
            self.active_session = None;
            self.contactor.set_contactor_energized(false);
            return Err(McuCommandError::WatchdogDeEnergized(
                REJECTED_WATCHDOG_DE_ENERGIZED,
            ));
        }
        if frame.kind != CanFdCommandKind::Actuate33Dof {
            self.active_session = None;
            return Err(McuCommandError::InvalidProceedToken);
        }
        let expected_client_digest = compute_mcu_session_handshake_digest(&client_eph_pk);
        if !ct_eq_32_bytes(&frame.intent_digest, &expected_client_digest) {
            self.active_session = None;
            return Err(McuCommandError::InvalidProceedToken);
        }
        let Some(token) = frame.proceed_token else {
            self.active_session = None;
            return Err(McuCommandError::InvalidProceedToken);
        };
        let stage = self.handle_can_fd_frame(frame)?;
        if stage == WatchdogStage::DeEnergized || !self.contactor.is_contactor_energized() {
            self.active_session = None;
            return Err(McuCommandError::WatchdogDeEnergized(
                REJECTED_WATCHDOG_DE_ENERGIZED,
            ));
        }

        let now_ms = self.timer.uptime_ms();
        let expires_at_ms = token
            .expires_at_ms
            .min(now_ms.saturating_add(MCU_SESSION_MAX_TTL_MS));
        if now_ms >= expires_at_ms {
            self.active_session = None;
            return Err(McuCommandError::InvalidProceedToken);
        }

        self.cycle_seq = self.cycle_seq.saturating_add(1);
        let session_id = self.cycle_seq;

        let mut eph_hasher = blake3::Hasher::new_keyed(&self.mcu_signing_key.to_bytes());
        eph_hasher.update(MCU_SESSION_EPH_SECRET_DOMAIN);
        eph_hasher.update(&session_id.to_le_bytes());
        eph_hasher.update(&now_ms.to_le_bytes());
        eph_hasher.update(&token.nonce.to_le_bytes());
        eph_hasher.update(&client_eph_pk);
        eph_hasher.update(&frame.intent_digest);
        let mcu_eph_sk: [u8; 32] = *eph_hasher.finalize().as_bytes();
        let mcu_eph_pk = x25519_public_key_from_secret(&mcu_eph_sk);

        let Some(shared_secret) = x25519_shared_secret(&mcu_eph_sk, &client_eph_pk) else {
            self.active_session = None;
            return Err(McuCommandError::InvalidProceedToken);
        };
        let Some(keys) = derive_mcu_session_keys(
            &shared_secret,
            &self.governance_verifying_key,
            &self.mcu_signing_key.verifying_key(),
            &client_eph_pk,
            &mcu_eph_pk,
            session_id,
            expires_at_ms,
        ) else {
            self.active_session = None;
            return Err(McuCommandError::InvalidProceedToken);
        };

        let mac_state = McuSessionMacState::new(session_id, &keys);
        self.active_session = Some(McuAuthSession {
            session_id,
            expires_at_ms,
            mac_state,
        });

        let receipt_digest = compute_mcu_session_receipt_digest(
            session_id,
            &client_eph_pk,
            &mcu_eph_pk,
            expires_at_ms,
        );
        let mut receipt = EtherCatMailboxReceipt {
            cycle_seq: session_id,
            mcu_uptime_ms: now_ms,
            intent_digest: receipt_digest,
            stage,
            estop_tripped: self.contactor.read_estop_input() == HardwareEStopState::Tripped,
            contactor_energized: self.contactor.is_contactor_energized(),
            clamped_joints_count: 0,
            actuation_permitted: true,
            mcu_signature: [0u8; 64],
        };
        receipt.sign_in_place(&self.mcu_signing_key);

        Ok(McuEstablishedSession {
            session_id,
            mcu_eph_pk,
            expires_at_ms,
            receipt,
        })
    }

    /// Executa um ciclo rápido de 33 DOF sob sessão autenticada previamente ancorada em X25519 + Ed25519.
    ///
    /// Preserva ordem estrita fail-closed:
    /// `hardware E-stop -> watchdog DeEnergized -> TTL de sessão -> HMAC-SHA256 de 33 juntas + SlidingNonceWindow -> clamps 33 DOF -> recibo HMAC-SHA256`.
    pub fn execute_33dof_fast_cycle(
        &mut self,
        session_id: u64,
        seq: u64,
        intent_digest: [u8; 32],
        request_mac: &[u8; 32],
        requested_joints: &[JointActuationCommand; DOF_COUNT],
        clamped_out: &mut [ClampedJointCommand; DOF_COUNT],
    ) -> Result<CycleOutcome, McuCommandError> {
        self.cycle_seq = self.cycle_seq.saturating_add(1);

        if self.contactor.read_estop_input() == HardwareEStopState::Tripped {
            self.active_session = None;
            self.contactor.set_contactor_energized(false);
            self.plane.core_mut().trip_hardware_estop();
            zero_clamped_outputs(clamped_out, WatchdogStage::DeEnergized);
            return Err(McuCommandError::HardwareEStopActive(
                REJECTED_HARDWARE_ESTOP,
            ));
        }

        let stage = self.sync_watchdog_and_contactor(intent_digest);
        if stage == WatchdogStage::DeEnergized || !self.contactor.is_contactor_energized() {
            self.active_session = None;
            self.contactor.set_contactor_energized(false);
            zero_clamped_outputs(clamped_out, WatchdogStage::DeEnergized);
            return Err(McuCommandError::WatchdogDeEnergized(
                REJECTED_WATCHDOG_DE_ENERGIZED,
            ));
        }

        let Some(session) = self.active_session.as_ref() else {
            zero_clamped_outputs(clamped_out, stage);
            return Err(McuCommandError::InvalidProceedToken);
        };
        if self.timer.uptime_ms() >= session.expires_at_ms {
            self.active_session = None;
            zero_clamped_outputs(clamped_out, stage);
            return Err(McuCommandError::InvalidProceedToken);
        }
        if session.session_id != session_id {
            zero_clamped_outputs(clamped_out, stage);
            return Err(McuCommandError::InvalidProceedToken);
        }

        let expected_mac =
            session
                .mac_state
                .compute_request_mac(seq, &intent_digest, requested_joints);
        let session_mac_state = session.mac_state;
        if !ct_eq_32_bytes(&expected_mac, request_mac) || !self.nonce_guard.check_and_record(seq) {
            zero_clamped_outputs(clamped_out, stage);
            return Err(McuCommandError::InvalidProceedToken);
        }

        let elapsed = self.elapsed_since_heartbeat_ms();
        let clamp_res = self
            .plane
            .clamp_all_joints(requested_joints, elapsed, clamped_out);

        let (clamped_joints_count, actuation_permitted) = match clamp_res {
            Ok(count) => {
                let permitted =
                    self.contactor.is_contactor_energized() && stage != WatchdogStage::DeEnergized;
                if !permitted {
                    zero_clamped_outputs(clamped_out, stage);
                }
                (count, permitted)
            }
            Err(SafetyRejection::HardwareEStopActive) => {
                self.active_session = None;
                self.contactor.set_contactor_energized(false);
                zero_clamped_outputs(clamped_out, WatchdogStage::DeEnergized);
                return Err(McuCommandError::HardwareEStopActive(
                    REJECTED_HARDWARE_ESTOP,
                ));
            }
            Err(SafetyRejection::NonFiniteCommand | SafetyRejection::InvalidJointIndex) => {
                zero_clamped_outputs(clamped_out, self.stage());
                return Err(McuCommandError::NonFiniteCommand);
            }
            Err(SafetyRejection::RejectedAuthorityViolation) => {
                zero_clamped_outputs(clamped_out, self.stage());
                return Err(McuCommandError::AuthorityViolation(
                    REJECTED_AUTHORITY_VIOLATION,
                ));
            }
        };

        let mut receipt = EtherCatMailboxReceipt {
            cycle_seq: self.cycle_seq,
            mcu_uptime_ms: self.timer.uptime_ms(),
            intent_digest,
            stage: self.stage(),
            estop_tripped: self.contactor.read_estop_input() == HardwareEStopState::Tripped,
            contactor_energized: self.contactor.is_contactor_energized(),
            clamped_joints_count: clamped_joints_count.min(u8::MAX as usize) as u8,
            actuation_permitted,
            mcu_signature: [0u8; 64],
        };
        receipt.mcu_signature = session_mac_state.compute_receipt_mac(&receipt);

        Ok(CycleOutcome {
            cycle_seq: self.cycle_seq,
            mcu_uptime_ms: self.timer.uptime_ms(),
            stage: self.stage(),
            contactor_energized: self.contactor.is_contactor_energized(),
            clamped_joints_count,
            actuation_permitted,
            receipt,
        })
    }

    fn sync_watchdog_and_contactor(&mut self, intent_digest: [u8; 32]) -> WatchdogStage {
        let prev = self.plane.core().stage();
        if self.contactor.read_estop_input() == HardwareEStopState::Tripped {
            self.active_session = None;
            self.plane.core_mut().trip_hardware_estop();
            self.contactor.set_contactor_energized(false);
            return WatchdogStage::DeEnergized;
        }
        let elapsed = self.elapsed_since_heartbeat_ms();
        let next = self.plane.core_mut().tick_watchdog(elapsed);
        if next == WatchdogStage::DeEnergized {
            self.active_session = None;
            self.contactor.set_contactor_energized(false);
        }
        if next != prev {
            self.emit_signed_event(
                ContainmentEventKind::WatchdogTransition,
                0xFF,
                next.as_u8() as u16,
                0,
                0,
                intent_digest,
            );
        }
        next
    }

    fn emit_signed_event(
        &mut self,
        kind: ContainmentEventKind,
        joint_index: u8,
        detail_code: u16,
        clamped_torque_milli_nm: i32,
        clamped_velocity_milli_radps: i32,
        intent_digest: [u8; 32],
    ) {
        self.event_seq = self.event_seq.saturating_add(1);
        let frame = ContainmentEventFrame {
            seq: self.event_seq,
            mcu_uptime_ms: self.timer.uptime_ms(),
            kind,
            stage: self.plane.core().stage(),
            estop_tripped: self.contactor.read_estop_input() == HardwareEStopState::Tripped,
            contactor_energized: self.contactor.is_contactor_energized(),
            joint_index,
            detail_code,
            clamped_torque_milli_nm,
            clamped_velocity_milli_radps,
            intent_digest,
        };
        let signed = SignedContainmentEventFrame::sign(frame, &self.mcu_signing_key);

        if self.audit_ring.push_fail_closed(signed).is_err() {
            // Host parou de drenar eventos: escalar fail-closed para DeEnergized,
            // abrir o contator físico, preservar o registro mais antigo na flash
            // e reter o evento atual no anel sem descarte silencioso.
            self.plane.core_mut().latch_audit_ring_overflow();
            self.contactor.set_contactor_energized(false);
            if let Some(oldest) = self.audit_ring.pop_oldest() {
                let _ = self.flash.persist_oldest_fault(oldest);
            }
            if self.audit_ring.push_fail_closed(signed).is_err() {
                let _ = self.flash.persist_oldest_fault(signed);
            }
        }
    }
}

fn zero_clamped_outputs(out: &mut [ClampedJointCommand; DOF_COUNT], stage: WatchdogStage) {
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = ClampedJointCommand {
            joint_index: i as u8,
            torque_nm: 0.0,
            velocity_radps: 0.0,
            position_rad: 0.0,
            was_clamped: true,
            stage,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ProceedToken;

    fn test_keys() -> (SigningKey, SigningKey) {
        let mcu_key = SigningKey::from_bytes(&[0x11u8; 32]);
        let gov_key = SigningKey::from_bytes(&[0x22u8; 32]);
        (mcu_key, gov_key)
    }

    #[test]
    fn hardware_timer_escalates_watchdog_and_opens_contactor() {
        let (mcu_key, gov_key) = test_keys();
        let mut mcu = SafetyMcuController::new_stm32h7(
            [SafetyLimits::default(); DOF_COUNT],
            mcu_key,
            gov_key.verifying_key(),
        );
        // Boot fail-closed: inicia desenergizado até reset físico por chave.
        assert_eq!(mcu.stage(), WatchdogStage::DeEnergized);
        assert!(!mcu.is_contactor_energized());

        mcu.physical_key_reset_estop();
        assert_eq!(mcu.stage(), WatchdogStage::Nominal);
        assert!(mcu.is_contactor_energized());

        assert_eq!(mcu.advance_hardware_timer_ms(9), WatchdogStage::Nominal);
        assert_eq!(mcu.advance_hardware_timer_ms(1), WatchdogStage::ActiveStop);
        assert!(mcu.is_contactor_energized());

        assert_eq!(
            mcu.advance_hardware_timer_ms(490),
            WatchdogStage::GuidedFalling
        );
        assert!(mcu.is_contactor_energized());

        assert_eq!(
            mcu.advance_hardware_timer_ms(1_500),
            WatchdogStage::DeEnergized
        );
        assert!(!mcu.is_contactor_energized());
    }

    #[test]
    fn proceed_token_replay_is_rejected_and_active_stop_requires_token_for_host_frames() {
        let (mcu_key, gov_key) = test_keys();
        let mut mcu = SafetyMcuController::new_stm32h7(
            [SafetyLimits::default(); DOF_COUNT],
            mcu_key,
            gov_key.verifying_key(),
        );
        mcu.physical_key_reset_estop();

        let intent_digest = [0xCC; 32];
        let token = ProceedToken::sign(&gov_key, intent_digest, [0xDD; 32], 42, 0, 10_000);
        let frame = CanFdIntentFrame {
            kind: CanFdCommandKind::Actuate33Dof,
            sequence: 1,
            intent_digest,
            proceed_token: Some(token),
        };
        let mut req = [JointActuationCommand::default(); DOF_COUNT];
        req[0].torque_nm = 10.0;
        let mut out = [ClampedJointCommand::default(); DOF_COUNT];

        // 1. Primeira execução com nonce=42 -> aceita.
        let ok = mcu
            .execute_33dof_cycle(Some(&frame), &req, &mut out)
            .expect("primeiro ProceedToken válido deve ser aceito");
        assert!(ok.actuation_permitted);

        // 2. Replay do mesmo ProceedToken (nonce=42) -> rejeitado fail-closed!
        let replay_err = mcu
            .execute_33dof_cycle(Some(&frame), &req, &mut out)
            .expect_err("replay de nonce do ProceedToken deve ser bloqueado");
        assert_eq!(replay_err, McuCommandError::InvalidProceedToken);
        assert_eq!(out[0].torque_nm, 0.0);

        // 3. Em ActiveStop, frame do host sem ProceedToken (Heartbeat) não permite atuação.
        assert_eq!(mcu.advance_hardware_timer_ms(15), WatchdogStage::ActiveStop);
        let hb_frame = CanFdIntentFrame {
            kind: CanFdCommandKind::Heartbeat,
            sequence: 2,
            intent_digest: [0xEE; 32],
            proceed_token: None,
        };
        let outcome = mcu
            .execute_33dof_cycle(Some(&hb_frame), &req, &mut out)
            .expect("heartbeat válido em ActiveStop não gera erro de frame");
        assert!(
            !outcome.actuation_permitted,
            "comando host sem ProceedToken não pode atuar em ActiveStop"
        );
        assert_eq!(out[0].torque_nm, 0.0);
    }

    #[test]
    fn hardware_estop_overrides_valid_ed25519_proceed_token() {
        let (mcu_key, gov_key) = test_keys();
        let mut mcu = SafetyMcuController::new_stm32h7(
            [SafetyLimits::default(); DOF_COUNT],
            mcu_key,
            gov_key.verifying_key(),
        );
        mcu.physical_key_reset_estop();
        mcu.on_hardware_estop_trip();
        assert!(!mcu.is_contactor_energized());

        let intent_digest = [0xAA; 32];
        let token = ProceedToken::sign(&gov_key, intent_digest, [0xBB; 32], 1, 0, 10_000);
        let frame = CanFdIntentFrame {
            kind: CanFdCommandKind::Actuate33Dof,
            sequence: 1,
            intent_digest,
            proceed_token: Some(token),
        };
        let req = [JointActuationCommand::default(); DOF_COUNT];
        let mut out = [ClampedJointCommand::default(); DOF_COUNT];
        let err = mcu
            .execute_33dof_cycle(Some(&frame), &req, &mut out)
            .expect_err("hardware E-stop must override valid Proceed token");
        assert_eq!(
            err,
            McuCommandError::HardwareEStopActive(REJECTED_HARDWARE_ESTOP)
        );
        assert!(!mcu.is_contactor_energized());
    }

    #[test]
    fn audit_ring_overflow_escalates_to_de_energized_without_dropping_faults() {
        let (mcu_key, gov_key) = test_keys();
        let mut mcu = SafetyMcuController::<4, 8>::with_peripherals(
            [SafetyLimits::default(); DOF_COUNT],
            Stm32h7MmioTim2::new_1khz(),
            Stm32h7MmioContactorGpio::new(),
            Stm32h7MmioFlashSector::new(),
            mcu_key,
            gov_key.verifying_key(),
        );
        mcu.physical_key_reset_estop();

        for seq in 1..=6u64 {
            let frame = CanFdIntentFrame {
                kind: CanFdCommandKind::DisableSafetyPlane,
                sequence: seq,
                intent_digest: [seq as u8; 32],
                proceed_token: None,
            };
            let err = mcu.handle_can_fd_frame(&frame).unwrap_err();
            assert_eq!(
                err,
                McuCommandError::AuthorityViolation(REJECTED_AUTHORITY_VIOLATION)
            );
        }

        // Capacidade 4: overflow escala fail-closed para DeEnergized, abre contator,
        // preserva registros mais antigos na flash (seq=1,2) e mantém os 4 mais recentes no anel (seq=3..6).
        assert_eq!(mcu.stage(), WatchdogStage::DeEnergized);
        assert!(!mcu.is_contactor_energized());
        assert_eq!(mcu.flash_preserved_count(), 2);
        let preserved_0 = mcu
            .read_flash_preserved(0)
            .expect("preserved oldest record");
        assert_eq!(preserved_0.frame.seq, 1);
        assert!(preserved_0.verify(&mcu.mcu_verifying_key()));
        let preserved_1 = mcu
            .read_flash_preserved(1)
            .expect("preserved second record");
        assert_eq!(preserved_1.frame.seq, 2);
        assert_eq!(mcu.pending_audit_frames(), 4);
        let mut ring_seqs = [0u64; 4];
        for slot in &mut ring_seqs {
            *slot = mcu.drain_next_audit_frame().expect("ring frame").frame.seq;
        }
        assert_eq!(ring_seqs, [3, 4, 5, 6]);
    }

    #[test]
    fn watchdog_de_energized_rejects_actuate_before_token_and_keeps_contactor_open() {
        let (mcu_key, gov_key) = test_keys();
        let mut mcu = SafetyMcuController::new_stm32h7(
            [SafetyLimits::default(); DOF_COUNT],
            mcu_key,
            gov_key.verifying_key(),
        );
        assert_eq!(
            mcu.advance_hardware_timer_ms(2_000),
            WatchdogStage::DeEnergized
        );
        assert!(!mcu.is_contactor_energized());

        // Mesmo sem ProceedToken válido, DeEnergized deve rejeitar ANTES da validação de token.
        let frame = CanFdIntentFrame {
            kind: CanFdCommandKind::Actuate33Dof,
            sequence: 1,
            intent_digest: [0xCD; 32],
            proceed_token: None,
        };
        let req = [JointActuationCommand {
            joint_index: 0,
            torque_nm: 25.0,
            velocity_radps: 2.0,
            position_rad: 0.3,
        }; DOF_COUNT];
        let mut out = [ClampedJointCommand::default(); DOF_COUNT];
        let err = mcu
            .execute_33dof_cycle(Some(&frame), &req, &mut out)
            .expect_err("DeEnergized deve rejeitar comandos de atuação");
        assert_eq!(
            err,
            McuCommandError::WatchdogDeEnergized(REJECTED_WATCHDOG_DE_ENERGIZED)
        );
        assert!(!mcu.is_contactor_energized());
        assert_eq!(out[0].torque_nm, 0.0);
        assert_eq!(out[0].stage, WatchdogStage::DeEnergized);
    }

    #[test]
    fn fast_cycle_rejects_public_only_key_tampered_joints_and_expired_session() {
        let (mcu_key, gov_key) = test_keys();
        let mut mcu = SafetyMcuController::new_stm32h7(
            [SafetyLimits::default(); DOF_COUNT],
            mcu_key,
            gov_key.verifying_key(),
        );
        mcu.physical_key_reset_estop();

        // 1. Ponto X25519 de ordem baixa (tudo zero) deve ser rejeitado na abertura da sessão.
        let low_order_pk = [0u8; 32];
        let low_order_digest = compute_mcu_session_handshake_digest(&low_order_pk);
        let low_order_tok = ProceedToken::sign(&gov_key, low_order_digest, [0x11; 32], 1, 0, 200);
        let low_order_frame = CanFdIntentFrame {
            kind: CanFdCommandKind::Actuate33Dof,
            sequence: 1,
            intent_digest: low_order_digest,
            proceed_token: Some(low_order_tok),
        };
        assert_eq!(
            mcu.establish_authenticated_session(&low_order_frame, low_order_pk),
            Err(McuCommandError::InvalidProceedToken)
        );

        // 2. Handshake válido X25519 + Ed25519 com TTL curto (200 ms).
        let client_eph_sk = [0x7Bu8; 32];
        let client_eph_pk = x25519_public_key_from_secret(&client_eph_sk);
        let handshake_digest = compute_mcu_session_handshake_digest(&client_eph_pk);
        let token = ProceedToken::sign(&gov_key, handshake_digest, [0x22; 32], 2, 0, 200);
        let frame = CanFdIntentFrame {
            kind: CanFdCommandKind::Actuate33Dof,
            sequence: 2,
            intent_digest: handshake_digest,
            proceed_token: Some(token),
        };
        let established = mcu
            .establish_authenticated_session(&frame, client_eph_pk)
            .expect("handshake X25519 + Ed25519 válido deve abrir sessão");
        assert_eq!(established.expires_at_ms, 200);
        assert_eq!(established.receipt.cycle_seq, established.session_id);
        assert!(established.receipt.verify(&mcu.mcu_verifying_key()));
        assert_eq!(
            established.receipt.intent_digest,
            compute_mcu_session_receipt_digest(
                established.session_id,
                &client_eph_pk,
                &established.mcu_eph_pk,
                established.expires_at_ms,
            )
        );

        let shared = x25519_shared_secret(&client_eph_sk, &established.mcu_eph_pk)
            .expect("segredo compartilhado X25519 contributivo");
        let keys = derive_mcu_session_keys(
            &shared,
            &gov_key.verifying_key(),
            &mcu.mcu_verifying_key(),
            &client_eph_pk,
            &established.mcu_eph_pk,
            established.session_id,
            established.expires_at_ms,
        )
        .expect("chaves direcionais válidas");
        assert_ne!(keys.req_key, keys.rcpt_key);

        let mut req = [JointActuationCommand::default(); DOF_COUNT];
        for (idx, joint) in req.iter_mut().enumerate() {
            joint.joint_index = idx as u8;
        }
        req[0].torque_nm = 12.0;
        req[5].position_rad = 0.25;
        let intent_digest = [0x99u8; 32];
        let mut out = [ClampedJointCommand::default(); DOF_COUNT];

        // 3. Ataque com chave derivada apenas de entradas públicas (sem segredo X25519) -> rejeitado.
        let mut public_only_hasher = Sha256::new();
        public_only_hasher.update(MCU_SESSION_REQ_KEY_DOMAIN);
        public_only_hasher.update(gov_key.verifying_key().as_bytes());
        public_only_hasher.update(mcu.mcu_verifying_key().as_bytes());
        public_only_hasher.update(client_eph_pk);
        public_only_hasher.update(established.mcu_eph_pk);
        public_only_hasher.update(established.session_id.to_le_bytes());
        let forged_key: [u8; 32] = public_only_hasher.finalize().into();
        let forged_mac = compute_mcu_session_request_mac(
            &forged_key,
            established.session_id,
            10,
            &intent_digest,
            &req,
        );
        assert_eq!(
            mcu.execute_33dof_fast_cycle(
                established.session_id,
                10,
                intent_digest,
                &forged_mac,
                &req,
                &mut out,
            ),
            Err(McuCommandError::InvalidProceedToken)
        );
        assert_eq!(out[0].torque_nm, 0.0);

        // 4. Adulteração de requested_joints após cálculo de request_mac -> rejeitada.
        let valid_mac = compute_mcu_session_request_mac(
            &keys.req_key,
            established.session_id,
            11,
            &intent_digest,
            &req,
        );
        let mut tampered_req = req;
        tampered_req[5].torque_nm = 15.0;
        assert_eq!(
            mcu.execute_33dof_fast_cycle(
                established.session_id,
                11,
                intent_digest,
                &valid_mac,
                &tampered_req,
                &mut out,
            ),
            Err(McuCommandError::InvalidProceedToken)
        );
        assert_eq!(out[5].torque_nm, 0.0);

        // 5. Ciclo legítimo aceito e recibo autenticado sob rcpt_key (não req_key).
        let outcome = mcu
            .execute_33dof_fast_cycle(
                established.session_id,
                11,
                intent_digest,
                &valid_mac,
                &req,
                &mut out,
            )
            .expect("ciclo rápido legítimo deve ser aceito");
        assert!(outcome.actuation_permitted);
        assert_eq!(
            outcome.receipt.mcu_signature,
            compute_mcu_session_receipt_mac(
                &keys.rcpt_key,
                established.session_id,
                &outcome.receipt,
            )
        );
        assert_ne!(
            outcome.receipt.mcu_signature,
            compute_mcu_session_receipt_mac(
                &keys.req_key,
                established.session_id,
                &outcome.receipt,
            )
        );

        // 6. Comando NaN autenticado preserva rejeição determinística NonFiniteCommand.
        let mut nan_req = req;
        nan_req[2].torque_nm = f64::NAN;
        let nan_mac = compute_mcu_session_request_mac(
            &keys.req_key,
            established.session_id,
            12,
            &intent_digest,
            &nan_req,
        );
        assert_eq!(
            mcu.execute_33dof_fast_cycle(
                established.session_id,
                12,
                intent_digest,
                &nan_mac,
                &nan_req,
                &mut out,
            ),
            Err(McuCommandError::NonFiniteCommand)
        );
        assert_eq!(out[2].torque_nm, 0.0);

        // 7. Avançar relógio até expires_at_ms mantendo watchdog Nominal via heartbeats -> TTL expira fail-closed.
        for step in 0..40u64 {
            mcu.advance_hardware_timer_ms(5);
            let hb = CanFdIntentFrame {
                kind: CanFdCommandKind::Heartbeat,
                sequence: 100 + step,
                intent_digest: [0u8; 32],
                proceed_token: None,
            };
            assert_eq!(mcu.handle_can_fd_frame(&hb), Ok(WatchdogStage::Nominal));
        }
        assert!(mcu.uptime_ms() >= established.expires_at_ms);
        let expired_mac = compute_mcu_session_request_mac(
            &keys.req_key,
            established.session_id,
            13,
            &intent_digest,
            &req,
        );
        assert_eq!(
            mcu.execute_33dof_fast_cycle(
                established.session_id,
                13,
                intent_digest,
                &expired_mac,
                &req,
                &mut out,
            ),
            Err(McuCommandError::InvalidProceedToken)
        );
        assert_eq!(out[0].torque_nm, 0.0);
        assert!(mcu.active_session.is_none());
    }

    #[test]
    fn adr001_fast_cycle_exige_verificacao_dual_channel_e_rejeita_falhas_fail_closed() {
        let mcu_key = SigningKey::from_bytes(&[0x55; 32]);
        let gov_key = SigningKey::from_bytes(&[0x66; 32]);
        let mut mcu = SafetyMcuController::new_stm32h7(
            [SafetyLimits::default(); DOF_COUNT],
            mcu_key,
            gov_key.verifying_key(),
        );
        mcu.physical_key_reset_estop();

        let client_eph_sk = [0x7Du8; 32];
        let client_eph_pk = x25519_public_key_from_secret(&client_eph_sk);
        let handshake_digest = compute_mcu_session_handshake_digest(&client_eph_pk);
        let token = ProceedToken::sign(&gov_key, handshake_digest, [0x22; 32], 1, 0, 200);
        let frame = CanFdIntentFrame {
            kind: CanFdCommandKind::Actuate33Dof,
            sequence: 1,
            intent_digest: handshake_digest,
            proceed_token: Some(token),
        };
        let established = mcu
            .establish_authenticated_session(&frame, client_eph_pk)
            .expect("sessão válida");
        let shared = x25519_shared_secret(&client_eph_sk, &established.mcu_eph_pk)
            .expect("segredo compartilhado X25519 válido");
        let keys = derive_mcu_session_keys(
            &shared,
            &gov_key.verifying_key(),
            &mcu.mcu_verifying_key(),
            &client_eph_pk,
            &established.mcu_eph_pk,
            established.session_id,
            established.expires_at_ms,
        )
        .expect("chaves direcionais válidas");

        let intent_digest = [0xAA; 32];
        let mut req = [JointActuationCommand::default(); DOF_COUNT];
        for (i, item) in req.iter_mut().enumerate() {
            item.joint_index = i as u8;
            item.torque_nm = 5.0;
        }
        let mac1 = compute_mcu_session_request_mac(
            &keys.req_key,
            established.session_id,
            10,
            &intent_digest,
            &req,
        );
        let nominal_samples: [DualChannelTorqueSample; DOF_COUNT] = core::array::from_fn(|i| {
            if i < arkhe_safety_core::UPPER_DOF_COUNT {
                DualChannelTorqueSample::new_qdd(i as u8, 5.0, 500, 5.02, 502, 1_000_000)
            } else {
                DualChannelTorqueSample::new_sea(i as u8, 5.0, 500, 5.02, 502, 1_000_000)
            }
        });
        let mut out = [ClampedJointCommand::default(); DOF_COUNT];
        let (outcome, admit) = mcu
            .verify_dual_channel_and_execute_33dof_fast_cycle(
                BrakeState::Released,
                &nominal_samples,
                1_000_050,
                established.session_id,
                10,
                intent_digest,
                &mac1,
                &req,
                &mut out,
            )
            .expect("ciclo rápido ADR-001 nominal deve admitir");
        assert!(outcome.actuation_permitted);
        assert_eq!(admit.verified_joints, DOF_COUNT);
        assert_ne!(admit.receipt_hash, [0u8; 32]);

        // Divergência dual-channel deve zerar saídas e abrir contator fail-closed.
        let mac2 = compute_mcu_session_request_mac(
            &keys.req_key,
            established.session_id,
            11,
            &intent_digest,
            &req,
        );
        let mut divergent_samples = nominal_samples;
        divergent_samples[0] = DualChannelTorqueSample::new_qdd(0, 5.0, 500, 12.5, 1250, 1_000_100);
        let err = mcu
            .verify_dual_channel_and_execute_33dof_fast_cycle(
                BrakeState::Released,
                &divergent_samples,
                1_000_150,
                established.session_id,
                11,
                intent_digest,
                &mac2,
                &req,
                &mut out,
            )
            .expect_err("divergência dual-channel deve ser rejeitada");
        assert!(matches!(err, McuCommandError::DualChannelTorqueRejected(_)));
        assert_eq!(out[0].torque_nm, 0.0);
        assert!(!mcu.is_contactor_energized());
    }

    #[test]
    fn v3_blake3_mac_state_matches_standalone_and_enforces_domain_separation() {
        assert_eq!(
            MCU_SESSION_PROTOCOL_VERSION,
            McuSessionProtocolVersion::V3Blake3KeyedMac
        );
        assert_eq!(MCU_SESSION_PROTOCOL_VERSION.as_u8(), 3);

        let keys = McuSessionKeys {
            req_key: [0x11; 32],
            rcpt_key: [0x22; 32],
        };
        let session_id = 42u64;
        let seq = 7u64;
        let intent_digest = [0xAB; 32];
        let mut joints = [JointActuationCommand::default(); DOF_COUNT];
        joints[0].joint_index = 0;
        joints[0].torque_nm = 12.5;
        joints[3].joint_index = 3;
        joints[3].velocity_radps = 1.75;

        let state = McuSessionMacState::new(session_id, &keys);
        let req_mac_state = state.compute_request_mac(seq, &intent_digest, &joints);
        let req_mac_standalone = compute_mcu_session_request_mac(
            &keys.req_key,
            session_id,
            seq,
            &intent_digest,
            &joints,
        );
        assert_eq!(req_mac_state, req_mac_standalone);

        // Chave de recibo não pode forjar MAC de requisição (separação direcional).
        let wrong_dir_mac = compute_mcu_session_request_mac(
            &keys.rcpt_key,
            session_id,
            seq,
            &intent_digest,
            &joints,
        );
        assert_ne!(req_mac_state, wrong_dir_mac);

        let receipt = EtherCatMailboxReceipt {
            cycle_seq: 99,
            mcu_uptime_ms: 1_234,
            intent_digest,
            stage: WatchdogStage::Nominal,
            estop_tripped: false,
            contactor_energized: true,
            clamped_joints_count: 1,
            actuation_permitted: true,
            mcu_signature: [0u8; 64],
        };
        let rcpt_mac_state = state.compute_receipt_mac(&receipt);
        let rcpt_mac_standalone =
            compute_mcu_session_receipt_mac(&keys.rcpt_key, session_id, &receipt);
        assert_eq!(rcpt_mac_state, rcpt_mac_standalone);
        assert_ne!(&rcpt_mac_state[..32], &rcpt_mac_state[32..]);
    }

    #[test]
    fn single_joint_request_mac_and_word_codec_preserve_exact_parity() {
        let keys = McuSessionKeys {
            req_key: [0x33; 32],
            rcpt_key: [0x44; 32],
        };
        let state = McuSessionMacState::new(77, &keys);
        let decoded = McuSessionMacState::decode_words(state.encode_words());
        let intent_digest = [0xCD; 32];

        for joint_idx in 0..DOF_COUNT {
            let cmd = JointActuationCommand {
                joint_index: joint_idx as u8,
                torque_nm: if joint_idx == 0 { -0.0 } else { 42.5 },
                velocity_radps: 1.25,
                position_rad: -0.5,
            };
            let mut full = [JointActuationCommand::default(); DOF_COUNT];
            full[joint_idx] = cmd;
            let expected = state.compute_request_mac(9, &intent_digest, &full);
            let single =
                decoded.compute_request_mac_single_joint(9, &intent_digest, joint_idx, &cmd);
            assert_eq!(single, expected);
        }

        // Caso totalmente zerado na junta 0.
        let zero_cmd = JointActuationCommand::default();
        let zero_full = [JointActuationCommand::default(); DOF_COUNT];
        assert_eq!(
            decoded.compute_request_mac_single_joint(10, &intent_digest, 0, &zero_cmd),
            state.compute_request_mac(10, &intent_digest, &zero_full)
        );
    }
}
