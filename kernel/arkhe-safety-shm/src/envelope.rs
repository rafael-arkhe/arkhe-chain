//! Envelope binário de layout fixo e versionado para despacho de comandos de atuadores
//! autenticados por Ed25519 através da fronteira de memória compartilhada (`AAE-1`, `AAE-4`).

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use thiserror::Error;

/// Número mágico de 4 bytes identificando envelopes da fronteira de segurança Arkhe ("ARKS").
pub const ENVELOPE_MAGIC: u32 = 0x4152_4B53;

/// Versão canônica do protocolo binário do envelope.
pub const PROTOCOL_VERSION: u16 = 1;

/// Tamanho fixo em bytes de um `ActuatorCommandEnvelope` serializado.
pub const ENVELOPE_SIZE: usize = 232;

/// Número total de juntas (33 DOF: 18 superiores + 15 inferiores).
pub const DOF_COUNT: usize = 33;

/// Separação de domínio BLAKE3 para o digest assinado por Ed25519 no envelope SHM.
pub const SHM_ENVELOPE_SIGNING_DOMAIN: &[u8] = b"AKG:AAE:SHM_ENVELOPE:v1\0";

/// Erros de decodificação ou verificação criptográfica do envelope binário.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EnvelopeError {
    #[error("número mágico inválido no envelope SHM: 0x{found:08x}")]
    InvalidMagic { found: u32 },
    #[error("versão de protocolo SHM não suportada: {found} (esperada {expected})")]
    UnsupportedVersion { found: u16, expected: u16 },
    #[error("identificador de junta fora da faixa 0..33: {joint_id}")]
    InvalidJointId { joint_id: u8 },
    #[error("assinatura Ed25519 inválida no envelope SHM")]
    InvalidSignature,
}

/// Nomes canônicos das 33 juntas do humanóide, alinhados 1:1 com `arkhe_ethercat_bus::JointId`.
pub const CANONICAL_JOINT_NAMES: [&str; DOF_COUNT] = [
    "torso_yaw",
    "torso_pitch",
    "torso_roll",
    "neck_yaw",
    "neck_pitch",
    "neck_roll",
    "left_shoulder_pitch",
    "left_shoulder_roll",
    "left_shoulder_yaw",
    "left_elbow_pitch",
    "left_wrist_yaw",
    "left_wrist_pitch",
    "right_shoulder_pitch",
    "right_shoulder_roll",
    "right_shoulder_yaw",
    "right_elbow_pitch",
    "right_wrist_yaw",
    "right_wrist_pitch",
    "pelvis_yaw",
    "pelvis_pitch",
    "pelvis_roll",
    "left_hip_yaw",
    "left_hip_roll",
    "left_hip_pitch",
    "left_knee_pitch",
    "left_ankle_pitch",
    "left_ankle_roll",
    "right_hip_yaw",
    "right_hip_roll",
    "right_hip_pitch",
    "right_knee_pitch",
    "right_ankle_pitch",
    "right_ankle_roll",
];

/// Converte um nome simbólico de junta (canônico ou alias legado de teste) para o índice `0..33`.
pub fn joint_id_from_name(name: &str) -> Option<u8> {
    let trimmed = name.trim();
    for (idx, canonical) in CANONICAL_JOINT_NAMES.iter().enumerate() {
        if *canonical == trimmed {
            return Some(idx as u8);
        }
    }
    match trimmed {
        "hip_left" | "hip_left_pitch" => Some(23),
        "knee_left" | "knee_left_pitch" => Some(24),
        "hip_right" | "hip_right_pitch" => Some(29),
        "knee_right" | "knee_right_pitch" => Some(30),
        _ => None,
    }
}

/// Retorna o nome canônico de uma junta a partir do seu índice `0..33`.
pub const fn joint_name(joint_id: u8) -> Option<&'static str> {
    if (joint_id as usize) < DOF_COUNT {
        Some(CANONICAL_JOINT_NAMES[joint_id as usize])
    } else {
        None
    }
}

/// Envelope binário de layout fixo (`#[repr(C)]`, 232 bytes) trocado via `ShmActuatorRing`
/// entre `AuthorizedActionExecutor` (processo Arkhe) e `arkhe-safety-daemon` (núcleo isolado).
#[derive(Debug, Clone, Copy, PartialEq)]
#[repr(C)]
pub struct ActuatorCommandEnvelope {
    pub magic: u32,
    pub version: u16,
    pub joint_id: u8,
    pub operation_mode: i8,
    pub target_torque_nm: f64,
    pub target_velocity_rad_s: f64,
    pub target_position_rad: f64,
    pub proposal_hash: [u8; 32],
    pub state_hash: [u8; 32],
    pub nonce: [u8; 32],
    pub context_id: [u8; 32],
    pub expires_at_ns: i64,
    pub signature: [u8; 64],
}

const _: () = assert!(core::mem::size_of::<ActuatorCommandEnvelope>() == ENVELOPE_SIZE);

impl Default for ActuatorCommandEnvelope {
    fn default() -> Self {
        Self {
            magic: ENVELOPE_MAGIC,
            version: PROTOCOL_VERSION,
            joint_id: 0,
            operation_mode: 8, // CiA 402 CyclicSynchronousPosition
            target_torque_nm: 0.0,
            target_velocity_rad_s: 0.0,
            target_position_rad: 0.0,
            proposal_hash: [0u8; 32],
            state_hash: [0u8; 32],
            nonce: [0u8; 32],
            context_id: [0u8; 32],
            expires_at_ns: 0,
            signature: [0u8; 64],
        }
    }
}

impl ActuatorCommandEnvelope {
    /// Constrói um novo envelope com assinatura zerada pronto para ser assinado com Ed25519.
    #[allow(clippy::too_many_arguments)]
    pub const fn new_unsigned(
        joint_id: u8,
        operation_mode: i8,
        target_torque_nm: f64,
        target_velocity_rad_s: f64,
        target_position_rad: f64,
        proposal_hash: [u8; 32],
        state_hash: [u8; 32],
        nonce: [u8; 32],
        context_id: [u8; 32],
        expires_at_ns: i64,
    ) -> Self {
        Self {
            magic: ENVELOPE_MAGIC,
            version: PROTOCOL_VERSION,
            joint_id,
            operation_mode,
            target_torque_nm,
            target_velocity_rad_s,
            target_position_rad,
            proposal_hash,
            state_hash,
            nonce,
            context_id,
            expires_at_ns,
            signature: [0u8; 64],
        }
    }

    /// Calcula o digest canônico BLAKE3 de 32 bytes coberto pela assinatura Ed25519 (zero alocação).
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(SHM_ENVELOPE_SIGNING_DOMAIN);
        hasher.update(&self.magic.to_le_bytes());
        hasher.update(&self.version.to_le_bytes());
        hasher.update(&[self.joint_id, self.operation_mode as u8]);
        hasher.update(&self.target_torque_nm.to_bits().to_le_bytes());
        hasher.update(&self.target_velocity_rad_s.to_bits().to_le_bytes());
        hasher.update(&self.target_position_rad.to_bits().to_le_bytes());
        hasher.update(&self.proposal_hash);
        hasher.update(&self.state_hash);
        hasher.update(&self.nonce);
        hasher.update(&self.context_id);
        hasher.update(&self.expires_at_ns.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Assina o envelope in-place com uma chave privada Ed25519.
    pub fn sign(&mut self, signing_key: &SigningKey) {
        let digest = self.signing_digest();
        let sig = signing_key.sign(&digest);
        self.signature = sig.to_bytes();
    }

    /// Verifica cabeçalho e assinatura Ed25519 de forma fail-closed (zero alocação).
    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), EnvelopeError> {
        self.validate_header()?;
        let digest = self.signing_digest();
        let sig = Signature::from_bytes(&self.signature);
        verifying_key
            .verify(&digest, &sig)
            .map_err(|_| EnvelopeError::InvalidSignature)
    }

    /// Valida número mágico, versão e faixa de `joint_id`.
    pub const fn validate_header(&self) -> Result<(), EnvelopeError> {
        if self.magic != ENVELOPE_MAGIC {
            return Err(EnvelopeError::InvalidMagic { found: self.magic });
        }
        if self.version != PROTOCOL_VERSION {
            return Err(EnvelopeError::UnsupportedVersion {
                found: self.version,
                expected: PROTOCOL_VERSION,
            });
        }
        if (self.joint_id as usize) >= DOF_COUNT {
            return Err(EnvelopeError::InvalidJointId {
                joint_id: self.joint_id,
            });
        }
        Ok(())
    }

    /// Serializa o envelope em little-endian determinístico de 232 bytes (zero alocação).
    pub fn to_bytes(&self) -> [u8; ENVELOPE_SIZE] {
        let mut buf = [0u8; ENVELOPE_SIZE];
        buf[0..4].copy_from_slice(&self.magic.to_le_bytes());
        buf[4..6].copy_from_slice(&self.version.to_le_bytes());
        buf[6] = self.joint_id;
        buf[7] = self.operation_mode as u8;
        buf[8..16].copy_from_slice(&self.target_torque_nm.to_bits().to_le_bytes());
        buf[16..24].copy_from_slice(&self.target_velocity_rad_s.to_bits().to_le_bytes());
        buf[24..32].copy_from_slice(&self.target_position_rad.to_bits().to_le_bytes());
        buf[32..64].copy_from_slice(&self.proposal_hash);
        buf[64..96].copy_from_slice(&self.state_hash);
        buf[96..128].copy_from_slice(&self.nonce);
        buf[128..160].copy_from_slice(&self.context_id);
        buf[160..168].copy_from_slice(&self.expires_at_ns.to_le_bytes());
        buf[168..232].copy_from_slice(&self.signature);
        buf
    }

    /// Desserializa um buffer de 232 bytes validando número mágico e versão (zero alocação).
    pub fn from_bytes(buf: &[u8; ENVELOPE_SIZE]) -> Result<Self, EnvelopeError> {
        let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if magic != ENVELOPE_MAGIC {
            return Err(EnvelopeError::InvalidMagic { found: magic });
        }
        let version = u16::from_le_bytes([buf[4], buf[5]]);
        if version != PROTOCOL_VERSION {
            return Err(EnvelopeError::UnsupportedVersion {
                found: version,
                expected: PROTOCOL_VERSION,
            });
        }
        let joint_id = buf[6];
        let operation_mode = buf[7] as i8;
        let target_torque_nm = f64::from_bits(u64::from_le_bytes(buf[8..16].try_into().unwrap()));
        let target_velocity_rad_s =
            f64::from_bits(u64::from_le_bytes(buf[16..24].try_into().unwrap()));
        let target_position_rad =
            f64::from_bits(u64::from_le_bytes(buf[24..32].try_into().unwrap()));
        let mut proposal_hash = [0u8; 32];
        proposal_hash.copy_from_slice(&buf[32..64]);
        let mut state_hash = [0u8; 32];
        state_hash.copy_from_slice(&buf[64..96]);
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&buf[96..128]);
        let mut context_id = [0u8; 32];
        context_id.copy_from_slice(&buf[128..160]);
        let expires_at_ns = i64::from_le_bytes(buf[160..168].try_into().unwrap());
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&buf[168..232]);

        Ok(Self {
            magic,
            version,
            joint_id,
            operation_mode,
            target_torque_nm,
            target_velocity_rad_s,
            target_position_rad,
            proposal_hash,
            state_hash,
            nonce,
            context_id,
            expires_at_ns,
            signature,
        })
    }
}
