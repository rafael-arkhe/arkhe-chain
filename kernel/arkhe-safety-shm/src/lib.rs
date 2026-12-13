//! Protocolo binário versionado e anel SPSC lock-free em memória compartilhada POSIX
//! (`ShmActuatorRing`) para a fronteira isolada entre `AuthorizedActionExecutor`
//! (`arkhe-kernel`, com `#![deny(unsafe_code)]`) e `arkhe-safety-daemon`.

pub mod envelope;
pub mod handshake;
pub mod ring;

pub use envelope::{
    joint_id_from_name, joint_name, ActuatorCommandEnvelope, EnvelopeError, CANONICAL_JOINT_NAMES,
    DOF_COUNT, ENVELOPE_MAGIC, ENVELOPE_SIZE, PROTOCOL_VERSION, SHM_ENVELOPE_SIGNING_DOMAIN,
};
pub use handshake::{ShmHandshakeRequest, ShmHandshakeResponse};
pub use ring::{
    ShmActuatorRing, ShmRingConsumer, ShmRingError, ShmRingProducer, DEFAULT_RING_CAPACITY,
    SHM_RING_MAGIC, SLOT_STRIDE,
};

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use std::os::unix::fs::PermissionsExt;

    fn temp_shm_path(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "arkhe-safety-shm-{tag}-{}-{nanos}.shm",
            std::process::id()
        ))
    }

    #[test]
    fn envelope_ed25519_sign_verify_and_tamper_detection() {
        let key = SigningKey::from_bytes(&[0x33; 32]);
        let vk = key.verifying_key();

        let mut env = ActuatorCommandEnvelope::new_unsigned(
            23, // left_hip_pitch
            8, 12.5, 1.25, 0.35, [1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32], 1_000_000,
        );
        env.sign(&key);
        assert!(env.verify(&vk).is_ok());

        let bytes = env.to_bytes();
        let decoded = ActuatorCommandEnvelope::from_bytes(&bytes).expect("decode");
        assert_eq!(decoded, env);
        assert!(decoded.verify(&vk).is_ok());

        // Qualquer adulteração de 1 byte deve falhar na verificação Ed25519.
        let mut tampered = decoded;
        tampered.target_torque_nm += 0.001;
        assert_eq!(tampered.verify(&vk), Err(EnvelopeError::InvalidSignature));

        let mut tampered_state = decoded;
        tampered_state.state_hash[0] ^= 0x01;
        assert_eq!(
            tampered_state.verify(&vk),
            Err(EnvelopeError::InvalidSignature)
        );
    }

    #[test]
    fn shm_ring_spsc_wraparound_and_full_detection() {
        let path = temp_shm_path("wrap");
        let consumer = ShmRingConsumer::create(&path, 8).expect("create consumer");
        let producer = ShmRingProducer::open(&path).expect("open producer");
        let key = SigningKey::from_bytes(&[0x77; 32]);
        let vk = key.verifying_key();

        // Preenche todos os 8 slots e confirma erro Full no 9º.
        for i in 0..8u8 {
            let mut env = ActuatorCommandEnvelope::new_unsigned(
                i,
                8,
                f64::from(i),
                0.5,
                0.1,
                [i; 32],
                [2u8; 32],
                [i; 32],
                [4u8; 32],
                99_999,
            );
            env.sign(&key);
            producer.try_push(&env).expect("push within capacity");
        }
        let extra = ActuatorCommandEnvelope::default();
        assert!(matches!(producer.try_push(&extra), Err(ShmRingError::Full)));

        // Drena 4 e insere mais 4 (wraparound).
        let mut buf = [ActuatorCommandEnvelope::default(); 4];
        let (n, corrupt) = consumer.drain_into(&mut buf);
        assert_eq!(n, 4);
        assert_eq!(corrupt, 0);
        for (i, item) in buf.iter().enumerate() {
            assert_eq!(item.joint_id, i as u8);
            assert!(item.verify(&vk).is_ok());
        }

        for i in 8..12u8 {
            let mut env = ActuatorCommandEnvelope::new_unsigned(
                i,
                8,
                f64::from(i),
                0.5,
                0.1,
                [i; 32],
                [2u8; 32],
                [i; 32],
                [4u8; 32],
                99_999,
            );
            env.sign(&key);
            producer.try_push(&env).expect("push after drain");
        }

        let mut rest = [ActuatorCommandEnvelope::default(); 16];
        let (n2, corrupt2) = consumer.drain_into(&mut rest);
        assert_eq!(n2, 8);
        assert_eq!(corrupt2, 0);
        for (idx, item) in rest[..n2].iter().enumerate() {
            assert_eq!(item.joint_id, (idx + 4) as u8);
            assert!(item.verify(&vk).is_ok());
        }
        assert!(consumer.is_empty());
    }

    #[test]
    fn shm_ring_rejects_world_readable_permissions() {
        let path = temp_shm_path("perms");
        let _consumer = ShmRingConsumer::create(&path, 8).expect("create consumer");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = ShmRingProducer::open(&path).err().expect("must fail");
        assert!(matches!(err, ShmRingError::InsecurePermissions { .. }));
    }
}
