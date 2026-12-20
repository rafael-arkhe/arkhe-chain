//! Adaptador operacional assíncrono de auditoria no host para ancoragem de frames
//! de telemetria de contenção assinados em hardware pela MCU de segurança (`CG-6`).
//!
//! Garantias:
//! - Executa de forma assíncrona no host (`tokio::sync::mpsc`) e NUNCA bloqueia o laço
//!   de controle de 1 kHz da MCU (`try_send`).
//! - Verifica a assinatura Ed25519 de hardware de cada [`SignedContainmentEventFrame`]
//!   antes de confirmar em `AKG-MMR-v2` ([`MmrWormGraph`]).
//! - Produz registros [`AnchoredContainmentAudit`] verificáveis de forma independente,
//!   pareando o frame assinado pela MCU, o resumo opcional do recibo de autorização de
//!   `arkhe-kernel` e uma [`InclusionProof`] `AKG-MMR-v2` de tamanho O(log N).

use arkhe_safety_core::{SignedContainmentEventFrame, CONTAINMENT_EVENT_FRAME_BYTES};
use arkhe_wormgraph::akg_mmr::{
    verify_inclusion_proof, Digest32, InclusionProof, MmrWormGraph, WorkloadAttestationKind,
    WorkloadIdentity,
};
use ed25519_dalek::VerifyingKey;
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};

/// Envelope de auditoria enviado pela ponte do host ao worker assíncrono do WormGraph.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McuAuditEnvelope {
    pub signed_frame: SignedContainmentEventFrame,
    pub authorization_receipt_digest: Option<[u8; 32]>,
}

/// Registro de auditoria persistente e verificável ancorado em `evidence/arkhe-wormgraph` (`AKG-MMR-v2`).
#[derive(Debug, Clone)]
pub struct AnchoredContainmentAudit {
    pub leaf_index: usize,
    pub record_hash: [u8; 32],
    pub mmr_root: [u8; 32],
    pub inclusion_proof: InclusionProof,
    pub signed_frame: SignedContainmentEventFrame,
    pub authorization_receipt_digest: Option<[u8; 32]>,
}

/// Bytes canônicos de payload confirmados em `MmrWormGraph` para um frame de contenção assinado pela MCU.
pub fn encode_wormgraph_payload(envelope: &McuAuditEnvelope) -> Vec<u8> {
    let mut payload = Vec::with_capacity(16 + CONTAINMENT_EVENT_FRAME_BYTES + 64 + 33);
    payload.extend_from_slice(b"AKG:MCU:AUDIT:v1");
    payload.extend_from_slice(&envelope.signed_frame.frame.to_bytes());
    payload.extend_from_slice(&envelope.signed_frame.mcu_signature);
    match envelope.authorization_receipt_digest {
        Some(digest) => {
            payload.push(1);
            payload.extend_from_slice(&digest);
        }
        None => {
            payload.push(0);
        }
    }
    payload
}

/// Verifica de forma independente a assinatura Ed25519 de hardware da MCU E a prova
/// de inclusão `AKG-MMR-v2` de um registro [`AnchoredContainmentAudit`] (`CG-6`).
pub fn verify_anchored_audit(
    mcu_verifying_key: &VerifyingKey,
    anchored: &AnchoredContainmentAudit,
) -> Result<(), String> {
    if !anchored.signed_frame.verify(mcu_verifying_key) {
        return Err("MCU Ed25519 signature verification failed".into());
    }
    if !verify_inclusion_proof(
        &anchored.record_hash,
        &anchored.inclusion_proof,
        &anchored.mmr_root,
    ) {
        return Err("AKG-MMR-v2 inclusion proof verification failed".into());
    }
    Ok(())
}

/// Armazenamento interno de WormGraph contendo registros de contenção da MCU ancorados.
#[derive(Debug, Default)]
pub struct McuAuditStore {
    graph: MmrWormGraph,
    anchored: Vec<AnchoredContainmentAudit>,
    rejected_invalid_signatures: u64,
}

impl McuAuditStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Verifica e ancora um único frame de evento de contenção da MCU em `AKG-MMR-v2`.
    pub fn anchor_verified(
        &mut self,
        mcu_verifying_key: &VerifyingKey,
        envelope: McuAuditEnvelope,
    ) -> Result<AnchoredContainmentAudit, String> {
        if !envelope.signed_frame.verify(mcu_verifying_key) {
            self.rejected_invalid_signatures = self.rejected_invalid_signatures.saturating_add(1);
            return Err("rejected MCU containment frame with invalid Ed25519 signature".into());
        }

        let payload = encode_wormgraph_payload(&envelope);
        let mcu_key_digest = Digest32(mcu_verifying_key.to_bytes());
        let workload_identity = WorkloadIdentity::new(
            format!("urn:arkhe:mcu-safety:{}", mcu_key_digest.to_hex()),
            mcu_key_digest,
            None,
            WorkloadAttestationKind::Tee,
            Digest32::blake3(
                b"AKG:MCU:FRAME-SIG:v1\0",
                &envelope.signed_frame.mcu_signature,
            ),
        )
        .map_err(|e| format!("invalid MCU workload identity: {e}"))?;
        let leaf_index = self.graph.len();
        let record_hash = self
            .graph
            .append(
                workload_identity,
                payload,
                envelope.signed_frame.frame.mcu_uptime_ms,
            )
            .map_err(|e| format!("failed to append MCU audit node with workload identity: {e}"))?;
        let mmr_root = self.graph.root();
        let inclusion_proof = self
            .graph
            .generate_proof(leaf_index)
            .map_err(|e| format!("failed to generate AKG-MMR-v2 inclusion proof: {e:?}"))?;

        let record = AnchoredContainmentAudit {
            leaf_index,
            record_hash,
            mmr_root,
            inclusion_proof,
            signed_frame: envelope.signed_frame,
            authorization_receipt_digest: envelope.authorization_receipt_digest,
        };
        self.anchored.push(record.clone());
        Ok(record)
    }

    pub fn graph(&self) -> &MmrWormGraph {
        &self.graph
    }

    pub fn anchored_records(&self) -> &[AnchoredContainmentAudit] {
        &self.anchored
    }

    pub fn rejected_invalid_signatures(&self) -> u64 {
        self.rejected_invalid_signatures
    }

    /// Gera uma nova prova de inclusão contra a raiz MMR mais recente para qualquer folha já ancorada.
    pub fn generate_latest_proof(
        &self,
        leaf_index: usize,
    ) -> Result<(InclusionProof, [u8; 32]), String> {
        let proof = self
            .graph
            .generate_proof(leaf_index)
            .map_err(|e| format!("failed to generate proof for leaf {leaf_index}: {e:?}"))?;
        Ok((proof, self.graph.root()))
    }
}

/// Sink assíncrono não bloqueante de auditoria no host que drena frames assinados pela MCU
/// para `evidence/arkhe-wormgraph` sem bloquear o laço de controle de 1 kHz (`CG-6`).
pub struct McuContainmentAuditSink {
    tx: mpsc::Sender<McuAuditEnvelope>,
    store: Arc<RwLock<McuAuditStore>>,
    worker: tokio::task::JoinHandle<()>,
}

impl McuContainmentAuditSink {
    /// Inicia um worker assíncrono em segundo plano que verifica assinaturas Ed25519 da MCU
    /// e ancora frames em `MmrWormGraph` (`AKG-MMR-v2`).
    pub fn spawn(mcu_verifying_key: VerifyingKey, channel_capacity: usize) -> Self {
        let (tx, mut rx) = mpsc::channel::<McuAuditEnvelope>(channel_capacity.max(1));
        let store = Arc::new(RwLock::new(McuAuditStore::new()));
        let store_bg = Arc::clone(&store);

        let worker = tokio::spawn(async move {
            while let Some(envelope) = rx.recv().await {
                let mut guard = store_bg.write().await;
                let _ = guard.anchor_verified(&mcu_verifying_key, envelope);
            }
        });

        Self { tx, store, worker }
    }

    /// Enfileiramento não bloqueante pela ponte do host (`try_send` nunca aguarda nem bloqueia laços de 1 kHz).
    #[allow(clippy::result_large_err)]
    pub fn try_enqueue(
        &self,
        signed_frame: SignedContainmentEventFrame,
        authorization_receipt_digest: Option<[u8; 32]>,
    ) -> Result<(), mpsc::error::TrySendError<McuAuditEnvelope>> {
        self.tx.try_send(McuAuditEnvelope {
            signed_frame,
            authorization_receipt_digest,
        })
    }

    /// Referência somente leitura para inspecionar registros ancorados e provas MMR.
    pub fn store(&self) -> Arc<RwLock<McuAuditStore>> {
        Arc::clone(&self.store)
    }

    /// Fecha o canal e aguarda a ancoragem de todos os frames de contenção enfileirados.
    pub async fn flush_and_shutdown(self) -> Arc<RwLock<McuAuditStore>> {
        drop(self.tx);
        let _ = self.worker.await;
        self.store
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_safety_core::{ContainmentEventFrame, ContainmentEventKind, WatchdogStage};
    use ed25519_dalek::SigningKey;

    #[tokio::test]
    async fn cg6_async_wormgraph_sink_anchors_signed_mcu_frames_with_valid_mmr_proofs() {
        let mcu_key = SigningKey::from_bytes(&[0x55u8; 32]);
        let mcu_vk = mcu_key.verifying_key();

        let sink = McuContainmentAuditSink::spawn(mcu_vk, 32);

        let kinds = [
            ContainmentEventKind::AuthorityViolation,
            ContainmentEventKind::ClampActivated,
            ContainmentEventKind::WatchdogTransition,
            ContainmentEventKind::EStopTripped,
        ];

        for (i, kind) in kinds.iter().enumerate() {
            let frame = ContainmentEventFrame {
                seq: (i + 1) as u64,
                mcu_uptime_ms: (i as u64 + 1) * 10,
                kind: *kind,
                stage: WatchdogStage::ActiveStop,
                estop_tripped: *kind == ContainmentEventKind::EStopTripped,
                contactor_energized: *kind != ContainmentEventKind::EStopTripped,
                joint_index: i as u8,
                detail_code: 1,
                clamped_torque_milli_nm: 30_000,
                clamped_velocity_milli_radps: 0,
                intent_digest: [0x99; 32],
            };
            let signed = SignedContainmentEventFrame::sign(frame, &mcu_key);
            sink.try_enqueue(signed, Some([0xAB; 32]))
                .expect("non-blocking enqueue must succeed");
        }

        // Enfileira também um frame forjado assinado por chave incorreta -> rejeição fail-closed.
        let wrong_key = SigningKey::from_bytes(&[0xEEu8; 32]);
        let forged = SignedContainmentEventFrame::sign(
            ContainmentEventFrame {
                seq: 99,
                mcu_uptime_ms: 999,
                kind: ContainmentEventKind::AuthorityViolation,
                stage: WatchdogStage::Nominal,
                estop_tripped: false,
                contactor_energized: true,
                joint_index: 0,
                detail_code: 0,
                clamped_torque_milli_nm: 0,
                clamped_velocity_milli_radps: 0,
                intent_digest: [0u8; 32],
            },
            &wrong_key,
        );
        sink.try_enqueue(forged, None).unwrap();

        let store = sink.flush_and_shutdown().await;
        let guard = store.read().await;
        assert_eq!(guard.anchored_records().len(), 4);
        assert_eq!(guard.rejected_invalid_signatures(), 1);
        assert!(guard.graph().verify_chain().is_ok());

        for anchored in guard.anchored_records() {
            assert!(verify_anchored_audit(&mcu_vk, anchored).is_ok());
            let (latest_proof, latest_root) = guard
                .generate_latest_proof(anchored.leaf_index)
                .expect("latest proof");
            assert!(verify_inclusion_proof(
                &anchored.record_hash,
                &latest_proof,
                &latest_root
            ));
        }
    }

    #[test]
    fn mcu_audit_signing_message_parity_matches_92_byte_wire_contract() {
        use arkhe_safety_core::MCU_EVENT_SIGNING_DOMAIN;

        let frame = ContainmentEventFrame {
            seq: 11,
            mcu_uptime_ms: 2_048,
            kind: ContainmentEventKind::EStopTripped,
            stage: WatchdogStage::DeEnergized,
            estop_tripped: true,
            contactor_energized: false,
            joint_index: 3,
            detail_code: 0xE501,
            clamped_torque_milli_nm: 0,
            clamped_velocity_milli_radps: 0,
            intent_digest: [0x7E; 32],
        };
        let frame_bytes = frame.to_bytes();
        assert_eq!(frame_bytes.len(), 72);

        let mut expected_msg = [0u8; 92];
        expected_msg[..20].copy_from_slice(b"AKG:MCU:CONTAIN:v1\0\0");
        expected_msg[20..].copy_from_slice(&frame_bytes);

        let actual_msg = SignedContainmentEventFrame::signing_message(&frame);
        assert_eq!(MCU_EVENT_SIGNING_DOMAIN, b"AKG:MCU:CONTAIN:v1\0\0");
        assert_eq!(actual_msg, expected_msg);

        let mcu_key = SigningKey::from_bytes(&[0x55u8; 32]);
        let signed = SignedContainmentEventFrame::sign(frame, &mcu_key);
        let mut store = McuAuditStore::new();
        let anchored = store
            .anchor_verified(
                &mcu_key.verifying_key(),
                McuAuditEnvelope {
                    signed_frame: signed,
                    authorization_receipt_digest: Some([0x12; 32]),
                },
            )
            .expect("valid signed frame must anchor");
        assert!(verify_anchored_audit(&mcu_key.verifying_key(), &anchored).is_ok());
    }
}
