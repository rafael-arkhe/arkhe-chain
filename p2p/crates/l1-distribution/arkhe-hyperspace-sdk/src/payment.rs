use arkhe_core::Digest32;
use arkhe_crypto::{
    MlDsa65KeyPair, MlDsa65PublicKey, MlDsa65Signature, TrustRootRegistry, MLDSA65_PUBLIC_KEY_LEN,
    MLDSA65_SIGNATURE_LEN,
};
#[cfg(feature = "legacy-evm-secp256k1")]
use k256::ecdsa::{RecoveryId, Signature as Secp256k1Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha3::{Digest as Sha3Digest, Keccak256};

pub const SETTLEMENT_DOMAIN: &[u8] = b"arkhe.hyperspace.payment_settlement.v2";
#[cfg(feature = "legacy-evm-secp256k1")]
const EIP191_PREFIX_32: &[u8] = b"\x19Ethereum Signed Message:\n32";

/// Vinculação do canal de pagamento ao contrato EVM `PaymentChannel.sol`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvmBinding {
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub channel_id: [u8; 32],
    pub sender_address: [u8; 20],
    pub sender_pubkey_hash: [u8; 32],
    pub creation_nonce: u64,
}

/// Envelope EIP-191 secp256k1 legado compatível com o fluxo anterior de assinatura dupla.
#[cfg(feature = "legacy-evm-secp256k1")]
#[deprecated(
    note = "Fluxo secp256k1 legado; utilize provas zkVM sobre ML-DSA-65 em PaymentChannel.sol::settleWithProof"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvmSettlementEnvelope {
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub channel_id: [u8; 32],
    pub sender_address: [u8; 20],
    /// `keccak256(abi.encode(verifying_contract, chain_id, channel_id, amount, nonce))`
    pub settlement_hash: [u8; 32],
    /// `keccak256("\x19Ethereum Signed Message:\n32" || settlement_hash)`
    pub eth_signed_message_hash: [u8; 32],
    /// Assinatura secp256k1 de 65 bytes (`r || s || v`) com normalização EIP-2 low-s e `v` em `{27, 28}`.
    pub signature: Vec<u8>,
}

/// Deriva o endereço Ethereum de 20 bytes a partir de uma chave pública secp256k1.
#[cfg(feature = "legacy-evm-secp256k1")]
#[deprecated(
    note = "Fluxo secp256k1 legado; utilize provas zkVM sobre ML-DSA-65 em PaymentChannel.sol::settleWithProof"
)]
pub fn ethereum_address_from_verifying_key(verifying_key: &VerifyingKey) -> [u8; 20] {
    let encoded = verifying_key.to_sec1_point(false);
    let uncompressed = &encoded.as_bytes()[1..]; // remove prefixo 0x04
    let hash = Keccak256::digest(uncompressed);
    let mut address = [0u8; 20];
    address.copy_from_slice(&hash[12..32]);
    address
}

/// Calcula `keccak256(abi.encode(chain_id, verifying_contract, sender, recipient, sender_pubkey_hash, creation_nonce))`
/// idêntico a `PaymentChannel.sol::openChannel` (layout canônico de 192 bytes).
pub fn compute_evm_channel_id(
    chain_id: u64,
    verifying_contract: [u8; 20],
    sender: [u8; 20],
    recipient: [u8; 20],
    sender_pubkey_hash: [u8; 32],
    creation_nonce: u64,
) -> [u8; 32] {
    let mut buf = [0u8; 192];
    buf[24..32].copy_from_slice(&chain_id.to_be_bytes());
    buf[44..64].copy_from_slice(&verifying_contract);
    buf[76..96].copy_from_slice(&sender);
    buf[108..128].copy_from_slice(&recipient);
    buf[128..160].copy_from_slice(&sender_pubkey_hash);
    buf[184..192].copy_from_slice(&creation_nonce.to_be_bytes());
    Keccak256::digest(buf).into()
}

/// Calcula `keccak256(abi.encode(verifying_contract, chain_id, channel_id, amount, nonce))`
/// para envelopes secp256k1 legados.
#[cfg(feature = "legacy-evm-secp256k1")]
#[deprecated(
    note = "Fluxo secp256k1 legado; utilize provas zkVM sobre ML-DSA-65 em PaymentChannel.sol::settleWithProof"
)]
pub fn compute_evm_settlement_hash(
    verifying_contract: [u8; 20],
    chain_id: u64,
    channel_id: [u8; 32],
    cumulative_amount: u64,
    nonce: u64,
) -> [u8; 32] {
    let mut buf = [0u8; 160];
    buf[12..32].copy_from_slice(&verifying_contract);
    buf[56..64].copy_from_slice(&chain_id.to_be_bytes());
    buf[64..96].copy_from_slice(&channel_id);
    buf[120..128].copy_from_slice(&cumulative_amount.to_be_bytes());
    buf[152..160].copy_from_slice(&nonce.to_be_bytes());
    Keccak256::digest(buf).into()
}

/// Calcula o resumo EIP-191 `keccak256("\x19Ethereum Signed Message:\n32" || settlement_hash)`.
#[cfg(feature = "legacy-evm-secp256k1")]
#[deprecated(
    note = "Fluxo secp256k1 legado; utilize provas zkVM sobre ML-DSA-65 em PaymentChannel.sol::settleWithProof"
)]
pub fn compute_eth_signed_message_hash(settlement_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(EIP191_PREFIX_32);
    hasher.update(settlement_hash);
    hasher.finalize().into()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentChannel {
    pub channel_id: Digest32,
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub sender: String,
    pub sender_pubkey: MlDsa65PublicKey,
    pub recipient: String,
    pub total_deposit: u64,
    pub settled_amount: u64,
    pub nonce: u64,
    pub is_closed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evm_binding: Option<EvmBinding>,
}

impl PaymentChannel {
    pub fn new(
        sender: String,
        sender_pubkey: MlDsa65PublicKey,
        recipient: String,
        deposit: u64,
    ) -> Self {
        Self::new_with_domain(sender, sender_pubkey, recipient, deposit, 0, [0u8; 20])
    }

    pub fn new_with_domain(
        sender: String,
        sender_pubkey: MlDsa65PublicKey,
        recipient: String,
        deposit: u64,
        chain_id: u64,
        verifying_contract: [u8; 20],
    ) -> Self {
        let mut id_input = Vec::new();
        id_input.extend_from_slice(&chain_id.to_be_bytes());
        id_input.push(b':');
        id_input.extend_from_slice(&verifying_contract);
        id_input.push(b':');
        id_input.extend_from_slice(sender.as_bytes());
        id_input.push(b':');
        id_input.extend_from_slice(&sender_pubkey.key_bytes);
        id_input.push(b':');
        id_input.extend_from_slice(recipient.as_bytes());
        id_input.push(b':');
        id_input.extend_from_slice(&deposit.to_be_bytes());
        let channel_id = arkhe_core::hash_blake3(&id_input);

        Self {
            channel_id,
            chain_id,
            verifying_contract,
            sender,
            sender_pubkey,
            recipient,
            total_deposit: deposit,
            settled_amount: 0,
            nonce: 0,
            is_closed: false,
            evm_binding: None,
        }
    }

    /// Cria um canal vinculado ao `channel_id`, `chain_id` e `verifying_contract` on-chain
    /// para emissão de recibos duplamente assinados (ML-DSA-65 + secp256k1 EIP-191).
    pub fn new_with_evm_binding(
        sender: String,
        sender_pubkey: MlDsa65PublicKey,
        recipient: String,
        deposit: u64,
        evm_binding: EvmBinding,
    ) -> Self {
        let channel_id = Digest32::new(evm_binding.channel_id);
        let chain_id = evm_binding.chain_id;
        let verifying_contract = evm_binding.verifying_contract;
        Self {
            channel_id,
            chain_id,
            verifying_contract,
            sender,
            sender_pubkey,
            recipient,
            total_deposit: deposit,
            settled_amount: 0,
            nonce: 0,
            is_closed: false,
            evm_binding: Some(evm_binding),
        }
    }

    /// Vincula um canal recém-criado (`nonce == 0`) a um canal EVM on-chain.
    pub fn bind_evm(&mut self, evm_binding: EvmBinding) -> Result<(), ChannelError> {
        if self.is_closed {
            return Err(ChannelError::ChannelClosed);
        }
        if self.nonce != 0 {
            return Err(ChannelError::ChannelAlreadyActive);
        }
        self.channel_id = Digest32::new(evm_binding.channel_id);
        self.chain_id = evm_binding.chain_id;
        self.verifying_contract = evm_binding.verifying_contract;
        self.evm_binding = Some(evm_binding);
        Ok(())
    }

    /// Emite um pagamento incremental usando aritmética verificada `u64` e assina o payload
    /// canônico com o par de chaves ML-DSA-65 do remetente.
    pub fn stream_payment(
        &mut self,
        amount: u64,
        sender_keypair: &MlDsa65KeyPair,
    ) -> Result<StreamingSettlement, ChannelError> {
        let (next_settled, next_nonce) = self.prepare_next_state(amount, sender_keypair)?;

        let canonical_payload = StreamingSettlement::canonical_payload(
            self.chain_id,
            &self.verifying_contract,
            &self.channel_id,
            next_settled,
            next_nonce,
        );
        let settlement_digest = arkhe_core::hash_blake3(&canonical_payload);
        let signature = sender_keypair.sign(&canonical_payload);

        self.settled_amount = next_settled;
        self.nonce = next_nonce;

        Ok(StreamingSettlement {
            chain_id: self.chain_id,
            verifying_contract: self.verifying_contract,
            channel_id: self.channel_id,
            cumulative_amount: self.settled_amount,
            nonce: self.nonce,
            settlement_digest,
            sender_pubkey: sender_keypair.public.clone(),
            signature,
            #[cfg(feature = "legacy-evm-secp256k1")]
            evm_envelope: None,
        })
    }

    /// Emite um pagamento incremental com assinatura dupla legada: ML-DSA-65 (verificação P2P
    /// pós-quântica) e envelope EIP-191 secp256k1 (`k256`).
    #[cfg(feature = "legacy-evm-secp256k1")]
    #[deprecated(
        note = "Fluxo secp256k1 legado; utilize stream_payment com provas zkVM sobre ML-DSA-65"
    )]
    #[allow(deprecated)]
    pub fn stream_dual_signed_payment(
        &mut self,
        amount: u64,
        sender_keypair: &MlDsa65KeyPair,
        evm_signing_key: &SigningKey,
    ) -> Result<StreamingSettlement, ChannelError> {
        let (next_settled, next_nonce) = self.prepare_next_state(amount, sender_keypair)?;

        let binding = self
            .evm_binding
            .as_ref()
            .ok_or(ChannelError::MissingEvmBinding)?;
        let derived_sender = ethereum_address_from_verifying_key(evm_signing_key.verifying_key());
        if derived_sender != binding.sender_address {
            return Err(ChannelError::UntrustedSender);
        }
        let evm_envelope =
            Self::sign_evm_envelope(binding, next_settled, next_nonce, evm_signing_key)?;

        let canonical_payload = StreamingSettlement::canonical_payload(
            self.chain_id,
            &self.verifying_contract,
            &self.channel_id,
            next_settled,
            next_nonce,
        );
        let settlement_digest = arkhe_core::hash_blake3(&canonical_payload);
        let signature = sender_keypair.sign(&canonical_payload);

        self.settled_amount = next_settled;
        self.nonce = next_nonce;

        Ok(StreamingSettlement {
            chain_id: self.chain_id,
            verifying_contract: self.verifying_contract,
            channel_id: self.channel_id,
            cumulative_amount: self.settled_amount,
            nonce: self.nonce,
            settlement_digest,
            sender_pubkey: sender_keypair.public.clone(),
            signature,
            evm_envelope: Some(evm_envelope),
        })
    }

    fn prepare_next_state(
        &self,
        amount: u64,
        sender_keypair: &MlDsa65KeyPair,
    ) -> Result<(u64, u64), ChannelError> {
        if self.is_closed {
            return Err(ChannelError::ChannelClosed);
        }
        if sender_keypair.public != self.sender_pubkey {
            return Err(ChannelError::UntrustedSender);
        }

        let next_settled = self
            .settled_amount
            .checked_add(amount)
            .ok_or(ChannelError::ArithmeticOverflow)?;
        if next_settled > self.total_deposit {
            return Err(ChannelError::InsufficientFunds);
        }
        let next_nonce = self
            .nonce
            .checked_add(1)
            .ok_or(ChannelError::ArithmeticOverflow)?;

        Ok((next_settled, next_nonce))
    }

    #[cfg(feature = "legacy-evm-secp256k1")]
    #[allow(deprecated)]
    fn sign_evm_envelope(
        binding: &EvmBinding,
        cumulative_amount: u64,
        nonce: u64,
        signing_key: &SigningKey,
    ) -> Result<EvmSettlementEnvelope, ChannelError> {
        let settlement_hash = compute_evm_settlement_hash(
            binding.verifying_contract,
            binding.chain_id,
            binding.channel_id,
            cumulative_amount,
            nonce,
        );
        let eth_signed_message_hash = compute_eth_signed_message_hash(&settlement_hash);

        let (sig, rec_id) = signing_key.sign_prehash_recoverable(&eth_signed_message_hash);

        // Garante normalização EIP-2 low-s antes de serializar.
        let normalized = sig.normalize_s();
        let (low_s_sig, final_rec_id) = if normalized != sig {
            let flipped = RecoveryId::new(!rec_id.is_y_odd(), rec_id.is_x_reduced());
            (normalized, flipped)
        } else {
            (sig, rec_id)
        };

        let mut sig_bytes = Vec::with_capacity(65);
        sig_bytes.extend_from_slice(&low_s_sig.to_bytes());
        sig_bytes.push(final_rec_id.to_byte() + 27);

        Ok(EvmSettlementEnvelope {
            chain_id: binding.chain_id,
            verifying_contract: binding.verifying_contract,
            channel_id: binding.channel_id,
            sender_address: binding.sender_address,
            settlement_hash,
            eth_signed_message_hash,
            signature: sig_bytes,
        })
    }

    pub fn close(&mut self) {
        self.is_closed = true;
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(deprecated)]
pub struct StreamingSettlement {
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub channel_id: Digest32,
    pub cumulative_amount: u64,
    pub nonce: u64,
    pub settlement_digest: Digest32,
    pub sender_pubkey: MlDsa65PublicKey,
    pub signature: MlDsa65Signature,
    #[cfg(feature = "legacy-evm-secp256k1")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evm_envelope: Option<EvmSettlementEnvelope>,
}

impl StreamingSettlement {
    /// Retorna os bytes canônicos com separação de domínio assinados pelo remetente.
    pub fn canonical_payload(
        chain_id: u64,
        verifying_contract: &[u8; 20],
        channel_id: &Digest32,
        cumulative_amount: u64,
        nonce: u64,
    ) -> Vec<u8> {
        let mut payload = Vec::with_capacity(SETTLEMENT_DOMAIN.len() + 8 + 20 + 32 + 8 + 8);
        payload.extend_from_slice(SETTLEMENT_DOMAIN);
        payload.extend_from_slice(&chain_id.to_be_bytes());
        payload.extend_from_slice(verifying_contract);
        payload.extend_from_slice(channel_id.as_bytes());
        payload.extend_from_slice(&cumulative_amount.to_be_bytes());
        payload.extend_from_slice(&nonce.to_be_bytes());
        payload
    }

    /// Verifica o resumo da liquidação, a assinatura ML-DSA-65 contra um
    /// [`TrustRootRegistry`] fixado e, quando presente, o envelope secp256k1 EIP-191.
    pub fn verify_offline(&self, trust_roots: &TrustRootRegistry) -> Result<(), ChannelError> {
        let canonical = Self::canonical_payload(
            self.chain_id,
            &self.verifying_contract,
            &self.channel_id,
            self.cumulative_amount,
            self.nonce,
        );
        let expected_digest = arkhe_core::hash_blake3(&canonical);
        if self.settlement_digest != expected_digest {
            return Err(ChannelError::InvalidSettlementDigest);
        }
        if self.sender_pubkey.key_bytes.len() != MLDSA65_PUBLIC_KEY_LEN
            || self.signature.sig_bytes.len() != MLDSA65_SIGNATURE_LEN
        {
            return Err(ChannelError::InvalidSignature);
        }
        trust_roots
            .verify_mldsa65(&self.sender_pubkey, &canonical, &self.signature)
            .map_err(|e| match e {
                arkhe_crypto::CryptoError::UntrustedKey => ChannelError::UntrustedSender,
                _ => ChannelError::InvalidSignature,
            })?;

        #[cfg(feature = "legacy-evm-secp256k1")]
        #[allow(deprecated)]
        if let Some(envelope) = &self.evm_envelope {
            self.verify_evm_envelope(envelope)?;
        }

        Ok(())
    }

    /// Verifica o envelope EIP-191 secp256k1 (hash de liquidação, low-s EIP-2 e recuperação de endereço).
    #[cfg(feature = "legacy-evm-secp256k1")]
    #[deprecated(
        note = "Fluxo secp256k1 legado; utilize provas zkVM sobre ML-DSA-65 em PaymentChannel.sol::settleWithProof"
    )]
    #[allow(deprecated)]
    pub fn verify_evm_envelope(
        &self,
        envelope: &EvmSettlementEnvelope,
    ) -> Result<(), ChannelError> {
        if envelope.channel_id != *self.channel_id.as_bytes() {
            return Err(ChannelError::InvalidEvmEnvelope);
        }

        let expected_settlement_hash = compute_evm_settlement_hash(
            envelope.verifying_contract,
            envelope.chain_id,
            envelope.channel_id,
            self.cumulative_amount,
            self.nonce,
        );
        if envelope.settlement_hash != expected_settlement_hash {
            return Err(ChannelError::InvalidEvmEnvelope);
        }

        let expected_eth_hash = compute_eth_signed_message_hash(&expected_settlement_hash);
        if envelope.eth_signed_message_hash != expected_eth_hash {
            return Err(ChannelError::InvalidEvmEnvelope);
        }

        if envelope.signature.len() != 65 {
            return Err(ChannelError::InvalidEvmSignature);
        }
        let v = envelope.signature[64];
        if v != 27 && v != 28 {
            return Err(ChannelError::InvalidEvmSignature);
        }
        let rec_id = RecoveryId::from_byte(v - 27).ok_or(ChannelError::InvalidEvmSignature)?;
        let sig = Secp256k1Signature::from_slice(&envelope.signature[..64])
            .map_err(|_| ChannelError::InvalidEvmSignature)?;

        // Rejeita assinaturas maleáveis (high-s) conforme EIP-2.
        if sig.normalize_s() != sig {
            return Err(ChannelError::InvalidEvmSignature);
        }

        let recovered_key = VerifyingKey::recover_from_prehash(&expected_eth_hash, &sig, rec_id)
            .map_err(|_| ChannelError::InvalidEvmSignature)?;
        let recovered_address = ethereum_address_from_verifying_key(&recovered_key);
        if recovered_address != envelope.sender_address {
            return Err(ChannelError::InvalidEvmSignature);
        }

        Ok(())
    }

    /// Verifica a liquidação offline contra uma única chave pública esperada do remetente.
    pub fn verify_against_key(
        &self,
        expected_sender_pubkey: &MlDsa65PublicKey,
    ) -> Result<(), ChannelError> {
        let mut registry = TrustRootRegistry::new();
        registry
            .register_mldsa65(expected_sender_pubkey.clone())
            .map_err(|_| ChannelError::UntrustedSender)?;
        self.verify_offline(&registry)
    }
}

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum ChannelError {
    #[error("O canal está fechado")]
    ChannelClosed,
    #[error("Saldo insuficiente no canal")]
    InsufficientFunds,
    #[error("Estouro aritmético no cálculo de saldo ou nonce do canal")]
    ArithmeticOverflow,
    #[error("Chave pública do remetente não confiável ou incompatível com o canal")]
    UntrustedSender,
    #[error("Resumo criptográfico da liquidação inválido")]
    InvalidSettlementDigest,
    #[error("Assinatura ML-DSA-65 da liquidação inválida")]
    InvalidSignature,
    #[cfg(feature = "legacy-evm-secp256k1")]
    #[error("Vinculação EVM ausente no canal de pagamento")]
    MissingEvmBinding,
    #[error("Não é possível alterar a vinculação EVM após o início dos pagamentos")]
    ChannelAlreadyActive,
    #[cfg(feature = "legacy-evm-secp256k1")]
    #[error("Envelope de liquidação EVM inconsistente com o estado do recibo")]
    InvalidEvmEnvelope,
    #[cfg(feature = "legacy-evm-secp256k1")]
    #[error("Assinatura secp256k1 EIP-191 do envelope EVM inválida")]
    InvalidEvmSignature,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_streaming_payment_signed_and_verified_offline() {
        let sender_kp = MlDsa65KeyPair::generate();
        let other_kp = MlDsa65KeyPair::generate();
        let mut trust_roots = TrustRootRegistry::new();
        trust_roots
            .register_mldsa65(sender_kp.public.clone())
            .unwrap();

        let verifying_contract = [0x42u8; 20];
        let mut chan = PaymentChannel::new_with_domain(
            "agent_alice".into(),
            sender_kp.public.clone(),
            "worker_bob".into(),
            1000,
            31337,
            verifying_contract,
        );
        let s1 = chan.stream_payment(200, &sender_kp).unwrap();
        assert_eq!(s1.cumulative_amount, 200);
        #[cfg(feature = "legacy-evm-secp256k1")]
        assert!(s1.evm_envelope.is_none());
        assert!(s1.verify_offline(&trust_roots).is_ok());

        let s2 = chan.stream_payment(300, &sender_kp).unwrap();
        assert_eq!(s2.cumulative_amount, 500);
        assert_eq!(s2.nonce, 2);
        assert!(s2.verify_offline(&trust_roots).is_ok());

        // Tampering with cumulative_amount fails verification
        let mut tampered = s2.clone();
        tampered.cumulative_amount = 999;
        assert_eq!(
            tampered.verify_offline(&trust_roots),
            Err(ChannelError::InvalidSettlementDigest)
        );

        // Tampering with chain_id fails verification
        let mut wrong_chain = s2.clone();
        wrong_chain.chain_id = 1;
        assert_eq!(
            wrong_chain.verify_offline(&trust_roots),
            Err(ChannelError::InvalidSettlementDigest)
        );

        // Tampering with verifying_contract fails verification
        let mut wrong_contract = s2.clone();
        wrong_contract.verifying_contract = [0x99u8; 20];
        assert_eq!(
            wrong_contract.verify_offline(&trust_roots),
            Err(ChannelError::InvalidSettlementDigest)
        );

        // Wrong keypair cannot stream on this channel
        assert_eq!(
            chan.stream_payment(10, &other_kp),
            Err(ChannelError::UntrustedSender)
        );

        // Unpinned key fails offline verification
        let empty_roots = TrustRootRegistry::new();
        assert_eq!(
            s2.verify_offline(&empty_roots),
            Err(ChannelError::UntrustedSender)
        );
    }

    #[test]
    fn test_streaming_payment_rejects_u64_overflow() {
        let sender_kp = MlDsa65KeyPair::generate();
        let mut chan = PaymentChannel::new(
            "agent_alice".into(),
            sender_kp.public.clone(),
            "worker_bob".into(),
            u64::MAX,
        );
        chan.stream_payment(u64::MAX - 10, &sender_kp).unwrap();
        let err = chan.stream_payment(20, &sender_kp).unwrap_err();
        assert_eq!(err, ChannelError::ArithmeticOverflow);
        assert_eq!(chan.settled_amount, u64::MAX - 10);
        assert_eq!(chan.nonce, 1);

        // Nonce overflow check
        chan.nonce = u64::MAX;
        let nonce_err = chan.stream_payment(1, &sender_kp).unwrap_err();
        assert_eq!(nonce_err, ChannelError::ArithmeticOverflow);
        assert_eq!(chan.nonce, u64::MAX);
    }

    #[test]
    fn test_channel_id_matches_payment_channel_sol_and_rejects_unknown_fields() {
        let chain_id: u64 = 31337;

        let mut verifying_contract = [0u8; 20];
        verifying_contract[18] = 0x50;
        verifying_contract[19] = 0x00;

        let mut sender = [0u8; 20];
        sender[17] = 0x0a;
        sender[18] = 0x11;
        sender[19] = 0xce;

        let mut recipient = [0u8; 20];
        recipient[18] = 0x0b;
        recipient[19] = 0x0b;

        let sender_pubkey_hash = [0x11u8; 32];
        let creation_nonce: u64 = 1;

        let channel_id = compute_evm_channel_id(
            chain_id,
            verifying_contract,
            sender,
            recipient,
            sender_pubkey_hash,
            creation_nonce,
        );

        // Referência direta do layout ABI de 192 bytes de PaymentChannel.sol::openChannel:
        // keccak256(abi.encode(uint256(31337), address(0x5000), address(0xA11CE), address(0xB0B), bytes32(0x11..11), uint256(1)))
        let mut expected_abi = Vec::with_capacity(192);
        expected_abi.extend_from_slice(&[0u8; 24]);
        expected_abi.extend_from_slice(&chain_id.to_be_bytes());
        expected_abi.extend_from_slice(&[0u8; 12]);
        expected_abi.extend_from_slice(&verifying_contract);
        expected_abi.extend_from_slice(&[0u8; 12]);
        expected_abi.extend_from_slice(&sender);
        expected_abi.extend_from_slice(&[0u8; 12]);
        expected_abi.extend_from_slice(&recipient);
        expected_abi.extend_from_slice(&sender_pubkey_hash);
        expected_abi.extend_from_slice(&[0u8; 24]);
        expected_abi.extend_from_slice(&creation_nonce.to_be_bytes());
        assert_eq!(expected_abi.len(), 192);
        let expected_digest: [u8; 32] = Keccak256::digest(&expected_abi).into();
        assert_eq!(channel_id, expected_digest);
        assert_eq!(
            hex::encode(channel_id),
            "9b222a1d17166a0a1a20df2f51e8fdce95e8bf8979be2ed06e6b01bdc6088f0f"
        );

        // Alterar sender_pubkey_hash ou creation_nonce deve mudar o channel_id
        let different_pk_id = compute_evm_channel_id(
            chain_id,
            verifying_contract,
            sender,
            recipient,
            [0x22u8; 32],
            creation_nonce,
        );
        assert_ne!(channel_id, different_pk_id);

        let different_nonce_id = compute_evm_channel_id(
            chain_id,
            verifying_contract,
            sender,
            recipient,
            sender_pubkey_hash,
            2,
        );
        assert_ne!(channel_id, different_nonce_id);

        // Layout legado de 160 bytes não deve coincidir com o layout canônico de 192 bytes
        let mut legacy_buf = [0u8; 160];
        legacy_buf[12..32].copy_from_slice(&verifying_contract);
        legacy_buf[56..64].copy_from_slice(&chain_id.to_be_bytes());
        legacy_buf[76..96].copy_from_slice(&sender);
        legacy_buf[108..128].copy_from_slice(&recipient);
        legacy_buf[152..160].copy_from_slice(&creation_nonce.to_be_bytes());
        let legacy_id: [u8; 32] = Keccak256::digest(legacy_buf).into();
        assert_ne!(channel_id, legacy_id);

        // #[serde(deny_unknown_fields)] deve rejeitar campos desconhecidos em EvmBinding
        let binding = EvmBinding {
            chain_id,
            verifying_contract,
            channel_id,
            sender_address: sender,
            sender_pubkey_hash,
            creation_nonce,
        };
        let mut binding_json = serde_json::to_value(&binding).unwrap();
        binding_json
            .as_object_mut()
            .unwrap()
            .insert("unknown_field".into(), serde_json::json!(true));
        let binding_err = serde_json::from_value::<EvmBinding>(binding_json).unwrap_err();
        assert!(
            binding_err.to_string().contains("unknown field"),
            "esperava rejeição de campo desconhecido em EvmBinding, obteve: {binding_err}"
        );

        // #[serde(deny_unknown_fields)] deve rejeitar campos desconhecidos em PaymentChannel e StreamingSettlement
        let sender_kp = MlDsa65KeyPair::generate();
        let mut chan = PaymentChannel::new_with_evm_binding(
            format!("0x{}", hex::encode(sender)),
            sender_kp.public.clone(),
            format!("0x{}", hex::encode(recipient)),
            1_000,
            binding,
        );
        let mut chan_json = serde_json::to_value(&chan).unwrap();
        chan_json
            .as_object_mut()
            .unwrap()
            .insert("injected_flag".into(), serde_json::json!(123));
        let chan_err = serde_json::from_value::<PaymentChannel>(chan_json).unwrap_err();
        assert!(
            chan_err.to_string().contains("unknown field"),
            "esperava rejeição de campo desconhecido em PaymentChannel, obteve: {chan_err}"
        );

        let settlement = chan.stream_payment(250, &sender_kp).unwrap();
        let mut settlement_json = serde_json::to_value(&settlement).unwrap();
        settlement_json
            .as_object_mut()
            .unwrap()
            .insert("unexpected_meta".into(), serde_json::json!("forged"));
        let settlement_err =
            serde_json::from_value::<StreamingSettlement>(settlement_json).unwrap_err();
        assert!(
            settlement_err.to_string().contains("unknown field"),
            "esperava rejeição de campo desconhecido em StreamingSettlement, obteve: {settlement_err}"
        );
    }

    #[cfg(feature = "legacy-evm-secp256k1")]
    #[allow(deprecated)]
    #[test]
    fn test_dual_signed_evm_voucher_and_cross_language_vector() {
        let sender_kp = MlDsa65KeyPair::generate();
        let mut trust_roots = TrustRootRegistry::new();
        trust_roots
            .register_mldsa65(sender_kp.public.clone())
            .unwrap();

        let evm_privkey = [0x11u8; 32];
        let evm_signing_key = SigningKey::from_bytes((&evm_privkey).into()).unwrap();
        let sender_address = ethereum_address_from_verifying_key(evm_signing_key.verifying_key());

        let mut verifying_contract = [0u8; 20];
        verifying_contract[18] = 0x50;
        verifying_contract[19] = 0x00;

        let mut recipient_address = [0u8; 20];
        recipient_address[18] = 0x0b;
        recipient_address[19] = 0x0b;

        let chain_id: u64 = 31337;
        let sender_pubkey_hash = *arkhe_core::hash_blake3(&sender_kp.public.key_bytes).as_bytes();
        let creation_nonce: u64 = 1;
        let channel_id = compute_evm_channel_id(
            chain_id,
            verifying_contract,
            sender_address,
            recipient_address,
            sender_pubkey_hash,
            creation_nonce,
        );

        let binding = EvmBinding {
            chain_id,
            verifying_contract,
            channel_id,
            sender_address,
            sender_pubkey_hash,
            creation_nonce,
        };

        let mut chan = PaymentChannel::new_with_evm_binding(
            format!("0x{}", hex::encode(sender_address)),
            sender_kp.public.clone(),
            format!("0x{}", hex::encode(recipient_address)),
            1_000_000_000_000_000_000,
            binding,
        );

        let voucher = chan
            .stream_dual_signed_payment(250_000_000_000_000_000, &sender_kp, &evm_signing_key)
            .unwrap();

        assert!(voucher.verify_offline(&trust_roots).is_ok());
        let env = voucher.evm_envelope.as_ref().unwrap();
        assert_eq!(env.signature.len(), 65);
        assert!(env.signature[64] == 27 || env.signature[64] == 28);

        // Tampering with EVM signature must fail offline verification
        let mut tampered = voucher.clone();
        tampered.evm_envelope.as_mut().unwrap().signature[0] ^= 0xff;
        assert_eq!(
            tampered.verify_offline(&trust_roots),
            Err(ChannelError::InvalidEvmSignature)
        );

        // Wrong EVM signing key must be rejected
        let wrong_evm_key = SigningKey::from_bytes((&[0x22u8; 32]).into()).unwrap();
        assert_eq!(
            chan.stream_dual_signed_payment(100, &sender_kp, &wrong_evm_key),
            Err(ChannelError::UntrustedSender)
        );

        // Print deterministic cross-language vector for PaymentChannel.t.sol verification
        println!("CROSS_LANG_SENDER=0x{}", hex::encode(sender_address));
        println!("CROSS_LANG_CHANNEL_ID=0x{}", hex::encode(channel_id));
        println!(
            "CROSS_LANG_SETTLEMENT_HASH=0x{}",
            hex::encode(env.settlement_hash)
        );
        println!(
            "CROSS_LANG_ETH_SIGNED_HASH=0x{}",
            hex::encode(env.eth_signed_message_hash)
        );
        println!("CROSS_LANG_SIGNATURE=0x{}", hex::encode(&env.signature));
    }
}
