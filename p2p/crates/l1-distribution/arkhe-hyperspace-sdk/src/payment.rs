use arkhe_core::Digest32;
use arkhe_crypto::{
    MlDsa65KeyPair, MlDsa65PublicKey, MlDsa65Signature, TrustRootRegistry, MLDSA65_PUBLIC_KEY_LEN,
    MLDSA65_SIGNATURE_LEN,
};
use serde::{Deserialize, Serialize};
use sha3::{Digest as Sha3Digest, Keccak256};

pub const SETTLEMENT_DOMAIN: &[u8] = b"arkhe.hyperspace.payment_settlement.v2";

/// Vinculação do canal de pagamento ao contrato EVM pós-quântico `PaymentChannel.sol`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvmBinding {
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub channel_id: [u8; 32],
    pub sender_address: [u8; 20],
    pub recipient_address: [u8; 20],
    pub sender_pubkey_hash: [u8; 32],
    pub creation_nonce: u64,
}

/// Calcula o resumo BLAKE3 da chave pública ML-DSA-65 do remetente (`senderPubkeyHash` em
/// `PaymentChannel.sol::openChannel` e `arkhe-zkvm-guest`).
pub fn compute_sender_pubkey_hash(sender_pubkey: &MlDsa65PublicKey) -> [u8; 32] {
    *arkhe_core::hash_blake3(&sender_pubkey.key_bytes).as_bytes()
}

/// Calcula `keccak256(abi.encode(chain_id, verifying_contract, sender, recipient, sender_pubkey_hash, creation_nonce))`
/// idêntico a `PaymentChannel.sol::openChannel` (6 palavras ABI = 192 bytes).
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
    /// para emissão de recibos pós-quânticos (ML-DSA-65) liquidados via prova SNARK em `PaymentChannel.sol`.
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
        })
    }

    pub fn close(&mut self) {
        self.is_closed = true;
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamingSettlement {
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub channel_id: Digest32,
    pub cumulative_amount: u64,
    pub nonce: u64,
    pub settlement_digest: Digest32,
    pub sender_pubkey: MlDsa65PublicKey,
    pub signature: MlDsa65Signature,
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

    /// Verifica o resumo da liquidação e a assinatura ML-DSA-65 contra um
    /// [`TrustRootRegistry`] fixado.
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
    #[error("Vinculação EVM ausente no canal de pagamento")]
    MissingEvmBinding,
    #[error("Não é possível alterar a vinculação EVM após o início dos pagamentos")]
    ChannelAlreadyActive,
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
        // Vetor determinístico compartilhado com
        // `contracts/p2p/test/PaymentChannel.t.sol::testCrossLanguageChannelIdParityWithRustSdk`.
        let chain_id: u64 = 31337;

        let mut verifying_contract = [0u8; 20];
        verifying_contract[18] = 0x50;
        verifying_contract[19] = 0x00;

        let mut sender_address = [0u8; 20];
        sender_address[17] = 0x0a;
        sender_address[18] = 0x11;
        sender_address[19] = 0xce;

        let mut recipient_address = [0u8; 20];
        recipient_address[18] = 0x0b;
        recipient_address[19] = 0x0b;

        let deterministic_pk = MlDsa65PublicKey {
            key_bytes: vec![0xabu8; MLDSA65_PUBLIC_KEY_LEN],
        };
        let sender_pubkey_hash = compute_sender_pubkey_hash(&deterministic_pk);
        let expected_sender_pubkey_hash =
            hex::decode("55a8a6589ee7ac606fd26724f10c0f1f5f3d6b1d119c56f0a54a40f287713fe0")
                .unwrap();
        assert_eq!(sender_pubkey_hash.as_slice(), expected_sender_pubkey_hash);
        assert_eq!(
            sender_pubkey_hash,
            *arkhe_core::hash_blake3(&deterministic_pk.key_bytes).as_bytes()
        );

        let creation_nonce: u64 = 1;
        let channel_id = compute_evm_channel_id(
            chain_id,
            verifying_contract,
            sender_address,
            recipient_address,
            sender_pubkey_hash,
            creation_nonce,
        );
        let expected_channel_id =
            hex::decode("1b935520266a8053b4e08fc7502d71b1183732d0edde17d5465c9a4e4e7ce564")
                .unwrap();
        assert_eq!(
            channel_id.as_slice(),
            expected_channel_id,
            "compute_evm_channel_id divergiu do vetor canônico de PaymentChannel.sol"
        );

        // Layout legado de 160 bytes não deve coincidir com o layout canônico de 192 bytes
        let mut legacy_buf = [0u8; 160];
        legacy_buf[12..32].copy_from_slice(&verifying_contract);
        legacy_buf[56..64].copy_from_slice(&chain_id.to_be_bytes());
        legacy_buf[76..96].copy_from_slice(&sender_address);
        legacy_buf[108..128].copy_from_slice(&recipient_address);
        legacy_buf[152..160].copy_from_slice(&creation_nonce.to_be_bytes());
        let legacy_id: [u8; 32] = Keccak256::digest(legacy_buf).into();
        assert_ne!(channel_id, legacy_id);

        // Valida sensibilidade à ordem/conteúdo dos parâmetros (reversão para 160 bytes ou
        // troca de sender_pubkey_hash / creation_nonce deve divergir).
        let channel_id_next_nonce = compute_evm_channel_id(
            chain_id,
            verifying_contract,
            sender_address,
            recipient_address,
            sender_pubkey_hash,
            creation_nonce + 1,
        );
        assert_ne!(channel_id, channel_id_next_nonce);

        let mut other_pubkey_hash = sender_pubkey_hash;
        other_pubkey_hash[0] ^= 0x01;
        let channel_id_other_pk = compute_evm_channel_id(
            chain_id,
            verifying_contract,
            sender_address,
            recipient_address,
            other_pubkey_hash,
            creation_nonce,
        );
        assert_ne!(channel_id, channel_id_other_pk);

        let binding = EvmBinding {
            chain_id,
            verifying_contract,
            channel_id,
            sender_address,
            recipient_address,
            sender_pubkey_hash,
            creation_nonce,
        };

        let sender_kp = MlDsa65KeyPair::generate();
        let mut trust_roots = TrustRootRegistry::new();
        trust_roots
            .register_mldsa65(sender_kp.public.clone())
            .unwrap();

        let mut chan = PaymentChannel::new_with_evm_binding(
            format!("0x{}", hex::encode(sender_address)),
            sender_kp.public.clone(),
            format!("0x{}", hex::encode(recipient_address)),
            1_000_000_000_000_000_000,
            binding.clone(),
        );
        let settlement = chan
            .stream_payment(250_000_000_000_000_000, &sender_kp)
            .unwrap();
        assert!(settlement.verify_offline(&trust_roots).is_ok());

        // #[serde(deny_unknown_fields)] deve rejeitar campos desconhecidos / legados em EvmBinding,
        // PaymentChannel e StreamingSettlement (ex.: evm_envelope ou campos extras).
        let mut binding_json: serde_json::Value = serde_json::to_value(&binding).unwrap();
        binding_json
            .as_object_mut()
            .unwrap()
            .insert("unknown_field".into(), serde_json::json!(true));
        assert!(
            serde_json::from_value::<EvmBinding>(binding_json).is_err(),
            "EvmBinding deve rejeitar campos desconhecidos"
        );

        let mut channel_json: serde_json::Value = serde_json::to_value(&chan).unwrap();
        channel_json
            .as_object_mut()
            .unwrap()
            .insert("legacy_secp256k1".into(), serde_json::json!("forbidden"));
        assert!(
            serde_json::from_value::<PaymentChannel>(channel_json).is_err(),
            "PaymentChannel deve rejeitar campos desconhecidos"
        );

        let mut settlement_json: serde_json::Value = serde_json::to_value(&settlement).unwrap();
        settlement_json
            .as_object_mut()
            .unwrap()
            .insert("evm_envelope".into(), serde_json::json!(null));
        assert!(
            serde_json::from_value::<StreamingSettlement>(settlement_json).is_err(),
            "StreamingSettlement deve rejeitar campo legado evm_envelope"
        );
    }
}
