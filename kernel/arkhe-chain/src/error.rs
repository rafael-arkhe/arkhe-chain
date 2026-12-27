#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    #[error("FAIL_CLOSED: MEMPOOL_EMPTY")]
    MempoolEmpty,
    #[error("FAIL_CLOSED: MEMPOOL_FULL")]
    MempoolFull,
    #[error("FAIL_CLOSED: SENDER_MEMPOOL_QUOTA_EXCEEDED")]
    SenderMempoolQuotaExceeded,
    #[error("FAIL_CLOSED: EMPTY_VALIDATORS")]
    EmptyValidators,
    #[error("FAIL_CLOSED: NOT_PROPOSER")]
    NotProposer,
    #[error("FAIL_CLOSED: BAD_PROPOSER_KEY")]
    BadProposerKey,
    #[error("FAIL_CLOSED: BAD_PROPOSER_SIGNATURE")]
    BadProposerSignature,
    #[error("FAIL_CLOSED: BAD_ACCOUNT")]
    BadAccount,
    #[error("FAIL_CLOSED: BAD_TIMESTAMP")]
    BadTimestamp,
    #[error("FAIL_CLOSED: BAD_SIGNATURE_LENGTH")]
    BadSignatureLength,
    #[error("FAIL_CLOSED: UNVERIFIED_SIGNATURE")]
    UnverifiedSignature,
    #[error("FAIL_CLOSED: ADMISSION: {0}")]
    Admission(&'static str),
    #[error("FAIL_CLOSED: ATTEST: {0}")]
    Attest(&'static str),
    #[error("FAIL_CLOSED: BAD_NONCE")]
    BadNonce,
    #[error("FAIL_CLOSED: SELF_TRANSFER")]
    SelfTransfer,
    #[error("FAIL_CLOSED: ZERO_TRANSFER")]
    ZeroTransfer,
    #[error("FAIL_CLOSED: INSUFFICIENT_BALANCE")]
    InsufficientBalance,
    #[error("FAIL_CLOSED: OVERFLOW")]
    Overflow,
    #[error("FAIL_CLOSED: MMR")]
    Mmr,
    #[error("FAIL_CLOSED: MALFORMED")]
    Malformed,
    #[error("FAIL_CLOSED: PARENT_MISMATCH")]
    ParentMismatch,
    #[error("FAIL_CLOSED: FORK")]
    Fork,
    #[error("FAIL_CLOSED: QUORUM_ABSENT")]
    QuorumAbsent,
    #[error("FAIL_CLOSED: COMMIT_GAP")]
    CommitGap,
    #[error("FAIL_CLOSED: ROUND_REGRESSION")]
    RoundRegression,
    #[error("FAIL_CLOSED: PART_SET")]
    BadPartSet,
    #[error("FAIL_CLOSED: CHAIN_ID")]
    ChainId,
    #[error("FAIL_CLOSED: GENESIS")]
    Genesis,
    #[error("FAIL_CLOSED: BUSY")]
    Busy,
    #[error("FAIL_CLOSED: EQUIVOCATION")]
    Equivocation,
    #[error("FAIL_CLOSED: STATE_MISMATCH")]
    StateMismatch,
    #[error("FAIL_CLOSED: UNKNOWN_BLOCK")]
    UnknownBlock,
    #[error("FAIL_CLOSED: LOCK_POISONED")]
    LockPoisoned,
    #[error("FAIL_CLOSED: ANCHOR_ADDRESS")]
    AnchorAddress,
    #[error("FAIL_CLOSED: ETHEREUM_HEADER")]
    EthereumHeader,
    #[error("FAIL_CLOSED: ETHEREUM_CONFLICT")]
    EthereumConflict,
    #[error("FAIL_CLOSED: CIRCUIT_CONFIG")]
    CircuitConfig,
    #[error("FAIL_CLOSED: PROOF_REJECTED")]
    ProofRejected,
    #[error("FAIL_CLOSED: INVALID_SELECTOR")]
    InvalidSelector,
    #[error("FAIL_CLOSED: INVALID_SEAL_LENGTH expected {expected} got {got}")]
    InvalidSealLength { expected: usize, got: usize },
    #[error("FAIL_CLOSED: INVALID_ANCHOR_PREFIX")]
    InvalidAnchorPrefix,
    #[error("FAIL_CLOSED: AUDIT_BUNDLE: {0}")]
    AuditBundle(&'static str),
    #[error("FAIL_CLOSED: EXTERNAL_ANCHOR_ABSENT")]
    ExternalAnchorAbsent,
    /// Documented offline stub (e.g. `rekor:dryrun:`); not a production trust root.
    #[error("FAIL_CLOSED: EXTERNAL_ANCHOR_STUB")]
    ExternalAnchorStub,
    #[error("FAIL_CLOSED: EXTERNAL_ANCHOR_REKOR: {0}")]
    ExternalAnchorRekor(&'static str),
    #[error("FAIL_CLOSED: VERIFIER_ABSENT")]
    VerifierAbsent,
    #[error("FAIL_CLOSED: RPC_ABSENT")]
    RpcAbsent,
    #[error("FAIL_CLOSED: RPC_TIMEOUT")]
    RpcTimeout,
    #[error("FAIL_CLOSED: RPC_UNAVAILABLE")]
    RpcUnavailable,
    #[error("FAIL_CLOSED: RPC_AUTH")]
    RpcAuth,
    #[error("FAIL_CLOSED: BITCOIN_PROOF: {0}")]
    BitcoinProof(&'static str),
    #[error("FAIL_CLOSED: ETHEREUM_PROOF: {0}")]
    EthereumProof(&'static str),
    #[error("FAIL_CLOSED: EMERGENCY_HALT")]
    EmergencyHalt,
    #[error("FAIL_CLOSED: HALT_CONFIG")]
    HaltConfig,
    #[error("FAIL_CLOSED: P2P: {0}")]
    P2p(&'static str),
    #[error("FAIL_CLOSED: SNAPSHOT")]
    Snapshot,
    #[error("FAIL_CLOSED: ANCHOR_ATTESTATION: {0}")]
    AnchorAttestation(&'static str),
    #[error("FAIL_CLOSED: GATEWAY_AUTH")]
    GatewayAuth,
}

impl ChainError {
    /// Código estruturado e estável do erro, independente do idioma selecionado.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::MempoolEmpty => "MEMPOOL_EMPTY",
            Self::MempoolFull => "MEMPOOL_FULL",
            Self::SenderMempoolQuotaExceeded => "SENDER_MEMPOOL_QUOTA_EXCEEDED",
            Self::EmptyValidators => "EMPTY_VALIDATORS",
            Self::NotProposer => "NOT_PROPOSER",
            Self::BadProposerKey => "BAD_PROPOSER_KEY",
            Self::BadProposerSignature => "BAD_PROPOSER_SIGNATURE",
            Self::BadAccount => "BAD_ACCOUNT",
            Self::BadTimestamp => "BAD_TIMESTAMP",
            Self::BadSignatureLength => "BAD_SIGNATURE_LENGTH",
            Self::UnverifiedSignature => "UNVERIFIED_SIGNATURE",
            Self::Admission(_) => "ADMISSION",
            Self::Attest(_) => "ATTEST",
            Self::BadNonce => "BAD_NONCE",
            Self::SelfTransfer => "SELF_TRANSFER",
            Self::ZeroTransfer => "ZERO_TRANSFER",
            Self::InsufficientBalance => "INSUFFICIENT_BALANCE",
            Self::Overflow => "OVERFLOW",
            Self::Mmr => "MMR",
            Self::Malformed => "MALFORMED",
            Self::ParentMismatch => "PARENT_MISMATCH",
            Self::Fork => "FORK",
            Self::QuorumAbsent => "QUORUM_ABSENT",
            Self::CommitGap => "COMMIT_GAP",
            Self::RoundRegression => "ROUND_REGRESSION",
            Self::BadPartSet => "PART_SET",
            Self::ChainId => "CHAIN_ID",
            Self::Genesis => "GENESIS",
            Self::Busy => "BUSY",
            Self::Equivocation => "EQUIVOCATION",
            Self::StateMismatch => "STATE_MISMATCH",
            Self::UnknownBlock => "UNKNOWN_BLOCK",
            Self::LockPoisoned => "LOCK_POISONED",
            Self::AnchorAddress => "ANCHOR_ADDRESS",
            Self::EthereumHeader => "ETHEREUM_HEADER",
            Self::EthereumConflict => "ETHEREUM_CONFLICT",
            Self::CircuitConfig => "CIRCUIT_CONFIG",
            Self::ProofRejected => "PROOF_REJECTED",
            Self::InvalidSelector => "INVALID_SELECTOR",
            Self::InvalidSealLength { .. } => "INVALID_SEAL_LENGTH",
            Self::InvalidAnchorPrefix => "INVALID_ANCHOR_PREFIX",
            Self::AuditBundle(_) => "AUDIT_BUNDLE",
            Self::ExternalAnchorAbsent => "EXTERNAL_ANCHOR_ABSENT",
            Self::ExternalAnchorStub => "EXTERNAL_ANCHOR_STUB",
            Self::ExternalAnchorRekor(_) => "EXTERNAL_ANCHOR_REKOR",
            Self::VerifierAbsent => "VERIFIER_ABSENT",
            Self::RpcAbsent => "RPC_ABSENT",
            Self::RpcTimeout => "RPC_TIMEOUT",
            Self::RpcUnavailable => "RPC_UNAVAILABLE",
            Self::RpcAuth => "RPC_AUTH",
            Self::BitcoinProof(_) => "BITCOIN_PROOF",
            Self::EthereumProof(_) => "ETHEREUM_PROOF",
            Self::EmergencyHalt => "EMERGENCY_HALT",
            Self::HaltConfig => "HALT_CONFIG",
            Self::P2p(_) => "P2P",
            Self::Snapshot => "SNAPSHOT",
            Self::AnchorAttestation(_) => "ANCHOR_ATTESTATION",
            Self::GatewayAuth => "GATEWAY_AUTH",
        }
    }

    /// Mensagem humana localizada para o idioma solicitado, preservando o código estruturado separadamente.
    pub fn localized_message(&self, locale: arkhe_l10n::Locale) -> String {
        let key = format!("chain.error.{}", self.code());
        match self {
            Self::Admission(detail)
            | Self::Attest(detail)
            | Self::AuditBundle(detail)
            | Self::ExternalAnchorRekor(detail)
            | Self::P2p(detail)
            | Self::AnchorAttestation(detail) => {
                arkhe_l10n::t_fmt_for(locale, &key, &[("detail", detail)])
            }
            Self::InvalidSealLength { expected, got } => {
                let expected_str = expected.to_string();
                let got_str = got.to_string();
                arkhe_l10n::t_fmt_for(
                    locale,
                    &key,
                    &[("expected", &expected_str), ("got", &got_str)],
                )
            }
            _ => arkhe_l10n::t_for(locale, &key).to_string(),
        }
    }

    /// Mensagem humana no idioma ativo (`ARKHE_LANG` -> `LANG` -> `pt-BR`).
    pub fn message(&self) -> String {
        self.localized_message(arkhe_l10n::Locale::active())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_l10n::Locale;

    #[test]
    fn display_preserves_fail_closed_prefix_and_code_is_locale_independent() {
        let err = ChainError::VerifierAbsent;
        assert_eq!(err.code(), "VERIFIER_ABSENT");
        assert_eq!(err.to_string(), "FAIL_CLOSED: VERIFIER_ABSENT");
        assert!(err.localized_message(Locale::PtBr).contains("Verificador"));
        assert!(err
            .localized_message(Locale::EnUs)
            .contains("Proof verifier"));

        let seal = ChainError::InvalidSealLength {
            expected: 260,
            got: 12,
        };
        assert_eq!(seal.code(), "INVALID_SEAL_LENGTH");
        assert_eq!(
            seal.to_string(),
            "FAIL_CLOSED: INVALID_SEAL_LENGTH expected 260 got 12"
        );
        assert!(seal
            .localized_message(Locale::PtBr)
            .contains("esperado 260"));
        assert!(seal
            .localized_message(Locale::EnUs)
            .contains("expected 260"));
    }

    #[test]
    fn every_chain_error_variant_has_catalog_entry_in_both_locales() {
        let samples = [
            ChainError::MempoolEmpty,
            ChainError::MempoolFull,
            ChainError::SenderMempoolQuotaExceeded,
            ChainError::EmptyValidators,
            ChainError::NotProposer,
            ChainError::BadProposerKey,
            ChainError::BadProposerSignature,
            ChainError::BadAccount,
            ChainError::BadTimestamp,
            ChainError::BadSignatureLength,
            ChainError::UnverifiedSignature,
            ChainError::Admission("policy"),
            ChainError::Attest("bad_quote"),
            ChainError::BadNonce,
            ChainError::SelfTransfer,
            ChainError::ZeroTransfer,
            ChainError::InsufficientBalance,
            ChainError::Overflow,
            ChainError::Mmr,
            ChainError::Malformed,
            ChainError::ParentMismatch,
            ChainError::Fork,
            ChainError::QuorumAbsent,
            ChainError::CommitGap,
            ChainError::RoundRegression,
            ChainError::BadPartSet,
            ChainError::ChainId,
            ChainError::Genesis,
            ChainError::Busy,
            ChainError::Equivocation,
            ChainError::StateMismatch,
            ChainError::UnknownBlock,
            ChainError::LockPoisoned,
            ChainError::AnchorAddress,
            ChainError::EthereumHeader,
            ChainError::EthereumConflict,
            ChainError::CircuitConfig,
            ChainError::ProofRejected,
            ChainError::InvalidSelector,
            ChainError::InvalidSealLength {
                expected: 64,
                got: 32,
            },
            ChainError::InvalidAnchorPrefix,
            ChainError::AuditBundle("corrupt"),
            ChainError::ExternalAnchorAbsent,
            ChainError::ExternalAnchorStub,
            ChainError::ExternalAnchorRekor("timeout"),
            ChainError::VerifierAbsent,
            ChainError::RpcAbsent,
            ChainError::RpcTimeout,
            ChainError::RpcUnavailable,
            ChainError::RpcAuth,
            ChainError::BitcoinProof("merkle_mismatch"),
            ChainError::EthereumProof("storage_mismatch"),
            ChainError::EmergencyHalt,
            ChainError::HaltConfig,
            ChainError::P2p("disconnected"),
            ChainError::Snapshot,
            ChainError::AnchorAttestation("threshold"),
            ChainError::GatewayAuth,
        ];

        for err in samples {
            let key = format!("chain.error.{}", err.code());
            assert!(arkhe_l10n::contains_key(&key), "missing key {key}");
            assert!(err.to_string().starts_with("FAIL_CLOSED: "));
            let pt = err.localized_message(Locale::PtBr);
            let en = err.localized_message(Locale::EnUs);
            assert!(!pt.is_empty() && pt != key);
            assert!(!en.is_empty() && en != key);
        }
    }
}
