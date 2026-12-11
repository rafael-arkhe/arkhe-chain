#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    #[error("FAIL_CLOSED: MEMPOOL_EMPTY")]
    MempoolEmpty,
    #[error("FAIL_CLOSED: MEMPOOL_FULL")]
    MempoolFull,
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
    #[error("FAIL_CLOSED: VERIFIER_ABSENT")]
    VerifierAbsent,
    #[error("FAIL_CLOSED: RPC_ABSENT")]
    RpcAbsent,
    #[error("FAIL_CLOSED: RPC_TIMEOUT")]
    RpcTimeout,
    #[error("FAIL_CLOSED: RPC_UNAVAILABLE")]
    RpcUnavailable,
    #[error("FAIL_CLOSED: EMERGENCY_HALT")]
    EmergencyHalt,
    #[error("FAIL_CLOSED: HALT_CONFIG")]
    HaltConfig,
    #[error("FAIL_CLOSED: P2P: {0}")]
    P2p(&'static str),
    #[error("FAIL_CLOSED: SNAPSHOT")]
    Snapshot,
}

impl ChainError {
    /// Código estruturado e estável do erro, independente do idioma selecionado.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::MempoolEmpty => "MEMPOOL_EMPTY",
            Self::MempoolFull => "MEMPOOL_FULL",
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
            Self::VerifierAbsent => "VERIFIER_ABSENT",
            Self::RpcAbsent => "RPC_ABSENT",
            Self::RpcTimeout => "RPC_TIMEOUT",
            Self::RpcUnavailable => "RPC_UNAVAILABLE",
            Self::EmergencyHalt => "EMERGENCY_HALT",
            Self::HaltConfig => "HALT_CONFIG",
            Self::P2p(_) => "P2P",
            Self::Snapshot => "SNAPSHOT",
        }
    }

    /// Mensagem humana localizada para o idioma informado (`pt-BR` por padrão, `en-US` opcional).
    pub fn localized_message(&self, locale: arkhe_l10n::Locale) -> String {
        let key = format!("chain.error.{}", self.code());
        match self {
            Self::Admission(detail) | Self::Attest(detail) | Self::P2p(detail) => {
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

    /// Retorna uma explicação humana em português do Brasil (`pt-BR`) para o erro,
    /// sem alterar os identificadores de máquina `FAIL_CLOSED: <CODIGO>` emitidos por `Display`.
    pub fn explicacao_pt_br(&self) -> String {
        match self {
            Self::MempoolEmpty => {
                "O mempool está vazio; não há transações pendentes para selar.".to_string()
            }
            Self::MempoolFull => "O mempool atingiu sua capacidade máxima.".to_string(),
            Self::EmptyValidators => "O conjunto de validadores está vazio.".to_string(),
            Self::NotProposer => {
                "Este nó não é o proponente autorizado para a rodada atual.".to_string()
            }
            Self::BadProposerKey => "A chave pública do proponente é inválida.".to_string(),
            Self::BadProposerSignature => "A assinatura do proponente foi rejeitada.".to_string(),
            Self::BadAccount => "A conta informada é inválida ou não existe.".to_string(),
            Self::BadTimestamp => {
                "O timestamp do bloco ou da transação está fora da janela permitida.".to_string()
            }
            Self::BadSignatureLength => "O comprimento da assinatura é inválido.".to_string(),
            Self::UnverifiedSignature => "A assinatura não pôde ser verificada.".to_string(),
            Self::Admission(reason) => {
                format!("Falha na admissão da transação ou bloco: {reason}.")
            }
            Self::Attest(reason) => format!("Falha na verificação de atestação: {reason}."),
            Self::BadNonce => {
                "O nonce da transação não corresponde ao próximo valor esperado.".to_string()
            }
            Self::SelfTransfer => {
                "Transferência para a própria conta de origem não é permitida.".to_string()
            }
            Self::InsufficientBalance => "Saldo insuficiente na conta de origem.".to_string(),
            Self::Overflow => "Estouro aritmético detectado durante o processamento.".to_string(),
            Self::Mmr => {
                "Falha na verificação ou atualização da Merkle Mountain Range (MMR).".to_string()
            }
            Self::Malformed => "Os dados fornecidos estão malformados ou inválidos.".to_string(),
            Self::ParentMismatch => {
                "O hash do bloco pai não corresponde ao topo atual da cadeia.".to_string()
            }
            Self::Fork => "Bifurcação conflitante detectada na cadeia.".to_string(),
            Self::QuorumAbsent => "Quórum mínimo de validadores não atingido.".to_string(),
            Self::CommitGap => "Lacuna detectada na sequência de blocos confirmados.".to_string(),
            Self::RoundRegression => "Regressão de rodada detectada no consenso.".to_string(),
            Self::BadPartSet => {
                "Conjunto de partes do bloco inválido ou inconsistente.".to_string()
            }
            Self::ChainId => "Identificador da cadeia (chain_id) incompatível.".to_string(),
            Self::Genesis => "Arquivo ou hash de gênese incompatível ou inválido.".to_string(),
            Self::Busy => "O diretório de dados já está em uso por outra instância.".to_string(),
            Self::Equivocation => {
                "Equivocação (dupla assinatura conflitante) detectada.".to_string()
            }
            Self::StateMismatch => {
                "A raiz de estado calculada não confere com a declarada.".to_string()
            }
            Self::UnknownBlock => "O bloco referenciado é desconhecido.".to_string(),
            Self::LockPoisoned => "Trava interna corrompida (lock poisoned).".to_string(),
            Self::AnchorAddress => "Endereço da âncora inválido.".to_string(),
            Self::EthereumHeader => "Cabeçalho Ethereum inválido ou inconsistente.".to_string(),
            Self::EthereumConflict => {
                "Conflito detectado no histórico de cabeçalhos Ethereum.".to_string()
            }
            Self::CircuitConfig => "Configuração do circuito de prova inválida.".to_string(),
            Self::ProofRejected => "A prova criptográfica foi rejeitada.".to_string(),
            Self::InvalidSelector => "Seletor de verificador inválido.".to_string(),
            Self::InvalidSealLength { expected, got } => format!(
                "Comprimento do selo inválido: esperado {expected} bytes, recebido {got} bytes."
            ),
            Self::InvalidAnchorPrefix => "Prefixo da âncora inválido.".to_string(),
            Self::VerifierAbsent => "Verificador obrigatório ausente.".to_string(),
            Self::RpcAbsent => "Endpoint RPC obrigatório ausente.".to_string(),
            Self::RpcTimeout => "Tempo limite excedido na chamada RPC.".to_string(),
            Self::RpcUnavailable => "Serviço RPC indisponível no momento.".to_string(),
            Self::EmergencyHalt => "Operação bloqueada por parada de emergência ativa.".to_string(),
            Self::HaltConfig => "Configuração de parada de emergência inválida.".to_string(),
            Self::P2p(reason) => format!("Falha na camada P2P: {reason}."),
            Self::Snapshot => {
                "Falha ao ler ou validar o arquivo de snapshot ou estado.".to_string()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ChainError;

    #[test]
    fn fail_closed_display_tokens_remain_intact_and_pt_br_explanations_exist() {
        let cases = [
            (ChainError::MempoolEmpty, "FAIL_CLOSED: MEMPOOL_EMPTY"),
            (ChainError::Genesis, "FAIL_CLOSED: GENESIS"),
            (ChainError::Busy, "FAIL_CLOSED: BUSY"),
            (ChainError::VerifierAbsent, "FAIL_CLOSED: VERIFIER_ABSENT"),
            (
                ChainError::Admission("policy"),
                "FAIL_CLOSED: ADMISSION: policy",
            ),
            (
                ChainError::InvalidSealLength {
                    expected: 64,
                    got: 32,
                },
                "FAIL_CLOSED: INVALID_SEAL_LENGTH expected 64 got 32",
            ),
        ];
        for (err, expected_token) in cases {
            assert_eq!(err.to_string(), expected_token);
            assert!(!err.explicacao_pt_br().is_empty());
        }
    }
}
