use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArkheFormatCategory {
    IdentityAndContent,
    ManifestsAndModels,
    ReceiptsAndEvidence,
    NetworkAndDiscovery,
    InferenceAndExecution,
    VerificationAndFrauds,
    EconomyAndGovernance,
    ChainIntegration,
    BuildAndSupplyChain,
    Restricted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FormatStatus {
    Required(ArkheFormatCategory),
    Optional(ArkheFormatCategory),
    Recommended(ArkheFormatCategory),
    Restricted(String),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FormatError {
    #[error("Extensão proibida no protocolo Arkhe: {0}")]
    Forbidden(String),
    #[error("Extensão não reconhecida pela especificação Arkhe: {0}")]
    Unrecognized(String),
}

/// Valida extensões de arquivo com semântica estrita fail-closed
pub fn validate_extension(filename: &str) -> Result<FormatStatus, FormatError> {
    let lower = filename.to_lowercase();

    // 1. Regra fail-closed: Extensões explicitamente proibidas
    if lower.ends_with(".bak") {
        return Err(FormatError::Forbidden(
            "Backups de MMR ou checkpoint quebram append-only e integridade imutável (.bak)".into(),
        ));
    }
    if lower.ends_with(".dump") {
        return Err(FormatError::Forbidden(
            "Arquivos de dump com payloads podem vazar prompts/saídas (.dump)".into(),
        ));
    }
    if lower.ends_with(".pem") && !lower.contains(".encrypted.") && !lower.contains("cert") {
        // PEM desprotegido para chaves privadas é proibido
        if lower.contains("key") || lower.contains("priv") {
            return Err(FormatError::Forbidden(
                "Chaves privadas PEM sem criptografia são proibidas (.pem)".into(),
            ));
        }
    }

    // 2. Extensões restritas (binários não normativos de protocolo)
    if lower.ends_with(".dll") {
        return Ok(FormatStatus::Restricted(
            "DLLs são restritas: exigem hash, assinatura e proveniência".into(),
        ));
    }
    if lower.ends_with(".exe") {
        return Ok(FormatStatus::Restricted(
            "EXEs são restritos: admitidos apenas para distribuição de host, não protocolo".into(),
        ));
    }
    if lower.ends_with(".so") || lower.ends_with(".dylib") {
        return Ok(FormatStatus::Restricted(
            "Bibliotecas nativas dinâmicas exigem proveniência hermética".into(),
        ));
    }
    if lower.ends_with(".tmp") {
        return Ok(FormatStatus::Restricted(
            "Arquivos temporários devem ser commitados atomicamente".into(),
        ));
    }

    // 3. Extensões normativas por categoria do Whitepaper Arkhe AGI-P2P

    // 3.1 Identidade e Conteúdo
    if lower.ends_with(".cid") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::IdentityAndContent,
        ));
    }
    if lower.ends_with(".multihash") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::IdentityAndContent,
        ));
    }
    if lower.ends_with(".pub") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::IdentityAndContent,
        ));
    }
    if lower.ends_with(".sig") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::IdentityAndContent,
        ));
    }
    if lower.ends_with(".cert") || lower.ends_with(".pem") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::IdentityAndContent,
        ));
    }
    if lower.ends_with(".crl") {
        return Ok(FormatStatus::Recommended(
            ArkheFormatCategory::IdentityAndContent,
        ));
    }
    if lower.ends_with(".keystore") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::IdentityAndContent,
        ));
    }
    if lower.ends_with(".seed") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::IdentityAndContent,
        ));
    }

    // 3.2 Manifestos e Modelos
    if lower.ends_with(".arkmanifest") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ManifestsAndModels,
        ));
    }
    if lower.ends_with(".arkmanifest.sig") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ManifestsAndModels,
        ));
    }
    if lower.ends_with(".gguf") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ManifestsAndModels,
        ));
    }
    if lower.ends_with(".gguf.part") || lower.contains(".gguf.part") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ManifestsAndModels,
        ));
    }
    if lower.ends_with(".gguf.index") {
        return Ok(FormatStatus::Recommended(
            ArkheFormatCategory::ManifestsAndModels,
        ));
    }
    if lower.ends_with(".quant") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ManifestsAndModels,
        ));
    }
    if lower.ends_with(".lineage") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ManifestsAndModels,
        ));
    }
    if lower.ends_with(".eval") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ManifestsAndModels,
        ));
    }
    if lower.ends_with(".dataset") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ManifestsAndModels,
        ));
    }
    if lower.ends_with(".tokenizer") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ManifestsAndModels,
        ));
    }
    if lower.ends_with(".vocab") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::ManifestsAndModels,
        ));
    }

    // 3.3 Recibos e Evidência
    if lower.ends_with(".afir") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }
    if lower.ends_with(".afir.json") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }
    if lower.ends_with(".afirtree") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }
    if lower.ends_with(".wer") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }
    if lower.ends_with(".mmr") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }
    if lower.ends_with(".mmrproof") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }
    if lower.ends_with(".consistency") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }
    if lower.ends_with(".checkpoint") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }
    if lower.ends_with(".attest") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }
    if lower.ends_with(".arkbundle") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }
    if lower.ends_with(".wasm") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }

    // 3.4 Rede e Descoberta
    if lower.ends_with(".peers") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::NetworkAndDiscovery,
        ));
    }
    if lower.ends_with(".peerledger") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::NetworkAndDiscovery,
        ));
    }
    if lower.ends_with(".seeds") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::NetworkAndDiscovery,
        ));
    }
    if lower.ends_with(".dhtcache") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::NetworkAndDiscovery,
        ));
    }
    if lower.ends_with(".announce") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::NetworkAndDiscovery,
        ));
    }
    if lower.ends_with(".gossip") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::NetworkAndDiscovery,
        ));
    }
    if lower.ends_with(".netpolicy") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::NetworkAndDiscovery,
        ));
    }
    if lower.ends_with(".pcap") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::NetworkAndDiscovery,
        ));
    }

    // 3.5 Inferência e Execução
    if lower.ends_with(".policy") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::InferenceAndExecution,
        ));
    }
    if lower.ends_with(".policy.sig") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::InferenceAndExecution,
        ));
    }
    if lower.ends_with(".request") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::InferenceAndExecution,
        ));
    }
    if lower.ends_with(".response") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::InferenceAndExecution,
        ));
    }
    if lower.ends_with(".session") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::InferenceAndExecution,
        ));
    }
    if lower.ends_with(".router") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::InferenceAndExecution,
        ));
    }
    if lower.ends_with(".expertmap") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::InferenceAndExecution,
        ));
    }
    if lower.ends_with(".kv") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::InferenceAndExecution,
        ));
    }
    if lower.ends_with(".gpu") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::InferenceAndExecution,
        ));
    }
    if lower.ends_with(".onnx") || lower.ends_with(".safetensors") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::InferenceAndExecution,
        ));
    }

    // 3.6 Verificação e Fraudes
    if lower.ends_with(".fraudproof") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::VerificationAndFrauds,
        ));
    }
    if lower.ends_with(".reexec") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::VerificationAndFrauds,
        ));
    }
    if lower.ends_with(".zkproof") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::VerificationAndFrauds,
        ));
    }
    if lower.ends_with(".teequote") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::VerificationAndFrauds,
        ));
    }
    if lower.ends_with(".verdict") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::VerificationAndFrauds,
        ));
    }
    if lower.ends_with(".slash") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::VerificationAndFrauds,
        ));
    }
    if lower.ends_with(".golden") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::VerificationAndFrauds,
        ));
    }

    // 3.7 Economia e Governança
    if lower.ends_with(".constitution") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::EconomyAndGovernance,
        ));
    }
    if lower.ends_with(".constitution.sig") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::EconomyAndGovernance,
        ));
    }
    if lower.ends_with(".proposal") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::EconomyAndGovernance,
        ));
    }
    if lower.ends_with(".vote") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::EconomyAndGovernance,
        ));
    }
    if lower.ends_with(".canon") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::EconomyAndGovernance,
        ));
    }
    if lower.ends_with(".emission") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::EconomyAndGovernance,
        ));
    }
    if lower.ends_with(".reward") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::EconomyAndGovernance,
        ));
    }
    if lower.ends_with(".stake") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::EconomyAndGovernance,
        ));
    }
    if lower.ends_with(".epoch") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::EconomyAndGovernance,
        ));
    }
    if lower.ends_with(".gini") {
        return Ok(FormatStatus::Recommended(
            ArkheFormatCategory::EconomyAndGovernance,
        ));
    }

    // 3.8 Integração com Chains
    if lower.ends_with(".anchor") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::ChainIntegration,
        ));
    }
    if lower.ends_with(".ibc")
        || lower.ends_with(".ccip")
        || lower.ends_with(".layerzero")
        || lower.ends_with(".sol")
        || lower.ends_with(".move")
        || lower.ends_with(".tx")
    {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::ChainIntegration,
        ));
    }
    if lower.ends_with(".abi") || lower.ends_with(".receiptroot") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ChainIntegration,
        ));
    }

    // 3.9 Build, Testes e Supply Chain
    if lower.ends_with(".cbor") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }
    if lower.ends_with(".toml") || lower.ends_with(".rs") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::BuildAndSupplyChain,
        ));
    }
    if lower.ends_with(".json")
        || lower.ends_with(".lock")
        || lower.ends_with(".sbom")
        || lower.ends_with(".provenance")
        || lower.ends_with(".sha256")
        || lower.ends_with(".trace")
    {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::BuildAndSupplyChain,
        ));
    }
    if lower.ends_with(".sigstore") {
        return Ok(FormatStatus::Recommended(
            ArkheFormatCategory::BuildAndSupplyChain,
        ));
    }
    if lower.ends_with(".ts")
        || lower.ends_with(".cs")
        || lower.ends_with(".wat")
        || lower.ends_with(".log")
    {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::BuildAndSupplyChain,
        ));
    }

    Err(FormatError::Unrecognized(filename.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_required_formats() {
        assert!(matches!(
            validate_extension("model.arkmanifest"),
            Ok(FormatStatus::Required(
                ArkheFormatCategory::ManifestsAndModels
            ))
        ));
        assert!(matches!(
            validate_extension("receipt.afir"),
            Ok(FormatStatus::Required(
                ArkheFormatCategory::ReceiptsAndEvidence
            ))
        ));
        assert!(matches!(
            validate_extension("session.wer"),
            Ok(FormatStatus::Required(
                ArkheFormatCategory::ReceiptsAndEvidence
            ))
        ));
        assert!(matches!(
            validate_extension("arkhe.constitution"),
            Ok(FormatStatus::Required(
                ArkheFormatCategory::EconomyAndGovernance
            ))
        ));
        assert!(matches!(
            validate_extension("bundle.arkbundle"),
            Ok(FormatStatus::Required(
                ArkheFormatCategory::ReceiptsAndEvidence
            ))
        ));
    }

    #[test]
    fn test_forbidden_formats_fail_closed() {
        assert!(matches!(
            validate_extension("checkpoint.bak"),
            Err(FormatError::Forbidden(_))
        ));
        assert!(matches!(
            validate_extension("payload.dump"),
            Err(FormatError::Forbidden(_))
        ));
        assert!(matches!(
            validate_extension("private_key.pem"),
            Err(FormatError::Forbidden(_))
        ));
    }

    #[test]
    fn test_restricted_formats() {
        assert!(matches!(
            validate_extension("library.dll"),
            Ok(FormatStatus::Restricted(_))
        ));
        assert!(matches!(
            validate_extension("installer.exe"),
            Ok(FormatStatus::Restricted(_))
        ));
    }
}
