//! Subcomandos CLI de verificação offline (`verify` e `verify-zkagent`).

use arkhe_core::WorkloadIdentity;
use std::path::PathBuf;

#[allow(dead_code)]
#[derive(clap::Args)]
pub(crate) struct VerifyArgs {
    #[arg(long)]
    pub(crate) receipt: PathBuf,
    #[arg(long)]
    pub(crate) trust: PathBuf,
    #[arg(long)]
    pub(crate) expect_purpose: String,
    #[arg(long)]
    pub(crate) subject: Option<PathBuf>,
    #[arg(long)]
    pub(crate) policy: Option<PathBuf>,
    #[arg(long)]
    pub(crate) admission: Option<PathBuf>,
    #[arg(long)]
    pub(crate) commit: Option<PathBuf>,
    #[arg(long)]
    pub(crate) artifact: Option<PathBuf>,
    #[arg(long)]
    pub(crate) model: Option<PathBuf>,
    #[arg(long)]
    pub(crate) data: Option<PathBuf>,
    #[arg(long)]
    pub(crate) pipeline: Option<PathBuf>,
    #[arg(long)]
    pub(crate) plan: Option<PathBuf>,
    #[arg(long)]
    pub(crate) output: Option<PathBuf>,
    /// An agent-action receipt, for a verdict that claims to be about it.
    #[arg(long)]
    pub(crate) action: Option<PathBuf>,
    /// A signed invariant verdict offered to discharge the axiom.
    #[arg(long)]
    pub(crate) invariant: Option<PathBuf>,
    /// The invariant id you require. Without it nothing discharges.
    #[arg(long)]
    pub(crate) expect_invariant: Option<String>,
    /// Optional exact invariant_version you require (R-02; exact string match).
    #[arg(long)]
    pub(crate) expect_invariant_version: Option<String>,
    /// Auditor-configured transparency log checkpoint for anchor verification (P-02).
    #[arg(long)]
    pub(crate) anchor_checkpoint: Option<PathBuf>,
    /// RFC 6962 inclusion proof for an anchor receipt (P-02).
    #[arg(long)]
    pub(crate) anchor_inclusion: Option<PathBuf>,
    /// Identidade criptográfica canônica de workload (`WorkloadIdentity`) em JSON
    /// (objeto JSON inline ou caminho para arquivo JSON).
    #[arg(long, value_name = "JSON")]
    pub(crate) workload_identity: Option<String>,
}

#[allow(dead_code)]
#[derive(clap::Args)]
pub(crate) struct VerifyZkAgentArgs {
    /// Caminho para o pacote `.zkagent` (wire canônico `arkhe-zkagent/v1` com prefixo
    /// `ARKHE:ZKAGENT:v1` ou bundle JSON interno `arkhe-zkagent-bundle/v1`).
    #[arg(long, alias = "zkagent")]
    pub(crate) bundle: PathBuf,
    /// Caminho para o catálogo público `trust.json`.
    #[arg(long)]
    pub(crate) trust: PathBuf,
    /// Propósito esperado em `trust.json` (ex.: `gate0-lab`).
    #[arg(long)]
    pub(crate) expect_purpose: String,
    /// Raiz MMR de 32 bytes em hexadecimal fixada externamente pelo auditor.
    #[arg(long)]
    pub(crate) expect_mmr_root: Option<String>,
    /// Prova de inclusão `AKG-MMR-v2` externa fornecida pelo kit de auditoria.
    #[arg(long)]
    pub(crate) mmr_proof: Option<PathBuf>,
    /// Checkpoint de âncora configurado pelo auditor (`arkhe-anchor-checkpoint/v1`).
    #[arg(long)]
    pub(crate) anchor_checkpoint: Option<PathBuf>,
    #[arg(long)]
    pub(crate) subject: Option<PathBuf>,
    #[arg(long)]
    pub(crate) policy: Option<PathBuf>,
    #[arg(long)]
    pub(crate) admission: Option<PathBuf>,
    #[arg(long)]
    pub(crate) commit: Option<PathBuf>,
    #[arg(long)]
    pub(crate) artifact: Option<PathBuf>,
    #[arg(long)]
    pub(crate) model: Option<PathBuf>,
    #[arg(long)]
    pub(crate) data: Option<PathBuf>,
    #[arg(long)]
    pub(crate) pipeline: Option<PathBuf>,
    #[arg(long)]
    pub(crate) plan: Option<PathBuf>,
    #[arg(long)]
    pub(crate) output: Option<PathBuf>,
    /// Recibo de ação de agente para um veredito de invariante que o referencia.
    #[arg(long)]
    pub(crate) action: Option<PathBuf>,
    /// Veredito assinado de invariante oferecido para descarregar o axioma.
    #[arg(long)]
    pub(crate) invariant: Option<PathBuf>,
    /// Identificador de invariante exigido pelo auditor.
    #[arg(long)]
    pub(crate) expect_invariant: Option<String>,
    /// Versão exata de invariante exigida pelo auditor.
    #[arg(long)]
    pub(crate) expect_invariant_version: Option<String>,
    /// Identidade criptográfica canônica de workload (`WorkloadIdentity`) em JSON
    /// (objeto JSON inline ou caminho para arquivo JSON).
    #[arg(long, value_name = "JSON")]
    pub(crate) workload_identity: Option<String>,
}

#[allow(dead_code, unused_variables)]
pub(crate) fn parse_workload_identity(
    raw: Option<String>,
) -> anyhow::Result<Option<WorkloadIdentity>> {
    unimplemented!("implementado no commit de migração de cli_verify")
}

#[allow(dead_code, unused_variables)]
pub(crate) fn run_verify(args: VerifyArgs) -> anyhow::Result<()> {
    unimplemented!("implementado no commit de migração de cli_verify")
}

#[allow(dead_code, unused_variables)]
pub(crate) fn run_verify_zkagent(args: VerifyZkAgentArgs) -> anyhow::Result<()> {
    unimplemented!("implementado no commit de migração de cli_verify")
}
