//! Subcomandos CLI de verificação offline (`verify` e `verify-zkagent`).

use arkhe_core::WorkloadIdentity;
use arkhe_flow::{AnchorCheckpoint, AnchorInclusionProof, Receipt, Trust, Verdict};
use arkhe_provenance_mcp::{
    fail_closed_parse_verdict, judge, parse_strict_json_slice, parse_zkagent_input,
    validate_canonical_wire_flags, verify_zkagent_bundle, verify_zkagent_wire_package,
    VerifyRequest, ZkAgentInput, ZkAgentVerifyRequest, ZkAgentWireVerifyRequest,
    ZKAGENT_ENVELOPE_MAX_BYTES,
};
use arkhe_verify_core::mmr::InclusionProof as AkgMmrV2InclusionProof;
use std::path::PathBuf;

/// Tamanho máximo aceito para arquivos JSON lidos pela CLI (`verify` / `verify-zkagent`, 2 MiB),
/// alinhado ao `DefaultBodyLimit` do servidor HTTP (`POST /v1/verify`).
pub(crate) const MAX_CLI_JSON_BYTES: usize = 2 * 1024 * 1024;

/// Lê um arquivo JSON com limite explícito de tamanho ([`MAX_CLI_JSON_BYTES`]) e faz
/// parsing estrito (F0.1) via [`parse_strict_json_slice`], rejeitando chaves duplicadas
/// em qualquer profundidade.
pub(crate) fn read_strict_json_file<T: serde::de::DeserializeOwned>(
    path: &std::path::Path,
) -> anyhow::Result<T> {
    use std::io::Read;

    let file = std::fs::File::open(path).map_err(|err| {
        anyhow::anyhow!(
            "FAIL_CLOSED: falha ao abrir arquivo JSON '{}': {err}",
            path.display()
        )
    })?;
    let max_read = (MAX_CLI_JSON_BYTES as u64).saturating_add(1);
    let mut raw = Vec::new();
    file.take(max_read).read_to_end(&mut raw).map_err(|err| {
        anyhow::anyhow!(
            "FAIL_CLOSED: falha ao ler arquivo JSON '{}': {err}",
            path.display()
        )
    })?;
    if raw.len() > MAX_CLI_JSON_BYTES {
        anyhow::bail!(
            "FAIL_CLOSED: arquivo JSON '{}' excede o limite de {} bytes",
            path.display(),
            MAX_CLI_JSON_BYTES
        );
    }
    parse_strict_json_slice(&raw).map_err(|err| {
        anyhow::anyhow!(
            "FAIL_CLOSED: erro ao interpretar JSON '{}': {err}",
            path.display()
        )
    })
}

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

pub(crate) fn parse_workload_identity(
    raw: Option<String>,
) -> anyhow::Result<Option<WorkloadIdentity>> {
    match raw {
        Some(value) => {
            let trimmed = value.trim();
            let wi: WorkloadIdentity = if trimmed.starts_with('{') {
                if trimmed.len() > MAX_CLI_JSON_BYTES {
                    anyhow::bail!(
                        "FAIL_CLOSED: workload_identity inline excede o limite de {} bytes",
                        MAX_CLI_JSON_BYTES
                    );
                }
                parse_strict_json_slice(trimmed.as_bytes())
                    .map_err(|err| anyhow::anyhow!("workload_identity JSON inválido: {err}"))?
            } else {
                read_strict_json_file(std::path::Path::new(trimmed))?
            };
            Ok(Some(wi))
        }
        None => Ok(None),
    }
}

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

fn read_zkagent_file_bounded(path: &std::path::Path) -> anyhow::Result<Vec<u8>> {
    use std::io::Read;

    let file = std::fs::File::open(path)?;
    let max_read = (ZKAGENT_ENVELOPE_MAX_BYTES as u64).saturating_add(1);
    let mut raw = Vec::new();
    file.take(max_read).read_to_end(&mut raw)?;
    Ok(raw)
}

const HASH_FILE_CHUNK_BYTES: usize = 64 * 1024;

fn hash_of_file(path: Option<PathBuf>) -> anyhow::Result<Option<String>> {
    use sha2::{Digest, Sha256};
    use std::io::Read;

    match path {
        Some(path) => {
            let mut file = std::fs::File::open(path)?;
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; HASH_FILE_CHUNK_BYTES];
            loop {
                let read = file.read(&mut buf)?;
                if read == 0 {
                    break;
                }
                hasher.update(&buf[..read]);
            }
            Ok(Some(hex::encode(hasher.finalize())))
        }
        None => Ok(None),
    }
}

fn id_of_receipt(path: Option<PathBuf>) -> anyhow::Result<Option<String>> {
    match path {
        Some(path) => Ok(Some(read_strict_json_file::<Receipt>(&path)?.id)),
        None => Ok(None),
    }
}

pub(crate) fn evaluate_verify(args: VerifyArgs) -> anyhow::Result<Verdict> {
    let VerifyArgs {
        receipt,
        trust,
        expect_purpose,
        subject,
        policy,
        admission,
        commit,
        artifact,
        model,
        data,
        pipeline,
        plan,
        output,
        action,
        invariant,
        expect_invariant,
        expect_invariant_version,
        anchor_checkpoint,
        anchor_inclusion,
        workload_identity,
    } = args;
    let receipt: Receipt = read_strict_json_file(&receipt)?;
    let trust: Trust = read_strict_json_file(&trust)?;
    let invariant = match invariant {
        Some(path) => Some(read_strict_json_file::<Receipt>(&path)?),
        None => None,
    };
    let anchor_checkpoint = match anchor_checkpoint {
        Some(path) => Some(read_strict_json_file::<AnchorCheckpoint>(&path)?),
        None => None,
    };
    let anchor_inclusion = match anchor_inclusion {
        Some(path) => Some(read_strict_json_file::<AnchorInclusionProof>(&path)?),
        None => None,
    };
    let workload_identity = parse_workload_identity(workload_identity)?;
    Ok(judge(&VerifyRequest {
        receipt,
        trust,
        expect_purpose: Some(expect_purpose),
        tenant: None,
        subject_sha256: hash_of_file(subject)?,
        policy_sha256: hash_of_file(policy)?,
        admission_id: id_of_receipt(admission)?,
        commit_id: id_of_receipt(commit)?,
        artifact_sha256: hash_of_file(artifact)?,
        model_sha256: hash_of_file(model)?,
        data_sha256: hash_of_file(data)?,
        pipeline_sha256: hash_of_file(pipeline)?,
        plan_sha256: hash_of_file(plan)?,
        output_sha256: hash_of_file(output)?,
        action_id: id_of_receipt(action)?,
        invariant,
        expect_invariant,
        expect_invariant_version,
        anchor_checkpoint,
        anchor_inclusion,
        receipt_envelope: None,
        receipt_envelope_mmr_proof: None,
        workload_identity,
    }))
}

pub(crate) fn run_verify(args: VerifyArgs) -> anyhow::Result<()> {
    let verdict = evaluate_verify(args)?;
    println!("{}", serde_json::to_string_pretty(&verdict)?);
    std::process::exit(verdict.exit_code());
}

pub(crate) fn run_verify_zkagent(args: VerifyZkAgentArgs) -> anyhow::Result<()> {
    let VerifyZkAgentArgs {
        bundle,
        trust,
        expect_purpose,
        expect_mmr_root,
        mmr_proof,
        anchor_checkpoint,
        subject,
        policy,
        admission,
        commit,
        artifact,
        model,
        data,
        pipeline,
        plan,
        output,
        action,
        invariant,
        expect_invariant,
        expect_invariant_version,
        workload_identity,
    } = args;
    let raw_zkagent = read_zkagent_file_bounded(&bundle)?;
    let trust: Trust = read_strict_json_file(&trust)?;
    let external_mmr_proof = match mmr_proof {
        Some(path) => Some(read_strict_json_file::<AkgMmrV2InclusionProof>(&path)?),
        None => None,
    };
    let anchor_checkpoint = match anchor_checkpoint {
        Some(path) => Some(read_strict_json_file::<AnchorCheckpoint>(&path)?),
        None => None,
    };
    let verdict = match parse_zkagent_input(&raw_zkagent) {
        Ok(ZkAgentInput::CanonicalWire(package)) => {
            if let Err(reason) = validate_canonical_wire_flags(&[
                ("--subject", subject.is_some()),
                ("--policy", policy.is_some()),
                ("--admission", admission.is_some()),
                ("--commit", commit.is_some()),
                ("--artifact", artifact.is_some()),
                ("--model", model.is_some()),
                ("--data", data.is_some()),
                ("--pipeline", pipeline.is_some()),
                ("--plan", plan.is_some()),
                ("--output", output.is_some()),
                ("--action", action.is_some()),
                ("--invariant", invariant.is_some()),
                ("--expect-invariant", expect_invariant.is_some()),
                (
                    "--expect-invariant-version",
                    expect_invariant_version.is_some(),
                ),
                ("--workload-identity", workload_identity.is_some()),
            ]) {
                fail_closed_parse_verdict(reason)
            } else {
                verify_zkagent_wire_package(&ZkAgentWireVerifyRequest {
                    package: *package,
                    trust,
                    expect_purpose: Some(expect_purpose),
                    expect_mmr_root,
                    external_mmr_proof,
                    anchor_checkpoint,
                })
            }
        }
        Ok(ZkAgentInput::InternalBundle(bundle)) => {
            let invariant = match invariant {
                Some(path) => Some(read_strict_json_file::<Receipt>(&path)?),
                None => None,
            };
            let workload_identity = parse_workload_identity(workload_identity)?;
            verify_zkagent_bundle(&ZkAgentVerifyRequest {
                bundle: *bundle,
                trust,
                expect_purpose: Some(expect_purpose),
                expect_mmr_root,
                external_mmr_proof,
                anchor_checkpoint,
                subject_sha256: hash_of_file(subject)?,
                policy_sha256: hash_of_file(policy)?,
                admission_id: id_of_receipt(admission)?,
                commit_id: id_of_receipt(commit)?,
                artifact_sha256: hash_of_file(artifact)?,
                model_sha256: hash_of_file(model)?,
                data_sha256: hash_of_file(data)?,
                pipeline_sha256: hash_of_file(pipeline)?,
                plan_sha256: hash_of_file(plan)?,
                output_sha256: hash_of_file(output)?,
                action_id: id_of_receipt(action)?,
                invariant,
                expect_invariant,
                expect_invariant_version,
                workload_identity,
            })
        }
        Err(reason) => fail_closed_parse_verdict(reason),
    };
    println!("{}", serde_json::to_string_pretty(&verdict)?);
    std::process::exit(verdict.exit_code());
}
