use arkhe_platform::{
    bill, bill_commercial, load_caller_auth_key, load_seats, observe_customer_sla, observe_sla,
    reconcile, sign_caller_token, verify_stripe_webhook_signature, CommercialIssuance,
    ExternalProbe, KmsKeyRing, ObservationRow, PriceBook, Probe, ReconcileReport, SignedSlaWindow,
    SlaSpec, RECONCILE_SCHEMA,
};
use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};
use std::io::Read;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "arkhe-platform")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check that a seat file loads and list the active count.
    Seats {
        #[arg(long)]
        file: PathBuf,
    },
    /// Sum the file meter into a draft invoice (default) or a finalized commercial invoice (--issue).
    Bill {
        #[arg(long)]
        meter: PathBuf,
        #[arg(long)]
        price_book: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// Issue a finalized commercial invoice (status: "issued", collects_payment: true).
        #[arg(long)]
        issue: bool,
        /// Unique commercial invoice identifier (required with --issue).
        #[arg(long)]
        invoice_id: Option<String>,
        /// Verifiable external payment reference (required with --issue).
        #[arg(long)]
        payment_reference: Option<String>,
        /// External settlement adapter id, e.g. wire-transfer or stripe (required with --issue).
        #[arg(long)]
        settlement_adapter: Option<String>,
        /// Path to JSON output of `arkhe-platform reconcile` confirming ok=true.
        #[arg(long)]
        reconcile_report: Option<PathBuf>,
        /// Optional path to exported provenance_observations JSONL to reconcile inline before issuing.
        #[arg(long)]
        observations: Option<PathBuf>,
    },
    /// Compare probes against an operator window (default, customer_commitment: false) or a signed
    /// customer service window backed by external synthetic probes (--signed-window).
    Sla {
        #[arg(long)]
        spec: Option<PathBuf>,
        #[arg(long)]
        probes: PathBuf,
        #[arg(long)]
        signed_window: Option<PathBuf>,
        #[arg(long)]
        window_auth_key: Option<PathBuf>,
    },
    /// Evaluate independent multi-region external probes against a customer SLA spec.
    CustomerSla {
        #[arg(long)]
        spec: PathBuf,
        #[arg(long)]
        probes: PathBuf,
    },
    /// Verify a Stripe-Signature header against a webhook payload file.
    VerifyWebhook {
        #[arg(long)]
        signature: String,
        #[arg(long)]
        payload: PathBuf,
        #[arg(long)]
        secret: String,
        #[arg(long, default_value_t = 300)]
        tolerance_seconds: i64,
    },
    /// Validate an operator KMS/HSM keyring file and report rotation status.
    KmsCheck {
        #[arg(long)]
        keyring: PathBuf,
    },
    /// Reconcile events.jsonl (billing source) against exported provenance_observations rows (P-07).
    /// Exits non-zero when any discrepancy exists.
    Reconcile {
        #[arg(long)]
        meter: PathBuf,
        #[arg(long)]
        observations: PathBuf,
        #[arg(long)]
        from: Option<DateTime<Utc>>,
        #[arg(long)]
        to: Option<DateTime<Utc>>,
    },
    /// Assina um CallerToken Ed25519 para bootstrap de tenant e fluxos de CI.
    IssueToken {
        /// Identificador do assento (seat) vinculado ao token.
        #[arg(long)]
        seat: String,
        /// Identificador do sujeito (subject) do chamador.
        #[arg(long)]
        subject: String,
        /// Semente privada Ed25519 em hexadecimal (64 caracteres).
        #[arg(long, conflicts_with = "seed_file")]
        seed_hex: Option<String>,
        /// Arquivo contendo a semente privada Ed25519 em hexadecimal (64 caracteres).
        #[arg(long, conflicts_with = "seed_file_env", conflicts_with = "seed_hex")]
        seed_file: Option<PathBuf>,
        /// Nome de variável de ambiente contendo a semente privada em hexadecimal.
        #[arg(long, hide = true)]
        seed_file_env: Option<String>,
        /// Tempo de validade do token em segundos a partir da emissão (padrão: 3600).
        #[arg(long, default_value_t = 3600)]
        ttl_seconds: i64,
        /// Timestamp Unix opcional de emissão (padrão: agora).
        #[arg(long)]
        issued_at: Option<i64>,
        /// Nonce único opcional (gerado aleatoriamente se omitido).
        #[arg(long)]
        nonce: Option<String>,
        /// Grava o token gerado em arquivo opcional.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Emite o cabeçalho pronto `Bearer <hex>` em vez de JSON.
        #[arg(long)]
        bearer: bool,
    },
}

fn generate_random_nonce() -> anyhow::Result<String> {
    let mut buf = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return Ok(format!("n-{}", hex::encode(buf)));
        }
    }
    let now = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let pid = std::process::id();
    let digest = <sha2::Sha256 as sha2::Digest>::digest(format!("{now}:{pid}").as_bytes());
    Ok(format!("n-{}", hex::encode(&digest[..16])))
}

fn resolve_signing_seed(
    seed_hex: Option<String>,
    seed_file: Option<PathBuf>,
) -> anyhow::Result<[u8; 32]> {
    let raw = if let Some(h) = seed_hex {
        h
    } else if let Some(path) = seed_file {
        std::fs::read_to_string(path)?
    } else if let Ok(env_val) = std::env::var("ARKHE_CALLER_SIGNING_SEED_HEX") {
        env_val
    } else {
        anyhow::bail!(
            "informe --seed-hex, --seed-file ou a variável ARKHE_CALLER_SIGNING_SEED_HEX"
        );
    };
    let trimmed = raw.trim();
    let bytes = hex::decode(trimmed)
        .map_err(|_| anyhow::anyhow!("semente Ed25519 deve estar em hexadecimal válido"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("semente Ed25519 deve ter exatamente 32 bytes (64 hex)"))?;
    Ok(arr)
}

fn read_observation_rows(path: &std::path::Path) -> anyhow::Result<Vec<ObservationRow>> {
    let mut rows = Vec::new();
    for line in std::fs::read_to_string(path)?.lines() {
        if line.trim().is_empty() {
            continue;
        }
        rows.push(serde_json::from_str::<ObservationRow>(line)?);
    }
    Ok(rows)
}

fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Seats { file } => {
            let seats = load_seats(&file)?;
            let active = seats.seats.iter().filter(|seat| seat.active).count();
            println!("{active} {}", seats.seat_limit);
        }
        Command::Bill {
            meter,
            price_book,
            out,
            issue,
            invoice_id,
            payment_reference,
            settlement_adapter,
            reconcile_report,
            observations,
        } => {
            let book: PriceBook = serde_json::from_slice(&std::fs::read(price_book)?)?;
            let invoice = if issue {
                let reconciliation_ok = if let Some(report_path) = reconcile_report {
                    let report: ReconcileReport =
                        serde_json::from_slice(&std::fs::read(report_path)?)?;
                    if report.schema != RECONCILE_SCHEMA {
                        anyhow::bail!("reconcile report schema is not {RECONCILE_SCHEMA}");
                    }
                    report.ok
                } else if let Some(obs_path) = observations {
                    let rows = read_observation_rows(&obs_path)?;
                    reconcile(&meter, &rows, None, None)?.ok
                } else {
                    anyhow::bail!("--issue requires --reconcile-report or --observations to verify reconciliation");
                };
                let issuance = CommercialIssuance {
                    invoice_id: invoice_id
                        .ok_or_else(|| anyhow::anyhow!("--invoice-id is required with --issue"))?,
                    payment_reference: payment_reference.ok_or_else(|| {
                        anyhow::anyhow!("--payment-reference is required with --issue")
                    })?,
                    settlement_adapter: settlement_adapter.ok_or_else(|| {
                        anyhow::anyhow!("--settlement-adapter is required with --issue")
                    })?,
                    reconciliation_ok,
                };
                bill_commercial(&meter, &book, &issuance)?
            } else {
                bill(&meter, &book)?
            };
            if let Some(parent) = out.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(&out, serde_json::to_string_pretty(&invoice)? + "\n")?;
            println!(
                "{} {} {}",
                invoice.status, invoice.collects_payment, invoice.total_minor
            );
        }
        Command::Sla {
            spec,
            probes,
            signed_window,
            window_auth_key,
        } => {
            let report = if let Some(window_path) = signed_window {
                let key_path = window_auth_key.ok_or_else(|| {
                    anyhow::anyhow!("--window-auth-key is required with --signed-window")
                })?;
                let window: SignedSlaWindow = serde_json::from_slice(&std::fs::read(window_path)?)?;
                let auth_key = load_caller_auth_key(&key_path)?;
                let mut parsed = Vec::new();
                for line in std::fs::read_to_string(probes)?.lines() {
                    if line.trim().is_empty() {
                        continue;
                    }
                    parsed.push(serde_json::from_str::<ExternalProbe>(line)?);
                }
                observe_customer_sla(&window, &auth_key, &parsed)?
            } else {
                let spec_path = spec.ok_or_else(|| {
                    anyhow::anyhow!("--spec is required when --signed-window is not provided")
                })?;
                let spec: SlaSpec = serde_json::from_slice(&std::fs::read(spec_path)?)?;
                let mut parsed = Vec::new();
                for line in std::fs::read_to_string(probes)?.lines() {
                    if line.trim().is_empty() {
                        continue;
                    }
                    parsed.push(serde_json::from_str::<Probe>(line)?);
                }
                observe_sla(&spec, &parsed)?
            };
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::CustomerSla { spec, probes } => {
            let spec: arkhe_platform::CustomerSlaSpec =
                serde_json::from_slice(&std::fs::read(spec)?)?;
            let mut parsed = Vec::new();
            for line in std::fs::read_to_string(probes)?.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                parsed.push(serde_json::from_str::<
                    arkhe_platform::customer_sla::ExternalProbe,
                >(line)?);
            }
            let report = arkhe_platform::customer_sla::observe_customer_sla(&spec, &parsed)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if report.observed != "PASS" {
                std::process::exit(1);
            }
        }
        Command::VerifyWebhook {
            signature,
            payload,
            secret,
            tolerance_seconds,
        } => {
            let bytes = std::fs::read(payload)?;
            let now = Utc::now().timestamp();
            let ts = verify_stripe_webhook_signature(
                &signature,
                &bytes,
                &secret,
                now,
                tolerance_seconds,
            )?;
            println!("VERIFIED timestamp={ts}");
        }
        Command::KmsCheck { keyring } => {
            let ring = KmsKeyRing::load(&keyring)?;
            let now = Utc::now().timestamp();
            let verify_count = ring.verification_keys(now).len();
            let needs_rotation = ring.needs_rotation(now);
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "schema": ring.schema,
                    "custody_scope": ring.custody_scope,
                    "verification_keys": verify_count,
                    "needs_rotation": needs_rotation,
                }))?
            );
        }
        Command::Reconcile {
            meter,
            observations,
            from,
            to,
        } => {
            let rows = read_observation_rows(&observations)?;
            let report = reconcile(&meter, &rows, from, to)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.ok {
                std::process::exit(1);
            }
        }
        Command::IssueToken {
            seat,
            subject,
            seed_hex,
            seed_file,
            seed_file_env: _,
            ttl_seconds,
            issued_at,
            nonce,
            out,
            bearer,
        } => {
            if ttl_seconds <= 0 {
                anyhow::bail!("--ttl-seconds deve ser maior que zero");
            }
            let seed = resolve_signing_seed(seed_hex, seed_file)?;
            let iat = issued_at.unwrap_or_else(|| Utc::now().timestamp());
            let exp = iat
                .checked_add(ttl_seconds)
                .ok_or_else(|| anyhow::anyhow!("overflow ao calcular expires_at"))?;
            let nonce = match nonce {
                Some(n) => n,
                None => generate_random_nonce()?,
            };
            let token = sign_caller_token(&seat, &subject, iat, exp, &nonce, seed)?;
            let rendered = if bearer {
                format!("Bearer {}", hex::encode(serde_json::to_vec(&token)?))
            } else {
                serde_json::to_string_pretty(&token)?
            };
            if let Some(out_path) = out {
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                std::fs::write(&out_path, format!("{rendered}\n"))?;
            }
            println!("{rendered}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_platform::{
        parse_bearer_caller_token, verify_caller_token, CallerAuthKey, CallerToken,
        CALLER_AUTH_KEY_SCHEMA,
    };
    use ed25519_dalek::SigningKey;

    #[test]
    fn issue_token_cli_parses_and_produces_verifiable_caller_token() {
        let seed = [0x42u8; 32];
        let seed_hex = hex::encode(seed);
        let pub_hex = hex::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes());
        let auth_key = CallerAuthKey {
            schema: CALLER_AUTH_KEY_SCHEMA.to_string(),
            public_key_hex: pub_hex,
        };

        let cli = Cli::try_parse_from([
            "arkhe-platform",
            "issue-token",
            "--seat",
            "prod-core-01",
            "--subject",
            "bootstrap-ci",
            "--seed-hex",
            &seed_hex,
            "--ttl-seconds",
            "1800",
            "--issued-at",
            "1700000000",
            "--nonce",
            "nonce-bootstrap-1",
        ])
        .expect("parse issue-token args");

        match cli.command {
            Command::IssueToken {
                seat,
                subject,
                seed_hex,
                seed_file,
                ttl_seconds,
                issued_at,
                nonce,
                ..
            } => {
                let resolved_seed = resolve_signing_seed(seed_hex, seed_file).unwrap();
                let iat = issued_at.unwrap();
                let exp = iat + ttl_seconds;
                let token: CallerToken = sign_caller_token(
                    &seat,
                    &subject,
                    iat,
                    exp,
                    nonce.as_deref().unwrap(),
                    resolved_seed,
                )
                .unwrap();
                verify_caller_token(&token, &auth_key, iat + 10).unwrap();

                let bearer = format!("Bearer {}", hex::encode(serde_json::to_vec(&token).unwrap()));
                let parsed = parse_bearer_caller_token(&bearer).unwrap();
                assert_eq!(parsed, token);
                verify_caller_token(&parsed, &auth_key, iat + 10).unwrap();
            }
            _ => panic!("expected IssueToken command"),
        }
    }
}
