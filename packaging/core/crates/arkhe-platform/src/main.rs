use arkhe_platform::{
    bill, bill_commercial, encode_caller_token_bearer, generate_caller_token_nonce,
    load_caller_auth_key, load_seats, observe_customer_sla, observe_sla, parse_signing_seed_hex,
    reconcile, sign_caller_token_with_scopes, validate_caller_token_scopes,
    validate_caller_token_ttl, verify_stripe_webhook_signature, CommercialIssuance, ExternalProbe,
    KmsKeyRing, ObservationRow, PriceBook, Probe, ReconcileReport, SignedSlaWindow, SlaSpec,
    DEFAULT_CALLER_TOKEN_TTL_SECONDS, MAX_CALLER_TOKEN_TTL_SECONDS, RECONCILE_SCHEMA,
};
use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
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
    /// Mint a short-lived Ed25519-signed CallerToken ready for `Authorization: Bearer`.
    IssueToken {
        /// Metering seat bound to this CallerToken.
        #[arg(long)]
        seat: String,
        /// Caller subject identifier (e.g. ci-runner or developer service name).
        #[arg(long)]
        subject: String,
        /// Token lifetime in seconds (default 3600, max 86400).
        #[arg(long, default_value_t = DEFAULT_CALLER_TOKEN_TTL_SECONDS)]
        ttl_seconds: i64,
        /// Explicit scope claim(s), repeatable (default: verify:read).
        #[arg(long = "scope")]
        scopes: Vec<String>,
        /// Optional explicit nonce (auto-generated when omitted).
        #[arg(long)]
        nonce: Option<String>,
        /// Path to a file containing the 64-char hex Ed25519 operator signing seed.
        #[arg(long)]
        signing_seed_file: Option<PathBuf>,
        /// Name of an environment variable holding the 64-char hex Ed25519 operator signing seed.
        #[arg(long)]
        signing_seed_env: Option<String>,
        /// Optional operator KMS keyring file to confirm the signing seed matches the active key.
        #[arg(long)]
        keyring: Option<PathBuf>,
        /// Emit structured JSON metadata alongside the hex-encoded bearer token.
        #[arg(long)]
        json: bool,
    },
    /// Revoke a CallerToken nonce or OIDC jti via `POST /v1/auth/revoke`.
    RevokeToken {
        /// Token nonce or jti to revoke.
        #[arg(long)]
        token_id: String,
        /// Token expiration timestamp in Unix seconds (defaults to now + 24h).
        #[arg(long)]
        expires_at: Option<i64>,
        /// Base URL of the verifier service (e.g. https://verify.arkhe.cloud).
        #[arg(long)]
        endpoint: String,
        /// Optional Bearer token used to authenticate against `POST /v1/auth/revoke`.
        #[arg(long)]
        auth_token: Option<String>,
        /// Optional environment variable name holding the Bearer token for `POST /v1/auth/revoke`.
        #[arg(long)]
        auth_token_env: Option<String>,
    },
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
            ttl_seconds,
            scopes,
            nonce,
            signing_seed_file,
            signing_seed_env,
            keyring,
            json,
        } => {
            let ttl = validate_caller_token_ttl(ttl_seconds)?;
            let seed_hex = match (signing_seed_file, signing_seed_env) {
                (Some(path), None) => std::fs::read_to_string(&path).map_err(|e| {
                    anyhow::anyhow!("failed to read signing seed file {}: {e}", path.display())
                })?,
                (None, Some(var_name)) => std::env::var(&var_name)
                    .map_err(|_| anyhow::anyhow!("signing seed env var '{var_name}' is not set"))?,
                (Some(_), Some(_)) => {
                    anyhow::bail!("specify only one of --signing-seed-file or --signing-seed-env")
                }
                (None, None) => {
                    anyhow::bail!("one of --signing-seed-file or --signing-seed-env is required")
                }
            };
            let seed = parse_signing_seed_hex(&seed_hex)?;
            let now = Utc::now().timestamp();
            let kid = if let Some(ring_path) = keyring {
                let ring = KmsKeyRing::load(&ring_path)?;
                let active = ring.active_key()?;
                let derived_pub =
                    hex::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes());
                if derived_pub != active.public_key_hex {
                    anyhow::bail!(
                        "signing seed public key does not match active KMS key '{}'",
                        active.kid
                    );
                }
                if now < active.created_at || now >= active.expires_at {
                    anyhow::bail!(
                        "active KMS key '{}' is outside its validity window",
                        active.kid
                    );
                }
                Some(active.kid.clone())
            } else {
                None
            };
            let effective_scopes = if scopes.is_empty() {
                vec!["verify:read".to_string()]
            } else {
                validate_caller_token_scopes(&scopes)?
            };
            let effective_nonce = nonce.unwrap_or_else(generate_caller_token_nonce);
            let expires_at = now
                .checked_add(ttl)
                .ok_or_else(|| anyhow::anyhow!("expires_at timestamp overflow"))?;
            let token = sign_caller_token_with_scopes(
                &seat,
                &subject,
                now,
                expires_at,
                &effective_nonce,
                &effective_scopes,
                seed,
            )?;
            let bearer = encode_caller_token_bearer(&token)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "schema": token.schema,
                        "token": bearer,
                        "token_type": "Bearer",
                        "kid": kid,
                        "seat": token.seat,
                        "subject": token.subject,
                        "scopes": token.scopes,
                        "nonce": token.nonce,
                        "issued_at": token.issued_at,
                        "expires_at": token.expires_at,
                        "ttl_seconds": ttl,
                    }))?
                );
            } else {
                println!("{bearer}");
            }
        }
        Command::RevokeToken {
            token_id,
            expires_at,
            endpoint,
            auth_token,
            auth_token_env,
        } => {
            if token_id.trim().is_empty()
                || token_id.len() > 128
                || !token_id.bytes().all(|b| b.is_ascii_graphic())
            {
                anyhow::bail!("token_id is invalid");
            }
            let parsed_url = url::Url::parse(&endpoint)
                .map_err(|e| anyhow::anyhow!("invalid --endpoint URL: {e}"))?;
            if !matches!(parsed_url.scheme(), "http" | "https") {
                anyhow::bail!("--endpoint must use http or https");
            }
            let now = Utc::now().timestamp();
            let effective_expires_at = expires_at.unwrap_or(now + MAX_CALLER_TOKEN_TTL_SECONDS);
            if effective_expires_at < 0 {
                anyhow::bail!("--expires-at must be non-negative");
            }
            let bearer =
                match (auth_token, auth_token_env) {
                    (Some(tok), None) => Some(tok),
                    (None, Some(var_name)) => Some(std::env::var(&var_name).map_err(|_| {
                        anyhow::anyhow!("auth token env var '{var_name}' is not set")
                    })?),
                    (Some(_), Some(_)) => {
                        anyhow::bail!("specify only one of --auth-token or --auth-token-env")
                    }
                    (None, None) => None,
                };
            let target = format!("{}/v1/auth/revoke", endpoint.trim_end_matches('/'));
            let client = reqwest::blocking::Client::builder()
                .timeout(std::time::Duration::from_secs(15))
                .build()?;
            let mut req = client.post(&target).json(&serde_json::json!({
                "token_id": token_id,
                "expires_at": effective_expires_at,
            }));
            if let Some(tok) = bearer {
                let raw = tok.trim();
                let header_val = if raw.starts_with("Bearer ") {
                    raw.to_string()
                } else {
                    format!("Bearer {raw}")
                };
                req = req.header(reqwest::header::AUTHORIZATION, header_val);
            }
            let resp = req.send()?;
            let status = resp.status();
            let body = resp.text()?;
            if !status.is_success() {
                anyhow::bail!("revoke failed with HTTP {}: {}", status.as_u16(), body);
            }
            println!("{body}");
        }
    }
    Ok(())
}
