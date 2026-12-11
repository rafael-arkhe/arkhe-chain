use arkhe_platform::{
    bill, load_seats, observe_customer_sla, observe_sla, reconcile, verify_stripe_webhook_signature,
    CustomerSlaSpec, ExternalProbe, KmsKeyRing, ObservationRow, PriceBook, Probe, SlaSpec,
};
use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};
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
    Seats { #[arg(long)] file: PathBuf },
    /// Sum the file meter into a draft invoice. This does not collect payment.
    Bill {
        #[arg(long)]
        meter: PathBuf,
        #[arg(long)]
        price_book: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Compare operator probes with an operator window. COVERED is not a sold SLA.
    Sla {
        #[arg(long)]
        spec: PathBuf,
        #[arg(long)]
        probes: PathBuf,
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
}

fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Seats { file } => {
            let seats = load_seats(&file)?;
            let active = seats.seats.iter().filter(|seat| seat.active).count();
            println!("{active} {}", seats.seat_limit);
        }
        Command::Bill { meter, price_book, out } => {
            let book: PriceBook = serde_json::from_slice(&std::fs::read(price_book)?)?;
            let invoice = bill(&meter, &book)?;
            if let Some(parent) = out.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&out, serde_json::to_string_pretty(&invoice)? + "\n")?;
            println!("{} {}", invoice.status, invoice.total_minor);
        }
        Command::Sla { spec, probes } => {
            let spec: SlaSpec = serde_json::from_slice(&std::fs::read(spec)?)?;
            let mut parsed = Vec::new();
            for line in std::fs::read_to_string(probes)?.lines() {
                if line.is_empty() {
                    continue;
                }
                parsed.push(serde_json::from_str::<Probe>(line)?);
            }
            let report = observe_sla(&spec, &parsed)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::CustomerSla { spec, probes } => {
            let spec: CustomerSlaSpec = serde_json::from_slice(&std::fs::read(spec)?)?;
            let mut parsed = Vec::new();
            for line in std::fs::read_to_string(probes)?.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                parsed.push(serde_json::from_str::<ExternalProbe>(line)?);
            }
            let report = observe_customer_sla(&spec, &parsed)?;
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
            let ts = verify_stripe_webhook_signature(&signature, &bytes, &secret, now, tolerance_seconds)?;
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
        Command::Reconcile { meter, observations, from, to } => {
            let mut rows = Vec::new();
            for line in std::fs::read_to_string(observations)?.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                rows.push(serde_json::from_str::<ObservationRow>(line)?);
            }
            let report = reconcile(&meter, &rows, from, to)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.ok {
                std::process::exit(1);
            }
        }
    }
    Ok(())
}
