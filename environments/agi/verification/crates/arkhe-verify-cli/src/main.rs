use anyhow::Context;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "arkhe-verify")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Blake3 { hex: String },
    VerifyGguf { json_file: String },
    VerifyC2pa { json_file: String },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Blake3 { hex } => {
            let bytes = hex::decode(hex)?;
            println!(
                "{}",
                hex::encode(arkhe_verify_core::hash::blake3_256(&bytes))
            );
        }
        Command::VerifyGguf { json_file } => {
            let raw =
                std::fs::read_to_string(&json_file).with_context(|| format!("read {json_file}"))?;
            let v: serde_json::Value = serde_json::from_str(&raw)?;
            let cbor = arkhe_verify_core::gguf::canonical::canonicalize_metadata(&v)?;
            println!("{}", hex::encode(cbor));
        }
        Command::VerifyC2pa { json_file } => {
            let raw =
                std::fs::read_to_string(&json_file).with_context(|| format!("read {json_file}"))?;
            let v: serde_json::Value = serde_json::from_str(&raw)?;
            let cbor = arkhe_verify_core::c2pa::claim::canonicalize_claim_v2(&v)?;
            println!("{}", hex::encode(cbor));
        }
    }
    Ok(())
}
