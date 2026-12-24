//! CLI independente em Rust para verificação cruzada byte-a-byte `AACA-F0.2` (`TC-157..TC-210+`).
//!
//! Lê um objeto JSON via `stdin` e emite a resposta canônica determinística via `stdout`.

use arkhe_verify_core::aaca_f02_verifier::{
    canonicalize_json_bytes, execute_normative_matrix, verify_merkle_consistency,
    verify_merkle_inclusion,
};
use serde::Deserialize;
use std::io::{self, Read};

#[derive(Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
enum CliRequest {
    ExecuteNormativeMatrix,
    Canonicalize {
        raw_hex: String,
        #[serde(default)]
        validate_f00_schema: bool,
    },
    MerkleInclusion {
        leaf_hash_hex: String,
        leaf_index: u64,
        tree_size: u64,
        audit_path_hex: Vec<String>,
        expected_root_hex: String,
    },
    MerkleConsistency {
        first_size: u64,
        second_size: u64,
        first_root_hex: String,
        second_root_hex: String,
        consistency_path_hex: Vec<String>,
    },
}

fn main() {
    let mut input = String::new();
    if let Err(err) = io::stdin().read_to_string(&mut input) {
        eprintln!("erro ao ler stdin: {err}");
        std::process::exit(2);
    }
    let req: CliRequest = match serde_json::from_str(&input) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("requisição JSON inválida: {err}");
            std::process::exit(2);
        }
    };
    let output = match req {
        CliRequest::ExecuteNormativeMatrix => {
            let cases = execute_normative_matrix();
            serde_json::to_string(&cases).expect("serialização determinística")
        }
        CliRequest::Canonicalize {
            raw_hex,
            validate_f00_schema,
        } => {
            let raw = hex::decode(&raw_hex).unwrap_or_default();
            let res = canonicalize_json_bytes(&raw, validate_f00_schema);
            serde_json::to_string(&res).expect("serialização determinística")
        }
        CliRequest::MerkleInclusion {
            leaf_hash_hex,
            leaf_index,
            tree_size,
            audit_path_hex,
            expected_root_hex,
        } => {
            let res = verify_merkle_inclusion(
                &leaf_hash_hex,
                leaf_index,
                tree_size,
                &audit_path_hex,
                &expected_root_hex,
            );
            serde_json::to_string(&res).expect("serialização determinística")
        }
        CliRequest::MerkleConsistency {
            first_size,
            second_size,
            first_root_hex,
            second_root_hex,
            consistency_path_hex,
        } => {
            let res = verify_merkle_consistency(
                first_size,
                second_size,
                &first_root_hex,
                &second_root_hex,
                &consistency_path_hex,
            );
            serde_json::to_string(&res).expect("serialização determinística")
        }
    };
    println!("{output}");
}
