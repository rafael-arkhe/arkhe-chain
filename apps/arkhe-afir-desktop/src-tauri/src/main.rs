#![deny(unsafe_code)]

use std::io::{self, Read};

fn main() {
    let mut buf = String::new();
    if io::stdin().read_to_string(&mut buf).is_err() {
        std::process::exit(1);
    }
    match arkhe_afir_desktop::verify_afir_bundle(&buf) {
        Ok(verdict) => {
            if let Ok(rendered) = serde_json::to_string(&verdict) {
                println!("{rendered}");
                std::process::exit(0);
            }
            std::process::exit(1);
        }
        Err(err) => {
            eprintln!("FAIL_CLOSED: {err}");
            std::process::exit(2);
        }
    }
}
