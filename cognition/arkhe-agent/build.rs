use std::env;
use std::process::Command;

fn main() {
    for var in [
        "ARKHE_GIT_COMMIT",
        "GITHUB_SHA",
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "PROFILE",
        "TARGET",
        "OPT_LEVEL",
        "DEBUG",
    ] {
        println!("cargo:rerun-if-env-changed={var}");
    }

    let git_commit = resolve_git_commit();
    let rustc_version = resolve_rustc_version();
    let build_flags = resolve_build_flags();

    println!("cargo:rustc-env=ARKHE_AGENT_GIT_COMMIT={git_commit}");
    println!("cargo:rustc-env=ARKHE_AGENT_RUSTC_VERSION={rustc_version}");
    println!("cargo:rustc-env=ARKHE_AGENT_BUILD_FLAGS={build_flags}");
}

fn is_valid_git_commit(value: &str) -> bool {
    let trimmed = value.trim();
    (7..=64).contains(&trimmed.len())
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        && trimmed.bytes().any(|b| b != b'0')
}

fn resolve_git_commit() -> String {
    for var in ["ARKHE_GIT_COMMIT", "GITHUB_SHA"] {
        if let Ok(val) = env::var(var) {
            let trimmed = val.trim();
            if is_valid_git_commit(trimmed) {
                return trimmed.to_ascii_lowercase();
            }
        }
    }

    if let Ok(output) = Command::new("git").args(["rev-parse", "HEAD"]).output() {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let trimmed = stdout.trim();
            if is_valid_git_commit(trimmed) {
                return trimmed.to_ascii_lowercase();
            }
        }
    }

    // Fallback determinístico não-nulo apenas quando compilado fora de repositório Git.
    "0000000000000000000000000000000000000001".to_owned()
}

fn resolve_rustc_version() -> String {
    let rustc = env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
    if let Ok(output) = Command::new(rustc).arg("--version").output() {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let trimmed = stdout.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    "rustc unknown".to_owned()
}

fn resolve_build_flags() -> String {
    let target = env::var("TARGET").unwrap_or_else(|_| "unknown-target".to_owned());
    let profile = env::var("PROFILE").unwrap_or_else(|_| "unknown-profile".to_owned());
    let opt_level = env::var("OPT_LEVEL").unwrap_or_else(|_| "0".to_owned());
    let debug = env::var("DEBUG").unwrap_or_else(|_| "false".to_owned());
    let rustflags = env::var("CARGO_ENCODED_RUSTFLAGS")
        .or_else(|_| env::var("RUSTFLAGS"))
        .unwrap_or_default()
        .replace('\x1f', " ");
    format!(
        "target={target}|profile={profile}|opt_level={opt_level}|debug={debug}|rustflags={rustflags}"
    )
}
