use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentStatus {
    pub name: &'static str,
    pub state: &'static str,
    pub detail: &'static str,
}

/// Honest report of this revision. Liveness is not verification.
pub fn component_status() -> Vec<ComponentStatus> {
    vec![
        ComponentStatus {
            name: "liveness",
            state: "UP",
            detail: "the process accepts connections",
        },
        ComponentStatus {
            name: "boot",
            state: "UNAVAILABLE",
            detail: "no measured UEFI boot chain",
        },
        ComponentStatus {
            name: "tpm",
            state: "UNAVAILABLE",
            detail: "a PCR check without a quote stays closed",
        },
        ComponentStatus {
            name: "groth16",
            state: "UNBOUND",
            detail: "proof bytes without a verifying key are not accepted",
        },
        ComponentStatus {
            name: "verify",
            state: "PARTIAL",
            detail: "Ed25519 and a BLAKE3 inclusion path are checked when both are supplied",
        },
        ComponentStatus {
            name: "mcp",
            state: "PARTIAL",
            detail: "JSON-RPC initialize, tools/list and arkhe_status; no model execution",
        },
        ComponentStatus {
            name: "iso",
            state: "PARTIAL",
            detail: "ISO 9660 volume identifier CD001; not a bootable image",
        },
    ]
}
