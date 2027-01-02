#![deny(unsafe_code)]
//! Contratos determinísticos de qualificação por tupla `(runtime, seccomp_sha256, image_sha256)`.
//!
//! Nunca invoca processos do sistema operacional e impede que perfis `gVisor`, `runwasi`
//! ou `Firecracker` herdem resultados de contenção observados apenas em `Podman`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const REQUIRED_CONTAINMENT_VECTORS: u8 = 22;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxRuntimeKind {
    PodmanRootlessCrun,
    GVisorRunsc,
    RunwasiWasmtime,
    FirecrackerMicroVm,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ContainerProfileError {
    #[error("digest SHA-256 inválido no campo {field}")]
    InvalidSha256 { field: &'static str },
    #[error("tupla de runtime não qualificada: {passed}/{REQUIRED_CONTAINMENT_VECTORS} vetores aprovados")]
    IncompleteVectorMatrix { passed: u8 },
    #[error("proibida herança de evidência de {evidence_runtime:?} para {target_runtime:?} (A01)")]
    CrossRuntimeInheritanceForbidden {
        target_runtime: SandboxRuntimeKind,
        evidence_runtime: SandboxRuntimeKind,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeQualificationTuple {
    pub runtime: SandboxRuntimeKind,
    pub seccomp_profile_sha256: String,
    pub rootfs_image_sha256: String,
    pub vectors_passed: u8,
    pub independent_review_signed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxAdmissionCheck {
    pub admitted_for_candidate_eval: bool,
    pub runtime_verified: bool,
    pub authority: bool,
    pub tuple_blake3: String,
}

fn is_valid_sha256(s: &str) -> bool {
    s.len() == 64
        && s != "0000000000000000000000000000000000000000000000000000000000000000"
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn evaluate_runtime_tuple(
    target_runtime: SandboxRuntimeKind,
    evidence: &RuntimeQualificationTuple,
) -> Result<SandboxAdmissionCheck, ContainerProfileError> {
    if target_runtime != evidence.runtime {
        return Err(ContainerProfileError::CrossRuntimeInheritanceForbidden {
            target_runtime,
            evidence_runtime: evidence.runtime,
        });
    }
    if !is_valid_sha256(&evidence.seccomp_profile_sha256) {
        return Err(ContainerProfileError::InvalidSha256 {
            field: "seccomp_profile_sha256",
        });
    }
    if !is_valid_sha256(&evidence.rootfs_image_sha256) {
        return Err(ContainerProfileError::InvalidSha256 {
            field: "rootfs_image_sha256",
        });
    }
    if evidence.vectors_passed < REQUIRED_CONTAINMENT_VECTORS {
        return Err(ContainerProfileError::IncompleteVectorMatrix {
            passed: evidence.vectors_passed,
        });
    }

    let preimage = format!(
        "ARKHE:CONTAINER:TUPLE:v1|{:?}|{}|{}|{}|{}",
        evidence.runtime,
        evidence.seccomp_profile_sha256,
        evidence.rootfs_image_sha256,
        evidence.vectors_passed,
        evidence.independent_review_signed
    );
    let tuple_blake3 = blake3::hash(preimage.as_bytes()).to_hex().to_string();

    Ok(SandboxAdmissionCheck {
        admitted_for_candidate_eval: true,
        runtime_verified: evidence.independent_review_signed,
        authority: false,
        tuple_blake3,
    })
}
