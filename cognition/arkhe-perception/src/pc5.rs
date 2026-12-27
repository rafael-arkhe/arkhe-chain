//! Contrato de execução `PC-5` para aceleração TensorRT/CUDA em Jetson Orin.
//!
//! Mantém separação estrita e verificável entre:
//! - validação determinística de contrato/manifesto em CPU (`ContractValidCpuOnly`, nunca PASS de hardware);
//! - verificação em bancada/hardware real Jetson Orin GPU (`HardwarePass` apenas com evidência real).

use crate::vision::{normalize_sha256_hex, AiArtifactPin};
use arkhe_cognition_sdk::Digest32;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Versão canônica do contrato de execução `PC-5` para Jetson Orin / TensorRT.
pub const PC5_CONTRACT_VERSION: &str = "pc5-orin-trt/v1";

/// Orçamento normativo máximo `PC-5` para latência p95 do tier de detecção (35,0 ms).
pub const PC5_MAX_LATENCY_P95_MS: f64 = 35.0;

/// Orçamento normativo máximo `PC-5` para latência p99 do tier de detecção (50,0 ms).
pub const PC5_MAX_LATENCY_P99_MS: f64 = 50.0;

/// Versão major mínima de CUDA esperada em Jetson Orin.
pub const PC5_MIN_ORIN_CUDA_MAJOR: u16 = 11;

/// Versão major mínima de TensorRT esperada em Jetson Orin.
pub const PC5_MIN_TENSORRT_MAJOR: u16 = 8;

/// Perfil de precisão numérica do engine TensorRT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Pc5PrecisionProfile {
    Fp16,
    Int8Calibrated,
    Bf16,
    Fp32,
}

impl Pc5PrecisionProfile {
    /// Retorna o identificador textual canônico do perfil de precisão.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Fp16 => "FP16",
            Self::Int8Calibrated => "INT8_CALIBRATED",
            Self::Bf16 => "BF16",
            Self::Fp32 => "FP32",
        }
    }
}

impl fmt::Display for Pc5PrecisionProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Ambiente efetivo de execução onde o contrato `PC-5` está sendo avaliado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Pc5ExecutionEnvironment {
    /// Execução real em GPU NVIDIA Jetson Orin com TensorRT/CUDA.
    JetsonOrinGpu,
    /// Validação determinística de contrato/manifesto em host CPU (sem GPU Orin).
    CpuContractValidation,
}

impl Pc5ExecutionEnvironment {
    /// Retorna o identificador textual canônico do ambiente de execução.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::JetsonOrinGpu => "JETSON_ORIN_GPU",
            Self::CpuContractValidation => "CPU_CONTRACT_VALIDATION",
        }
    }
}

/// Manifesto verificável do artefato TensorRT exigido pelo contrato `PC-5`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pc5TensorRtManifest {
    /// Nome lógico do engine TensorRT (ex.: `"yolov8n_640x480_fp16.engine"`).
    pub engine_name: String,
    /// Digest SHA-256 hexadecimal de 64 caracteres não nulos do arquivo `.engine`.
    pub engine_sha256: String,
    /// Pinagem completa opcional de cadeia de suprimentos de IA (Ring 0–6 v7).
    #[serde(default)]
    pub artifact_pin: Option<AiArtifactPin>,
    /// Perfil de precisão exigido para inferência.
    pub precision: Pc5PrecisionProfile,
    /// Largura esperada do quadro de entrada em pixels.
    pub input_width: u16,
    /// Altura esperada do quadro de entrada em pixels.
    pub input_height: u16,
    /// Tamanho máximo de lote suportado pelo engine.
    pub max_batch_size: u16,
    /// Versão major mínima de TensorRT exigida no alvo Orin.
    pub expected_tensorrt_major: u16,
    /// Versão major mínima de CUDA exigida no alvo Orin.
    pub expected_cuda_major: u16,
}

/// Contrato de execução `PC-5` para aceleração TensorRT/CUDA em Jetson Orin.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pc5AcceleratorContract {
    /// Versão do contrato (ex.: `PC5_CONTRACT_VERSION`).
    pub contract_version: String,
    /// Manifesto imutável do engine TensorRT.
    pub manifest: Pc5TensorRtManifest,
    /// Orçamento máximo de latência p95 em milissegundos (deve ser `> 0.0` e `<= 35.0`).
    pub latency_budget_p95_ms: f64,
    /// Orçamento máximo de latência p99 em milissegundos (deve ser `>= latency_budget_p95_ms` e `<= 50.0`).
    pub latency_budget_p99_ms: f64,
    /// Taxa mínima alvo de quadros por segundo (`> 0.0`).
    pub min_fps: f64,
    /// Exige confirmação explícita de aceleração em hardware GPU para emitir `HardwarePass`.
    pub require_hardware_acceleration_for_pass: bool,
}

/// Evidências observadas em tempo de execução submetidas ao verificador `PC-5`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pc5RuntimeObservation {
    /// Ambiente onde a verificação está executando (GPU Orin real vs. CPU).
    pub environment: Pc5ExecutionEnvironment,
    /// Flag reportada pelo runtime indicando aceleração em hardware GPU.
    pub hardware_accelerated: bool,
    /// Identificador do dispositivo GPU reportado (ex.: `"NVIDIA Jetson AGX Orin"`).
    pub device_name: Option<String>,
    /// Versão major de CUDA detectada no alvo.
    pub cuda_major: Option<u16>,
    /// Versão major de TensorRT detectada no alvo.
    pub tensorrt_major: Option<u16>,
    /// Digest SHA-256 calculado sobre o arquivo `.engine` carregado em runtime.
    pub observed_engine_sha256: Option<String>,
    /// Perfil de precisão efetivamente ativo na sessão TensorRT.
    pub observed_precision: Option<Pc5PrecisionProfile>,
    /// Latência p50 medida em milissegundos.
    pub observed_p50_ms: Option<f64>,
    /// Latência p95 medida em milissegundos.
    pub observed_p95_ms: Option<f64>,
    /// Latência p99 medida em milissegundos.
    pub observed_p99_ms: Option<f64>,
    /// Quantidade de quadros processados na janela de medição.
    pub observed_frames: u64,
}

/// Estado final da verificação do contrato `PC-5`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Pc5VerificationStatus {
    /// Todos os critérios do contrato e da execução em GPU Jetson Orin real foram confirmados.
    HardwarePass,
    /// Contrato e manifesto válidos em CPU, mas sem verificação em hardware GPU Orin (nunca é PASS de hardware).
    ContractValidCpuOnly,
    /// Falha fail-closed por violação de contrato, divergência de manifesto, orçamento excedido ou alegação forjada.
    Failed,
}

impl Pc5VerificationStatus {
    /// Retorna a representação textual canônica do status de verificação.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::HardwarePass => "HARDWARE_PASS",
            Self::ContractValidCpuOnly => "CONTRACT_VALID_CPU_ONLY",
            Self::Failed => "FAILED",
        }
    }
}

/// Resultado auditável da verificação do contrato `PC-5`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pc5VerificationResult {
    /// Veredito estruturado (`HardwarePass`, `ContractValidCpuOnly` ou `Failed`).
    pub status: Pc5VerificationStatus,
    /// Ambiente efetivo da verificação.
    pub environment: Pc5ExecutionEnvironment,
    /// Indica se o contrato estático e o manifesto passaram na validação estrutural.
    pub contract_valid: bool,
    /// Invariante estrito: `true` somente quando `status == HardwarePass` em `JetsonOrinGpu`.
    pub hardware_verified: bool,
    /// Classificação epistemológica explícita para evitar confusão entre CPU e hardware Orin.
    pub epistemic_label: String,
    /// Lista ordenada de violações detectadas (vazia apenas quando não houve falha).
    pub violations: Vec<String>,
    /// Digest BLAKE3 determinístico vinculando o contrato avaliado.
    pub contract_digest: Digest32,
}

/// Contrato do verificador de conformidade `PC-5` (Jetson Orin / TensorRT).
pub trait Pc5ContractVerifier {
    /// Avalia `contract` contra `observation` em modo fail-closed, garantindo separação honesta
    /// entre validação de contrato em CPU e confirmação em hardware GPU Orin real.
    fn verify_contract(
        &self,
        contract: &Pc5AcceleratorContract,
        observation: &Pc5RuntimeObservation,
    ) -> Pc5VerificationResult;
}

const PC5_CONTRACT_DIGEST_DOMAIN: &[u8] = b"AKG:PERCEPTION:PC5_CONTRACT:v1\0";
const EPISTEMIC_HARDWARE_CONFIRMED: &str = "CONFIRMADO_HARDWARE_ORIN";
const EPISTEMIC_CPU_CONTRACT_ONLY: &str = "NAO_VERIFICADO_EM_HARDWARE_CPU";
const EPISTEMIC_FAIL_CLOSED: &str = "REJEITADO_FAIL_CLOSED";

impl Pc5AcceleratorContract {
    /// Calcula o digest BLAKE3 determinístico sobre os campos normativos do contrato `PC-5`.
    pub fn contract_digest(&self) -> Digest32 {
        let mut payload = Vec::with_capacity(256);
        payload.extend_from_slice(self.contract_version.trim().as_bytes());
        payload.push(0);
        payload.extend_from_slice(self.manifest.engine_name.trim().as_bytes());
        payload.push(0);
        payload.extend_from_slice(
            self.manifest
                .engine_sha256
                .trim()
                .to_ascii_lowercase()
                .as_bytes(),
        );
        payload.push(0);
        payload.extend_from_slice(self.manifest.precision.as_str().as_bytes());
        payload.push(0);
        payload.extend_from_slice(&self.manifest.input_width.to_le_bytes());
        payload.extend_from_slice(&self.manifest.input_height.to_le_bytes());
        payload.extend_from_slice(&self.manifest.max_batch_size.to_le_bytes());
        payload.extend_from_slice(&self.manifest.expected_tensorrt_major.to_le_bytes());
        payload.extend_from_slice(&self.manifest.expected_cuda_major.to_le_bytes());
        payload.extend_from_slice(&self.latency_budget_p95_ms.to_bits().to_le_bytes());
        payload.extend_from_slice(&self.latency_budget_p99_ms.to_bits().to_le_bytes());
        payload.extend_from_slice(&self.min_fps.to_bits().to_le_bytes());
        payload.push(u8::from(self.require_hardware_acceleration_for_pass));
        if let Some(pin) = &self.manifest.artifact_pin {
            payload.extend_from_slice(pin.model_id.trim().as_bytes());
            payload.push(0);
            payload.extend_from_slice(pin.hf_commit_sha.trim().to_ascii_lowercase().as_bytes());
            payload.push(0);
            payload.extend_from_slice(pin.expected_sha256.trim().to_ascii_lowercase().as_bytes());
            payload.push(0);
            payload.extend_from_slice(&pin.policy_epoch.to_le_bytes());
            payload.extend_from_slice(&pin.safety_plane_epoch.to_le_bytes());
            payload.extend_from_slice(pin.signature_ref.trim().as_bytes());
        }
        Digest32::blake3(PC5_CONTRACT_DIGEST_DOMAIN, &payload)
    }

    /// Valida estaticamente todos os invariantes do contrato e manifesto TensorRT em modo fail-closed.
    pub fn validate_static(&self) -> Result<String, Vec<String>> {
        let mut violations = Vec::new();
        if self.contract_version.trim() != PC5_CONTRACT_VERSION {
            violations.push(format!(
                "contract_version inválido: esperado '{PC5_CONTRACT_VERSION}', recebido '{}'",
                self.contract_version
            ));
        }
        if self.manifest.engine_name.trim().is_empty() {
            violations.push("manifest.engine_name não pode ser vazio".into());
        }
        let normalized_sha = match normalize_sha256_hex(&self.manifest.engine_sha256) {
            Ok(hex) => Some(hex),
            Err(err) => {
                violations.push(format!("manifest.engine_sha256 inválido: {err}"));
                None
            }
        };
        if let Some(pin) = &self.manifest.artifact_pin {
            match pin.validate() {
                Ok(pin_sha) => {
                    if let Some(ref engine_sha) = normalized_sha {
                        if engine_sha != &pin_sha {
                            violations.push(format!(
                                "divergência SHA-256 entre manifest.engine_sha256 ({engine_sha}) e artifact_pin ({pin_sha})"
                            ));
                        }
                    }
                }
                Err(err) => {
                    violations.push(format!("manifest.artifact_pin inválido: {err}"));
                }
            }
        }
        if self.manifest.input_width == 0 || self.manifest.input_height == 0 {
            violations.push("dimensões de entrada TensorRT devem ser maiores que zero".into());
        }
        if self.manifest.max_batch_size == 0 {
            violations.push("manifest.max_batch_size deve ser >= 1".into());
        }
        if self.manifest.expected_tensorrt_major < PC5_MIN_TENSORRT_MAJOR {
            violations.push(format!(
                "expected_tensorrt_major ({}) abaixo do mínimo Orin ({PC5_MIN_TENSORRT_MAJOR})",
                self.manifest.expected_tensorrt_major
            ));
        }
        if self.manifest.expected_cuda_major < PC5_MIN_ORIN_CUDA_MAJOR {
            violations.push(format!(
                "expected_cuda_major ({}) abaixo do mínimo Orin ({PC5_MIN_ORIN_CUDA_MAJOR})",
                self.manifest.expected_cuda_major
            ));
        }
        if !self.latency_budget_p95_ms.is_finite()
            || self.latency_budget_p95_ms <= 0.0
            || self.latency_budget_p95_ms > PC5_MAX_LATENCY_P95_MS
        {
            violations.push(format!(
                "latency_budget_p95_ms ({}) deve estar em (0.0, {PC5_MAX_LATENCY_P95_MS}]",
                self.latency_budget_p95_ms
            ));
        }
        if !self.latency_budget_p99_ms.is_finite()
            || self.latency_budget_p99_ms < self.latency_budget_p95_ms
            || self.latency_budget_p99_ms > PC5_MAX_LATENCY_P99_MS
        {
            violations.push(format!(
                "latency_budget_p99_ms ({}) deve estar em [p95, {PC5_MAX_LATENCY_P99_MS}]",
                self.latency_budget_p99_ms
            ));
        }
        if !self.min_fps.is_finite() || self.min_fps <= 0.0 {
            violations.push(format!("min_fps ({}) deve ser finito e > 0", self.min_fps));
        }
        if !self.require_hardware_acceleration_for_pass {
            violations.push(
                "require_hardware_acceleration_for_pass deve permanecer true (proibido forjar PASS de hardware em CPU)"
                    .into(),
            );
        }

        if violations.is_empty() {
            Ok(normalized_sha.expect("sha256 válido quando sem violações"))
        } else {
            Err(violations)
        }
    }
}

/// Verificador canônico fail-closed do contrato de execução `PC-5` para Jetson Orin / TensorRT.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultPc5ContractVerifier;

impl DefaultPc5ContractVerifier {
    /// Cria uma nova instância do verificador `PC-5`.
    pub fn new() -> Self {
        Self
    }
}

impl Pc5ContractVerifier for DefaultPc5ContractVerifier {
    fn verify_contract(
        &self,
        contract: &Pc5AcceleratorContract,
        observation: &Pc5RuntimeObservation,
    ) -> Pc5VerificationResult {
        let contract_digest = contract.contract_digest();
        let (contract_valid, expected_sha256, mut violations) = match contract.validate_static() {
            Ok(sha) => (true, Some(sha), Vec::new()),
            Err(errs) => (false, None, errs),
        };

        match observation.environment {
            Pc5ExecutionEnvironment::CpuContractValidation => {
                // Disciplina epistemológica estrita: CPU NUNCA pode reivindicar hardware_accelerated=true
                // nem emitir HardwarePass.
                if observation.hardware_accelerated {
                    violations.push(
                        "FAIL_CLOSED: hardware_accelerated=true é proibido em ambiente CpuContractValidation (tentativa de forjar PASS de GPU em CPU)"
                            .into(),
                    );
                }
                if let Some(ref obs_sha) = observation.observed_engine_sha256 {
                    match normalize_sha256_hex(obs_sha) {
                        Ok(norm) => {
                            if let Some(ref expected) = expected_sha256 {
                                if &norm != expected {
                                    violations.push(format!(
                                        "divergência SHA-256 em observação CPU: esperado {expected}, recebido {norm}"
                                    ));
                                }
                            }
                        }
                        Err(err) => {
                            violations
                                .push(format!("observed_engine_sha256 inválido em CPU: {err}"));
                        }
                    }
                }
                if let Some(obs_prec) = observation.observed_precision {
                    if obs_prec != contract.manifest.precision {
                        violations.push(format!(
                            "precisão observada ({obs_prec}) diverge do manifesto ({})",
                            contract.manifest.precision
                        ));
                    }
                }
                for (name, val) in [
                    ("observed_p50_ms", observation.observed_p50_ms),
                    ("observed_p95_ms", observation.observed_p95_ms),
                    ("observed_p99_ms", observation.observed_p99_ms),
                ] {
                    if let Some(v) = val {
                        if !v.is_finite() || v <= 0.0 {
                            violations.push(format!(
                                "{name} inválido em observação CPU: deve ser finito e > 0"
                            ));
                        }
                    }
                }

                if violations.is_empty() {
                    Pc5VerificationResult {
                        status: Pc5VerificationStatus::ContractValidCpuOnly,
                        environment: observation.environment,
                        contract_valid,
                        hardware_verified: false,
                        epistemic_label: EPISTEMIC_CPU_CONTRACT_ONLY.into(),
                        violations,
                        contract_digest,
                    }
                } else {
                    Pc5VerificationResult {
                        status: Pc5VerificationStatus::Failed,
                        environment: observation.environment,
                        contract_valid,
                        hardware_verified: false,
                        epistemic_label: EPISTEMIC_FAIL_CLOSED.into(),
                        violations,
                        contract_digest,
                    }
                }
            }
            Pc5ExecutionEnvironment::JetsonOrinGpu => {
                if !observation.hardware_accelerated {
                    violations
                        .push("FAIL_CLOSED: JetsonOrinGpu exige hardware_accelerated=true".into());
                }
                match observation.device_name.as_deref() {
                    Some(name) if name.to_ascii_lowercase().contains("orin") => {}
                    Some(name) => {
                        violations.push(format!(
                            "dispositivo GPU '{}' não corresponde a hardware Jetson Orin",
                            name
                        ));
                    }
                    None => {
                        violations.push(
                            "device_name obrigatório para confirmação em JetsonOrinGpu".into(),
                        );
                    }
                }
                match observation.cuda_major {
                    Some(major) if major >= contract.manifest.expected_cuda_major => {}
                    Some(major) => violations.push(format!(
                        "CUDA major observado ({major}) abaixo do exigido ({})",
                        contract.manifest.expected_cuda_major
                    )),
                    None => violations.push("cuda_major obrigatório em JetsonOrinGpu".into()),
                }
                match observation.tensorrt_major {
                    Some(major) if major >= contract.manifest.expected_tensorrt_major => {}
                    Some(major) => violations.push(format!(
                        "TensorRT major observado ({major}) abaixo do exigido ({})",
                        contract.manifest.expected_tensorrt_major
                    )),
                    None => violations.push("tensorrt_major obrigatório em JetsonOrinGpu".into()),
                }
                match observation.observed_engine_sha256.as_deref() {
                    Some(raw_sha) => match normalize_sha256_hex(raw_sha) {
                        Ok(norm) => {
                            if let Some(ref expected) = expected_sha256 {
                                if &norm != expected {
                                    violations.push(format!(
                                        "divergência SHA-256 do engine TensorRT: esperado {expected}, observado {norm}"
                                    ));
                                }
                            }
                        }
                        Err(err) => {
                            violations.push(format!("observed_engine_sha256 inválido: {err}"));
                        }
                    },
                    None => violations.push(
                        "observed_engine_sha256 obrigatório para atestação em JetsonOrinGpu".into(),
                    ),
                }
                match observation.observed_precision {
                    Some(prec) if prec == contract.manifest.precision => {}
                    Some(prec) => violations.push(format!(
                        "precisão TensorRT observada ({prec}) diverge do contrato ({})",
                        contract.manifest.precision
                    )),
                    None => {
                        violations.push("observed_precision obrigatório em JetsonOrinGpu".into());
                    }
                }
                if observation.observed_frames == 0 {
                    violations.push("observed_frames deve ser >= 1 em JetsonOrinGpu".into());
                }
                match observation.observed_p95_ms {
                    Some(p95) if p95.is_finite() && p95 > 0.0 => {
                        if p95 > contract.latency_budget_p95_ms {
                            violations.push(format!(
                                "latência p95 observada ({p95:.3} ms) excede orçamento PC-5 ({:.3} ms)",
                                contract.latency_budget_p95_ms
                            ));
                        }
                    }
                    Some(p95) => {
                        violations.push(format!("observed_p95_ms inválido ({p95})"));
                    }
                    None => violations.push("observed_p95_ms obrigatório em JetsonOrinGpu".into()),
                }
                if let Some(p99) = observation.observed_p99_ms {
                    if !p99.is_finite() || p99 <= 0.0 {
                        violations.push(format!("observed_p99_ms inválido ({p99})"));
                    } else if p99 > contract.latency_budget_p99_ms {
                        violations.push(format!(
                            "latência p99 observada ({p99:.3} ms) excede orçamento PC-5 ({:.3} ms)",
                            contract.latency_budget_p99_ms
                        ));
                    }
                }
                if let Some(p50) = observation.observed_p50_ms {
                    if !p50.is_finite() || p50 <= 0.0 {
                        violations.push(format!("observed_p50_ms inválido ({p50})"));
                    }
                }

                if violations.is_empty() {
                    Pc5VerificationResult {
                        status: Pc5VerificationStatus::HardwarePass,
                        environment: observation.environment,
                        contract_valid,
                        hardware_verified: true,
                        epistemic_label: EPISTEMIC_HARDWARE_CONFIRMED.into(),
                        violations,
                        contract_digest,
                    }
                } else {
                    Pc5VerificationResult {
                        status: Pc5VerificationStatus::Failed,
                        environment: observation.environment,
                        contract_valid,
                        hardware_verified: false,
                        epistemic_label: EPISTEMIC_FAIL_CLOSED.into(),
                        violations,
                        contract_digest,
                    }
                }
            }
        }
    }
}
