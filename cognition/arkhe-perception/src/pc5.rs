//! Contrato de execução `PC-5` para aceleração TensorRT/CUDA em Jetson Orin.
//!
//! Mantém separação estrita e verificável entre:
//! - validação determinística de contrato/manifesto em CPU (`ContractValidCpuOnly`, nunca PASS de hardware);
//! - verificação em bancada/hardware real Jetson Orin GPU (`HardwarePass` apenas com evidência real).

use crate::vision::AiArtifactPin;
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
