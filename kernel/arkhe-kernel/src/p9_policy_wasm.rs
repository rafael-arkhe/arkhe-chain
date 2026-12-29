//! Verificador determinístico da política P9 e gerador de recibos `SPT-Txn` via `wasmi`.
//!
//! Executa o módulo WebAssembly puro sem imports de host (`arkhe_policy_p9_spt_txn.wasm`),
//! compilado a partir de `verification/crates/arkhe-policy-verify-wasm --no-default-features`,
//! dentro de `wasmi` com:
//! - zero blocos `unsafe`;
//! - pinagem obrigatória de digest SHA-256 no carregamento (*fail-closed*);
//! - rejeição de qualquer import de host/WASI/rede/fs/relógio/aleatoriedade;
//! - orçamento limitado de combustível (`fuel`) e memória linear (`StoreLimits`);
//! - instância isolada (`Store`) por invocação, sem vazamento de estado entre chamadas.

pub use crate::scope_enforcement::{SignedStatusListSnapshot, DOMAIN_P9_STATUS_LIST};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use wasmi::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

/// Artefato WASM determinístico zero-import compilado de `arkhe-policy-verify-wasm --no-default-features`.
pub const EMBEDDED_P9_POLICY_WASM_BYTES: &[u8] =
    include_bytes!("../../../verification/artifacts/arkhe_policy_p9_spt_txn.wasm");

/// Digest SHA-256 pinado de `verification/artifacts/arkhe_policy_p9_spt_txn.wasm`.
pub const PINNED_P9_POLICY_WASM_SHA256: &str =
    "7dafe836e057f9b8d12e34c2e5f11ee64b7a0a4c8a799b4a63778ee26d97391a";

/// Versão ABI esperada de `arkhe_policy_p9_abi_version`.
pub const EXPECTED_P9_WASM_ABI_VERSION: u64 = 1;

/// Esquema canônico da requisição P9 (`SPT-Txn`).
pub const P9_TXN_REQUEST_SCHEMA: &str = "arkhe.p9.spt-txn.v1";

/// Esquema canônico do recibo `SPT-Txn`.
pub const SPT_TXN_RECEIPT_SCHEMA: &str = "arkhe.p9.spt-txn-receipt.v1";

/// Exports obrigatórios validados *fail-closed* no carregamento do módulo WASM P9.
pub const REQUIRED_P9_WASM_EXPORTS: &[&str] = &[
    "memory",
    "arkhe_policy_p9_abi_version",
    "arkhe_policy_alloc",
    "arkhe_policy_free",
    "arkhe_policy_p9_policy_digest",
    "arkhe_policy_p9_eval_spt_txn",
    "arkhe_policy_p9_verify_spt_txn",
];

/// Orçamento padrão de combustível por invocação no verificador WASM P9.
pub const DEFAULT_P9_WASM_FUEL: u64 = 5_000_000;

/// Limite máximo de memória linear por instância WASM P9 (4 MiB / 64 páginas WASM).
pub const MAX_P9_WASM_MEMORY_BYTES: usize = 4 * 1024 * 1024;

/// Capacidade padrão do buffer de saída serializado no guest WASM (64 KiB).
pub const DEFAULT_P9_OUTPUT_BUFFER_BYTES: usize = 65_536;

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Política transacional P9 controlada exclusivamente pelo host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct P9Policy {
    pub policy_id: String,
    pub max_amount_cents: u64,
    pub period_budget_cents: u64,
    pub human_approval_threshold_cents: u64,
    pub max_ttl_secs: i64,
    pub max_nesting_depth: u32,
    pub require_human_approval: bool,
    pub allowed_currencies: BTreeSet<String>,
    pub allowed_counterparties: BTreeSet<String>,
    pub allowed_capabilities: BTreeSet<String>,
    pub allowed_principals: BTreeSet<String>,
    /// Chave pública Ed25519 pinada (64 hex minúsculos) do emissor da `status-list` (`R-I35`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_status_list_pubkey_hex: Option<String>,
    /// Número de sequência mínimo aceito no snapshot da `status-list` (`R-I35`).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub min_status_list_sequence: u64,
}

/// Requisição transacional P9 associada a um Scoped Payment Token (`SPT`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct P9TxnRequest {
    pub schema_version: String,
    pub operation_id: String,
    pub spt_token_id: String,
    pub principal_id: String,
    pub counterparty_id: String,
    pub currency: String,
    pub amount_cents: u64,
    pub token_ceiling_cents: u64,
    pub capability_scope: String,
    pub policy_digest: String,
    pub not_before: i64,
    pub expires_at: i64,
    pub nonce: String,
    #[serde(default)]
    pub human_approval_digest: Option<String>,
    #[serde(default)]
    pub metadata_digest: Option<String>,
    /// Profundidade da cadeia de delegação (`R-I21`, `R-I34`).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub delegation_depth: u32,
    /// Expiração do grant pai na cadeia de delegação (`R-I34`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_expires_at: Option<i64>,
    /// TTL máximo (em segundos) do grant pai na cadeia de delegação (`R-I34`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_ttl_secs: Option<i64>,
}

/// Contexto confiável fornecido pelo host para avaliação P9.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct P9TrustedContext {
    pub policy: P9Policy,
    pub host_now: i64,
    pub cumulative_spent_cents: u64,
    /// Snapshot assinado da `status-list` injetado pelo host no guest WASM (`R-I35`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_list_snapshot: Option<SignedStatusListSnapshot>,
}

/// Recibo determinístico `SPT-Txn` emitido pela política P9 em `ALLOW`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SptTxnReceipt {
    pub schema_version: String,
    pub receipt_type: String,
    pub policy_version: String,
    pub policy_id: String,
    pub verdict: String,
    pub tau_level: String,
    pub operation_id: String,
    pub spt_token_id: String,
    pub principal_id: String,
    pub counterparty_id: String,
    pub currency: String,
    pub amount_cents: u64,
    pub capability_scope: String,
    pub nonce: String,
    pub evaluated_at: i64,
    pub human_approval_digest: Option<String>,
    pub policy_digest: String,
    pub request_digest: String,
    pub receipt_digest: String,
}

/// Resultado da avaliação P9 retornado pelo módulo WASM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct P9EvaluationOutcome {
    pub policy_version: String,
    pub verdict: String,
    pub rejection_code: Option<String>,
    pub policy_digest: Option<String>,
    pub request_digest: Option<String>,
    pub receipt: Option<SptTxnReceipt>,
}

/// Erros *fail-closed* do carregador e executor `wasmi` da política P9.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum P9PolicyWasmError {
    #[error("FAIL_CLOSED: divergência de SHA-256 do artefato WASM P9: esperado {expected}, obtido {actual}")]
    Sha256Mismatch { expected: String, actual: String },

    #[error("FAIL_CLOSED: módulo WASM P9 contém imports de host proibidos: {imports:?}")]
    DisallowedHostImports { imports: Vec<String> },

    #[error("FAIL_CLOSED: módulo WASM P9 sem export obrigatório: {name}")]
    MissingRequiredExport { name: String },

    #[error("FAIL_CLOSED: versão ABI incompatível no módulo WASM P9: esperado {expected}, obtido {actual}")]
    AbiVersionMismatch { expected: u64, actual: u64 },

    #[error("FAIL_CLOSED: falha ao compilar/instanciar módulo WASM P9 em wasmi: {0}")]
    Engine(String),

    #[error("FAIL_CLOSED: falha de alocação/memória no guest WASM P9: {0}")]
    Memory(String),

    #[error("FAIL_CLOSED: trap ou esgotamento de combustível na execução WASM P9: {0}")]
    Execution(String),

    #[error("FAIL_CLOSED: erro ABI/codificação retornado pelo guest WASM P9: código {code}")]
    GuestAbiError { code: i32 },

    #[error("FAIL_CLOSED: falha de serialização/deserialização JSON P9: {0}")]
    Json(String),
}

/// Executor `wasmi` imutável e thread-safe para a política P9 e recibos `SPT-Txn`.
#[derive(Clone)]
pub struct P9PolicyWasmVerifier {
    engine: Engine,
    module: Arc<Module>,
    wasm_sha256: String,
    fuel_budget: u64,
}

impl std::fmt::Debug for P9PolicyWasmVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("P9PolicyWasmVerifier")
            .field("wasm_sha256", &self.wasm_sha256)
            .field("fuel_budget", &self.fuel_budget)
            .finish()
    }
}

impl P9PolicyWasmVerifier {
    /// Carrega o artefato WASM P9 embarcado com verificação obrigatória do SHA-256 pinado.
    pub fn new_embedded() -> Result<Self, P9PolicyWasmError> {
        Self::from_bytes(EMBEDDED_P9_POLICY_WASM_BYTES, PINNED_P9_POLICY_WASM_SHA256)
    }

    /// Carrega bytes WASM verificando SHA-256, ausência total de imports, exports obrigatórios e ABI.
    pub fn from_bytes(wasm_bytes: &[u8], expected_sha256: &str) -> Result<Self, P9PolicyWasmError> {
        let actual_sha256 = hex::encode(Sha256::digest(wasm_bytes));
        if !actual_sha256.eq_ignore_ascii_case(expected_sha256) {
            return Err(P9PolicyWasmError::Sha256Mismatch {
                expected: expected_sha256.to_ascii_lowercase(),
                actual: actual_sha256,
            });
        }

        let mut config = Config::default();
        config.consume_fuel(true);
        let engine = Engine::new(&config);
        let module = Module::new(&engine, wasm_bytes)
            .map_err(|e| P9PolicyWasmError::Engine(e.to_string()))?;

        let imports: Vec<String> = module
            .imports()
            .map(|imp| format!("{}::{}", imp.module(), imp.name()))
            .collect();
        if !imports.is_empty() {
            return Err(P9PolicyWasmError::DisallowedHostImports { imports });
        }

        let export_names: HashSet<String> =
            module.exports().map(|exp| exp.name().to_string()).collect();
        for required in REQUIRED_P9_WASM_EXPORTS {
            if !export_names.contains(*required) {
                return Err(P9PolicyWasmError::MissingRequiredExport {
                    name: (*required).to_string(),
                });
            }
        }

        let verifier = Self {
            engine,
            module: Arc::new(module),
            wasm_sha256: actual_sha256,
            fuel_budget: DEFAULT_P9_WASM_FUEL,
        };

        let abi = verifier.abi_version()?;
        if abi != EXPECTED_P9_WASM_ABI_VERSION {
            return Err(P9PolicyWasmError::AbiVersionMismatch {
                expected: EXPECTED_P9_WASM_ABI_VERSION,
                actual: abi,
            });
        }

        Ok(verifier)
    }

    /// Ajusta o orçamento de combustível (`fuel`) por invocação.
    #[must_use]
    pub fn with_fuel_budget(mut self, fuel_budget: u64) -> Self {
        self.fuel_budget = fuel_budget;
        self
    }

    /// Retorna o digest SHA-256 verificado do artefato WASM carregado.
    #[must_use]
    pub fn wasm_sha256(&self) -> &str {
        &self.wasm_sha256
    }

    fn new_store(&self) -> Result<(Store<StoreLimits>, wasmi::Instance), P9PolicyWasmError> {
        let limits = StoreLimitsBuilder::new()
            .memory_size(MAX_P9_WASM_MEMORY_BYTES)
            .instances(1)
            .tables(2)
            .build();
        let mut store = Store::new(&self.engine, limits);
        store.limiter(|lim| lim);
        store
            .set_fuel(self.fuel_budget)
            .map_err(|e| P9PolicyWasmError::Engine(e.to_string()))?;

        let linker = Linker::<StoreLimits>::new(&self.engine);
        let pre = linker
            .instantiate(&mut store, &self.module)
            .map_err(|e| P9PolicyWasmError::Engine(e.to_string()))?;
        let instance = pre
            .start(&mut store)
            .map_err(|e| P9PolicyWasmError::Execution(e.to_string()))?;
        Ok((store, instance))
    }

    fn alloc_and_write(
        store: &mut Store<StoreLimits>,
        instance: &wasmi::Instance,
        bytes: &[u8],
    ) -> Result<(u32, u32), P9PolicyWasmError> {
        let len = u32::try_from(bytes.len())
            .map_err(|_| P9PolicyWasmError::Memory("entrada excede limite u32".into()))?;
        let alloc = instance
            .get_typed_func::<u32, u32>(&*store, "arkhe_policy_alloc")
            .map_err(|e| P9PolicyWasmError::Engine(e.to_string()))?;
        let ptr = alloc
            .call(&mut *store, len.max(1))
            .map_err(|e| P9PolicyWasmError::Execution(e.to_string()))?;
        if ptr == 0 {
            return Err(P9PolicyWasmError::Memory(
                "arkhe_policy_alloc retornou ponteiro nulo".into(),
            ));
        }
        let memory = instance
            .get_memory(&*store, "memory")
            .ok_or_else(|| P9PolicyWasmError::Memory("export 'memory' ausente".into()))?;
        if !bytes.is_empty() {
            memory
                .write(&mut *store, ptr as usize, bytes)
                .map_err(|e| P9PolicyWasmError::Memory(e.to_string()))?;
        }
        Ok((ptr, len.max(1)))
    }

    fn alloc_buffer(
        store: &mut Store<StoreLimits>,
        instance: &wasmi::Instance,
        cap: usize,
    ) -> Result<(u32, u32), P9PolicyWasmError> {
        let cap_u32 = u32::try_from(cap)
            .map_err(|_| P9PolicyWasmError::Memory("capacidade excede limite u32".into()))?;
        let alloc = instance
            .get_typed_func::<u32, u32>(&*store, "arkhe_policy_alloc")
            .map_err(|e| P9PolicyWasmError::Engine(e.to_string()))?;
        let ptr = alloc
            .call(&mut *store, cap_u32)
            .map_err(|e| P9PolicyWasmError::Execution(e.to_string()))?;
        if ptr == 0 {
            return Err(P9PolicyWasmError::Memory(
                "arkhe_policy_alloc retornou ponteiro nulo para buffer de saída".into(),
            ));
        }
        Ok((ptr, cap_u32))
    }

    fn free_buffer(store: &mut Store<StoreLimits>, instance: &wasmi::Instance, ptr: u32, len: u32) {
        if let Ok(free_fn) = instance.get_typed_func::<(u32, u32), ()>(&*store, "arkhe_policy_free")
        {
            let _ = free_fn.call(&mut *store, (ptr, len));
        }
    }

    fn read_memory(
        store: &Store<StoreLimits>,
        instance: &wasmi::Instance,
        ptr: u32,
        len: usize,
    ) -> Result<Vec<u8>, P9PolicyWasmError> {
        let memory = instance
            .get_memory(store, "memory")
            .ok_or_else(|| P9PolicyWasmError::Memory("export 'memory' ausente".into()))?;
        let mut buf = vec![0u8; len];
        memory
            .read(store, ptr as usize, &mut buf)
            .map_err(|e| P9PolicyWasmError::Memory(e.to_string()))?;
        Ok(buf)
    }

    /// Consulta a versão ABI do módulo WASM P9.
    pub fn abi_version(&self) -> Result<u64, P9PolicyWasmError> {
        let (mut store, instance) = self.new_store()?;
        let func = instance
            .get_typed_func::<(), u64>(&store, "arkhe_policy_p9_abi_version")
            .map_err(|e| P9PolicyWasmError::Engine(e.to_string()))?;
        func.call(&mut store, ())
            .map_err(|e| P9PolicyWasmError::Execution(e.to_string()))
    }

    /// Calcula o digest SHA-256 canônico de uma política P9 via `wasmi`.
    pub fn compute_policy_digest_json(
        &self,
        policy_json: &str,
    ) -> Result<String, P9PolicyWasmError> {
        let (mut store, instance) = self.new_store()?;
        let (pol_ptr, pol_alloc_len) =
            Self::alloc_and_write(&mut store, &instance, policy_json.as_bytes())?;
        let (out_ptr, out_cap) = Self::alloc_buffer(&mut store, &instance, 64)?;

        let func = instance
            .get_typed_func::<(u32, u32, u32, u32), i32>(&store, "arkhe_policy_p9_policy_digest")
            .map_err(|e| P9PolicyWasmError::Engine(e.to_string()))?;
        let rc = func
            .call(
                &mut store,
                (pol_ptr, policy_json.len() as u32, out_ptr, out_cap),
            )
            .map_err(|e| P9PolicyWasmError::Execution(e.to_string()));

        let res = match rc {
            Ok(written) if written == 64 => {
                let bytes = Self::read_memory(&store, &instance, out_ptr, written as usize)?;
                String::from_utf8(bytes)
                    .map_err(|e| P9PolicyWasmError::Json(format!("digest UTF-8 inválido: {e}")))
            }
            Ok(code) => Err(P9PolicyWasmError::GuestAbiError { code }),
            Err(e) => Err(e),
        };

        Self::free_buffer(&mut store, &instance, pol_ptr, pol_alloc_len);
        Self::free_buffer(&mut store, &instance, out_ptr, out_cap);
        res
    }

    /// Calcula o digest SHA-256 canônico de uma [`P9Policy`] tipada via `wasmi`.
    pub fn compute_policy_digest(&self, policy: &P9Policy) -> Result<String, P9PolicyWasmError> {
        let json =
            serde_json::to_string(policy).map_err(|e| P9PolicyWasmError::Json(e.to_string()))?;
        self.compute_policy_digest_json(&json)
    }

    /// Avalia a política P9 sobre JSON bruto via `wasmi`, retornando o JSON de `P9EvaluationOutcome`.
    pub fn evaluate_json(
        &self,
        request_json: &str,
        context_json: &str,
    ) -> Result<String, P9PolicyWasmError> {
        let (mut store, instance) = self.new_store()?;
        let (req_ptr, req_alloc_len) =
            Self::alloc_and_write(&mut store, &instance, request_json.as_bytes())?;
        let (ctx_ptr, ctx_alloc_len) =
            Self::alloc_and_write(&mut store, &instance, context_json.as_bytes())?;
        let (out_ptr, out_cap) =
            Self::alloc_buffer(&mut store, &instance, DEFAULT_P9_OUTPUT_BUFFER_BYTES)?;

        let func = instance
            .get_typed_func::<(u32, u32, u32, u32, u32, u32), i32>(
                &store,
                "arkhe_policy_p9_eval_spt_txn",
            )
            .map_err(|e| P9PolicyWasmError::Engine(e.to_string()))?;

        let rc = func
            .call(
                &mut store,
                (
                    req_ptr,
                    request_json.len() as u32,
                    ctx_ptr,
                    context_json.len() as u32,
                    out_ptr,
                    out_cap,
                ),
            )
            .map_err(|e| P9PolicyWasmError::Execution(e.to_string()));

        let res = match rc {
            Ok(written) if written > 0 && (written as u32) <= out_cap => {
                let bytes = Self::read_memory(&store, &instance, out_ptr, written as usize)?;
                String::from_utf8(bytes)
                    .map_err(|e| P9PolicyWasmError::Json(format!("JSON UTF-8 inválido: {e}")))
            }
            Ok(code) => Err(P9PolicyWasmError::GuestAbiError { code }),
            Err(e) => Err(e),
        };

        Self::free_buffer(&mut store, &instance, req_ptr, req_alloc_len);
        Self::free_buffer(&mut store, &instance, ctx_ptr, ctx_alloc_len);
        Self::free_buffer(&mut store, &instance, out_ptr, out_cap);
        res
    }

    /// Avalia uma requisição P9 tipada via `wasmi` e retorna o veredito e o recibo `SPT-Txn`.
    pub fn evaluate_and_issue_spt_txn(
        &self,
        request: &P9TxnRequest,
        context: &P9TrustedContext,
    ) -> Result<P9EvaluationOutcome, P9PolicyWasmError> {
        let req_json =
            serde_json::to_string(request).map_err(|e| P9PolicyWasmError::Json(e.to_string()))?;
        let ctx_json =
            serde_json::to_string(context).map_err(|e| P9PolicyWasmError::Json(e.to_string()))?;
        let outcome_json = self.evaluate_json(&req_json, &ctx_json)?;
        serde_json::from_str(&outcome_json).map_err(|e| P9PolicyWasmError::Json(e.to_string()))
    }

    /// Verifica um recibo `SPT-Txn` em JSON bruto via `wasmi`.
    pub fn verify_receipt_json(
        &self,
        receipt_json: &str,
        request_json: &str,
        context_json: &str,
    ) -> Result<bool, P9PolicyWasmError> {
        let (mut store, instance) = self.new_store()?;
        let (rec_ptr, rec_alloc_len) =
            Self::alloc_and_write(&mut store, &instance, receipt_json.as_bytes())?;
        let (req_ptr, req_alloc_len) =
            Self::alloc_and_write(&mut store, &instance, request_json.as_bytes())?;
        let (ctx_ptr, ctx_alloc_len) =
            Self::alloc_and_write(&mut store, &instance, context_json.as_bytes())?;

        let func = instance
            .get_typed_func::<(u32, u32, u32, u32, u32, u32), i32>(
                &store,
                "arkhe_policy_p9_verify_spt_txn",
            )
            .map_err(|e| P9PolicyWasmError::Engine(e.to_string()))?;

        let rc = func
            .call(
                &mut store,
                (
                    rec_ptr,
                    receipt_json.len() as u32,
                    req_ptr,
                    request_json.len() as u32,
                    ctx_ptr,
                    context_json.len() as u32,
                ),
            )
            .map_err(|e| P9PolicyWasmError::Execution(e.to_string()));

        let res = match rc {
            Ok(1) => Ok(true),
            Ok(0) => Ok(false),
            Ok(code) => Err(P9PolicyWasmError::GuestAbiError { code }),
            Err(e) => Err(e),
        };

        Self::free_buffer(&mut store, &instance, rec_ptr, rec_alloc_len);
        Self::free_buffer(&mut store, &instance, req_ptr, req_alloc_len);
        Self::free_buffer(&mut store, &instance, ctx_ptr, ctx_alloc_len);
        res
    }

    /// Verifica um [`SptTxnReceipt`] tipado contra a requisição e o contexto P9 via `wasmi`.
    pub fn verify_spt_txn_receipt(
        &self,
        receipt: &SptTxnReceipt,
        request: &P9TxnRequest,
        context: &P9TrustedContext,
    ) -> Result<bool, P9PolicyWasmError> {
        let rec_json =
            serde_json::to_string(receipt).map_err(|e| P9PolicyWasmError::Json(e.to_string()))?;
        let req_json =
            serde_json::to_string(request).map_err(|e| P9PolicyWasmError::Json(e.to_string()))?;
        let ctx_json =
            serde_json::to_string(context).map_err(|e| P9PolicyWasmError::Json(e.to_string()))?;
        self.verify_receipt_json(&rec_json, &req_json, &ctx_json)
    }
}
