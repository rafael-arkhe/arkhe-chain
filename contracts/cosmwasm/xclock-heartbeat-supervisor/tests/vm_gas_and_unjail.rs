use std::path::PathBuf;
use std::process::Command;

use cosmwasm_vm::testing::{mock_env, mock_info, mock_instance_with_gas_limit};
use cosmwasm_vm::{call_instantiate_raw, call_query_raw, call_sudo_raw};
use serde_json::Value;

use xclock_heartbeat_supervisor::msg::{
    HeartbeatStateResponse, InstantiateMsg, JailRecoveryCapabilityResponse, QueryMsg, SudoMsg,
};

// Rust 1.85+ removed `__rust_probestack` from compiler_builtins on x86_64 Linux,
// while `wasmer-vm 4.3.7` (pulled in by `cosmwasm-vm 2.3.0`) still references it.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
core::arch::global_asm!(
    ".global __rust_probestack",
    ".type __rust_probestack, @function",
    "__rust_probestack:",
    "mov r11, rax",
    "2:",
    "cmp r11, 0x1000",
    "jb 3f",
    "sub rsp, 0x1000",
    "test dword ptr [rsp + 8], eax",
    "sub r11, 0x1000",
    "jmp 2b",
    "3:",
    "sub rsp, r11",
    "test dword ptr [rsp + 8], eax",
    "add rsp, rax",
    "ret",
);

/// Multiplicador conservador de gás CosmWasm VM -> Cosmos SDK (100_000 VM gas por 1 Cosmos gas).
/// O `wasmd` moderno usa 140_000, portanto dividir por 100_000 produz um limite superior conservador.
const CONSERVATIVE_VM_GAS_PER_COSMOS_GAS: u64 = 100_000;
const JUNO_XCLOCK_V2_GAS_CAP: u64 = 100_000;
const TARGET_MAX_COSMOS_GAS: u64 = 40_000;
const INSTANCE_VM_GAS_LIMIT: u64 = 50_000_000_000;

fn workspace_root_from_manifest(manifest_dir: &std::path::Path) -> PathBuf {
    manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .expect("contracts/cosmwasm/xclock-heartbeat-supervisor deve estar sob a raiz do workspace")
        .to_path_buf()
}

fn workspace_target_dir(workspace_root: &std::path::Path) -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace_root.join("target"))
}

fn build_and_load_wasm() -> Vec<u8> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = workspace_root_from_manifest(&manifest_dir);
    let release_dir = workspace_target_dir(&workspace_root)
        .join("wasm32-unknown-unknown")
        .join("wasm-release");
    let wasm_path = release_dir.join("xclock_heartbeat_supervisor.wasm");

    let status = Command::new("cargo")
        .current_dir(&workspace_root)
        .env(
            "RUSTFLAGS",
            "-Dwarnings -C link-arg=--allow-undefined -C target-cpu=mvp",
        )
        .args([
            "build",
            "--locked",
            "--profile",
            "wasm-release",
            "--lib",
            "--target",
            "wasm32-unknown-unknown",
            "-p",
            "xclock-heartbeat-supervisor",
        ])
        .status()
        .expect(
            "falha ao executar cargo build --profile wasm-release --target wasm32-unknown-unknown",
        );
    assert!(
        status.success(),
        "compilação wasm32-unknown-unknown do supervisor x/clock v2 falhou"
    );

    let mvp_path = release_dir.join("xclock_heartbeat_supervisor_mvp.wasm");

    let wasm_opt_bin = std::env::var("WASM_OPT")
        .ok()
        .or_else(|| {
            let candidate = PathBuf::from("/tmp/binaryen/bin/wasm-opt");
            candidate.is_file().then(|| candidate.display().to_string())
        })
        .unwrap_or_else(|| "wasm-opt".to_string());

    let opt_ok = Command::new(&wasm_opt_bin)
        .args([
            "-Os",
            "--enable-bulk-memory",
            "--enable-sign-ext",
            "--llvm-memory-copy-fill-lowering",
            "--signext-lowering",
        ])
        .arg(&wasm_path)
        .arg("-o")
        .arg(&mvp_path)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    let artifact_path = if opt_ok && mvp_path.is_file() {
        mvp_path
    } else {
        wasm_path
    };

    std::fs::read(&artifact_path).unwrap_or_else(|err| {
        panic!(
            "falha ao ler binário WASM compilado em {}: {err}",
            artifact_path.display()
        )
    })
}

fn assert_contract_result_ok(raw_json: &[u8], context: &str) -> Value {
    let val: Value = serde_json::from_slice(raw_json)
        .unwrap_or_else(|err| panic!("{context}: resposta JSON inválida: {err}"));
    assert!(
        val.get("ok").is_some(),
        "{context}: esperado resultado ok, obtido: {val}"
    );
    val["ok"].clone()
}

#[test]
fn vm_clock_end_block_gas_is_well_under_100k_cap_and_sudo_unjail_succeeds() {
    let wasm = build_and_load_wasm();
    let mut instance = mock_instance_with_gas_limit(&wasm, INSTANCE_VM_GAS_LIMIT);

    let mut env = mock_env();
    env.block.height = 10_000;
    let info = mock_info("juno1admin", &[]);

    let env_bytes = serde_json::to_vec(&env).unwrap();
    let info_bytes = serde_json::to_vec(&info).unwrap();

    let init_msg = serde_json::to_vec(&InstantiateMsg {
        admin: None,
        max_endblocker_gas: Some(JUNO_XCLOCK_V2_GAS_CAP),
    })
    .unwrap();
    let init_raw = call_instantiate_raw(&mut instance, &env_bytes, &info_bytes, &init_msg).unwrap();
    assert_contract_result_ok(&init_raw, "instantiate");

    // 1. Verificação pré-registro obrigatória: Sudo(unjail) deve suceder com zero erros na VM.
    let unjail_msg = serde_json::to_vec(&SudoMsg::Unjail {}).unwrap();
    let unjail_raw = call_sudo_raw(&mut instance, &env_bytes, &unjail_msg).unwrap();
    assert_contract_result_ok(&unjail_raw, "Sudo(unjail)");

    // Confirma via query read-only JailRecoveryCapability.
    let cap_query = serde_json::to_vec(&QueryMsg::JailRecoveryCapability {}).unwrap();
    let cap_raw = call_query_raw(&mut instance, &env_bytes, &cap_query).unwrap();
    let cap_ok = assert_contract_result_ok(&cap_raw, "Query(JailRecoveryCapability)");
    let cap_b64 = cap_ok.as_str().expect("resposta query deve ser base64");
    let cap_bytes = cosmwasm_std::Binary::from_base64(cap_b64).unwrap();
    let cap: JailRecoveryCapabilityResponse = cosmwasm_std::from_json(cap_bytes).unwrap();
    assert!(cap.sudo_unjail_supported);
    assert_eq!(cap.unjail_count, 1);

    // 2. Medição de gás em estado frio (primeiro ClockEndBlock após instantiate).
    env.block.height = 10_001;
    env.block.time = env.block.time.plus_seconds(6);
    let cold_env_bytes = serde_json::to_vec(&env).unwrap();
    let cold_msg = serde_json::to_vec(&SudoMsg::ClockEndBlock {
        hash: "a1b2c3d4".repeat(8),
    })
    .unwrap();
    let gas_before_cold = instance.get_gas_left();
    let cold_raw = call_sudo_raw(&mut instance, &cold_env_bytes, &cold_msg).unwrap();
    let gas_after_cold = instance.get_gas_left();
    assert_contract_result_ok(&cold_raw, "Sudo(ClockEndBlock cold)");

    let cold_vm_gas = gas_before_cold - gas_after_cold;
    let cold_cosmos_gas = cold_vm_gas.div_ceil(CONSERVATIVE_VM_GAS_PER_COSMOS_GAS);

    // 3. Medição de gás em estado quente (segundo ClockEndBlock consecutivo).
    env.block.height = 10_002;
    env.block.time = env.block.time.plus_seconds(6);
    let warm_env_bytes = serde_json::to_vec(&env).unwrap();
    let warm_msg = serde_json::to_vec(&SudoMsg::ClockEndBlock {
        hash: "f0e1d2c3".repeat(8),
    })
    .unwrap();
    let gas_before_warm = instance.get_gas_left();
    let warm_raw = call_sudo_raw(&mut instance, &warm_env_bytes, &warm_msg).unwrap();
    let gas_after_warm = instance.get_gas_left();
    assert_contract_result_ok(&warm_raw, "Sudo(ClockEndBlock warm)");

    let warm_vm_gas = gas_before_warm - gas_after_warm;
    let warm_cosmos_gas = warm_vm_gas.div_ceil(CONSERVATIVE_VM_GAS_PER_COSMOS_GAS);

    // Verifica estado final após os dois ticks.
    let state_query = serde_json::to_vec(&QueryMsg::HeartbeatState {}).unwrap();
    let state_raw = call_query_raw(&mut instance, &warm_env_bytes, &state_query).unwrap();
    let state_ok = assert_contract_result_ok(&state_raw, "Query(HeartbeatState)");
    let state_b64 = state_ok.as_str().expect("resposta query deve ser base64");
    let state_bytes = cosmwasm_std::Binary::from_base64(state_b64).unwrap();
    let state: HeartbeatStateResponse = cosmwasm_std::from_json(state_bytes).unwrap();
    assert_eq!(state.tick_count, 2);
    assert_eq!(state.last_block_height, 10_002);
    assert_eq!(state.last_hash, "f0e1d2c3".repeat(8));

    eprintln!(
        "CosmWasm VM gas benchmark: cold={} vm_gas (~{} cosmos_gas), warm={} vm_gas (~{} cosmos_gas), cap={} cosmos_gas",
        cold_vm_gas, cold_cosmos_gas, warm_vm_gas, warm_cosmos_gas, JUNO_XCLOCK_V2_GAS_CAP
    );

    assert!(
        cold_cosmos_gas < JUNO_XCLOCK_V2_GAS_CAP,
        "ClockEndBlock frio excedeu limite de gás: {} cosmos_gas (limite < {})",
        cold_cosmos_gas,
        JUNO_XCLOCK_V2_GAS_CAP
    );
    assert!(
        cold_cosmos_gas <= TARGET_MAX_COSMOS_GAS,
        "ClockEndBlock frio excedeu meta de gás: {} cosmos_gas (meta <= {})",
        cold_cosmos_gas,
        TARGET_MAX_COSMOS_GAS
    );
    assert!(
        warm_cosmos_gas < JUNO_XCLOCK_V2_GAS_CAP,
        "ClockEndBlock quente excedeu limite de gás: {} cosmos_gas (limite < {})",
        warm_cosmos_gas,
        JUNO_XCLOCK_V2_GAS_CAP
    );
    assert!(
        warm_cosmos_gas <= TARGET_MAX_COSMOS_GAS,
        "ClockEndBlock quente excedeu meta de gás: {} cosmos_gas (meta <= {})",
        warm_cosmos_gas,
        TARGET_MAX_COSMOS_GAS
    );
}
