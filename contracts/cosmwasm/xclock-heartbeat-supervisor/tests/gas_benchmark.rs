//! Benchmark automatizado de gás na CosmWasm VM (`cosmwasm-vm`) para `xclock-heartbeat-supervisor`.
//!
//! Valida o Critério 1 (teto de 100.000 gas/contrato do EndBlocker Juno `x/clock` v2,
//! meta <= 40.000 gas em transições frias e quentes) e o Critério 2 (`SudoMsg::Unjail {}`
//! verificado diretamente no artefato WASM compilado antes de `junod tx clock register-contract`).

use std::path::PathBuf;
use std::process::Command;

use cosmwasm_std::testing::MockApi;
use cosmwasm_std::{from_json, Timestamp};
use cosmwasm_vm::testing::{instantiate, mock_env, mock_info, mock_instance, query, sudo};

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

/// Multiplicador padrão de gás da CosmWasm VM 2.x / wasmd (1 Cosmos SDK gas = 140_000_000 VM gas points).
const WASMD_GAS_MULTIPLIER: u64 = 140_000_000;
/// Teto estrito do módulo Juno `x/clock` v2 por contrato no EndBlocker.
const JUNO_XCLOCK_HARD_CAP_SDK_GAS: u64 = 100_000;
/// Meta de folga operacional exigida para o supervisor Arkhe.
const ARKHE_TARGET_SDK_GAS: u64 = 40_000;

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

fn load_or_build_wasm() -> Vec<u8> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = workspace_root_from_manifest(&manifest_dir);
    let release_dir = workspace_target_dir(&workspace_root)
        .join("wasm32-unknown-unknown")
        .join("wasm-release");
    let raw_wasm = release_dir.join("xclock_heartbeat_supervisor.wasm");
    let opt_wasm = release_dir.join("xclock_heartbeat_supervisor.opt.wasm");

    if !raw_wasm.is_file() {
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
                "--target",
                "wasm32-unknown-unknown",
                "--lib",
                "-p",
                "xclock-heartbeat-supervisor",
            ])
            .status()
            .expect("falha ao invocar cargo build --profile wasm-release --target wasm32-unknown-unknown");
        assert!(
            status.success(),
            "compilação WASM de xclock-heartbeat-supervisor falhou"
        );
    }

    if !opt_wasm.is_file() {
        let wasm_opt_bin = std::env::var("WASM_OPT")
            .ok()
            .or_else(|| {
                let candidate = PathBuf::from("/tmp/binaryen/bin/wasm-opt");
                candidate.is_file().then(|| candidate.display().to_string())
            })
            .unwrap_or_else(|| "wasm-opt".to_string());
        let status = Command::new(&wasm_opt_bin)
            .args([
                "-Os",
                "--enable-bulk-memory",
                "--enable-sign-ext",
                "--enable-nontrapping-float-to-int",
                "--llvm-memory-copy-fill-lowering",
                "--signext-lowering",
            ])
            .arg(&raw_wasm)
            .arg("-o")
            .arg(&opt_wasm)
            .status();
        if let Ok(st) = status {
            if st.success() {
                return std::fs::read(&opt_wasm).unwrap_or_else(|e| {
                    panic!(
                        "falha ao ler artefato WASM otimizado em {}: {e}",
                        opt_wasm.display()
                    )
                });
            }
        }
    } else {
        return std::fs::read(&opt_wasm).unwrap_or_else(|e| {
            panic!(
                "falha ao ler artefato WASM otimizado em {}: {e}",
                opt_wasm.display()
            )
        });
    }

    std::fs::read(&raw_wasm)
        .unwrap_or_else(|e| panic!("falha ao ler artefato WASM em {}: {e}", raw_wasm.display()))
}

fn vm_points_to_sdk_gas(vm_points: u64) -> u64 {
    vm_points.div_ceil(WASMD_GAS_MULTIPLIER)
}

#[test]
fn cosmwasm_vm_clock_end_block_gas_benchmark_and_unjail_verification() {
    let wasm = load_or_build_wasm();
    let mut instance = mock_instance(&wasm, &[]);

    // 1. Instancia o contrato no ambiente CosmWasm VM.
    let admin_addr = MockApi::default().addr_make("admin").to_string();
    let init_env = mock_env();
    let init_info = mock_info(&admin_addr, &[]);
    let init_res: cosmwasm_std::Response = instantiate(
        &mut instance,
        init_env,
        init_info,
        &InstantiateMsg {
            admin: Some(admin_addr),
            max_endblocker_gas: Some(JUNO_XCLOCK_HARD_CAP_SDK_GAS),
        },
    )
    .unwrap();
    assert!(init_res.messages.is_empty());

    // 2. Transição FRIA (primeiro ClockEndBlock após instanciação).
    let mut cold_env = mock_env();
    cold_env.block.height = 100_001;
    cold_env.block.time = Timestamp::from_seconds(1_765_000_001);
    let cold_gas_limit = instance.get_gas_left();
    let cold_res: cosmwasm_std::Response = sudo(
        &mut instance,
        cold_env,
        &SudoMsg::ClockEndBlock {
            hash: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        },
    )
    .unwrap();
    let cold_vm_points = cold_gas_limit - instance.get_gas_left();
    let cold_sdk_gas = vm_points_to_sdk_gas(cold_vm_points);
    assert!(cold_res.messages.is_empty());

    // 3. Transição QUENTE (ticks subsequentes em estado já aquecido).
    let mut warm_max_vm_points = 0u64;
    for i in 2..=6u64 {
        let mut warm_env = mock_env();
        warm_env.block.height = 100_000 + i;
        warm_env.block.time = Timestamp::from_seconds(1_765_000_000 + i * 6);
        let before = instance.get_gas_left();
        let res: cosmwasm_std::Response = sudo(
            &mut instance,
            warm_env,
            &SudoMsg::ClockEndBlock {
                hash: format!("{i:064x}"),
            },
        )
        .unwrap();
        let used = before - instance.get_gas_left();
        warm_max_vm_points = warm_max_vm_points.max(used);
        assert!(res.messages.is_empty());
    }
    let warm_sdk_gas = vm_points_to_sdk_gas(warm_max_vm_points);

    // 4. Verificação pré-registro de SudoMsg::Unjail {} no artefato WASM real.
    let mut unjail_env = mock_env();
    unjail_env.block.height = 100_010;
    unjail_env.block.time = Timestamp::from_seconds(1_765_000_060);
    let unjail_before = instance.get_gas_left();
    let unjail_res: cosmwasm_std::Response =
        sudo(&mut instance, unjail_env.clone(), &SudoMsg::Unjail {}).unwrap();
    let unjail_sdk_gas = vm_points_to_sdk_gas(unjail_before - instance.get_gas_left());
    assert!(unjail_res.messages.is_empty());

    // 5. Confirma estado e capacidades via QueryMsg no artefato WASM real.
    let hb_bin = query(
        &mut instance,
        unjail_env.clone(),
        &QueryMsg::HeartbeatState {},
    )
    .unwrap();
    let hb: HeartbeatStateResponse = from_json(hb_bin).unwrap();
    assert_eq!(hb.tick_count, 6);
    assert_eq!(hb.last_block_height, 100_006);

    let caps_bin = query(
        &mut instance,
        unjail_env,
        &QueryMsg::JailRecoveryCapability {},
    )
    .unwrap();
    let caps: JailRecoveryCapabilityResponse = from_json(caps_bin).unwrap();
    assert!(caps.sudo_unjail_supported);
    assert_eq!(caps.unjail_count, 1);

    eprintln!(
        "[xclock-heartbeat-supervisor VM benchmark] cold={cold_sdk_gas} sdk_gas ({cold_vm_points} vm_pts), \
         warm_max={warm_sdk_gas} sdk_gas ({warm_max_vm_points} vm_pts), \
         unjail={unjail_sdk_gas} sdk_gas (hard_cap={JUNO_XCLOCK_HARD_CAP_SDK_GAS}, target<={ARKHE_TARGET_SDK_GAS})"
    );

    assert!(
        cold_sdk_gas < JUNO_XCLOCK_HARD_CAP_SDK_GAS,
        "tick frio excedeu teto de 100k gas: {cold_sdk_gas}"
    );
    assert!(
        warm_sdk_gas < JUNO_XCLOCK_HARD_CAP_SDK_GAS,
        "tick quente excedeu teto de 100k gas: {warm_sdk_gas}"
    );
    assert!(
        cold_sdk_gas <= ARKHE_TARGET_SDK_GAS,
        "tick frio excedeu meta <= 40k gas: {cold_sdk_gas}"
    );
    assert!(
        warm_sdk_gas <= ARKHE_TARGET_SDK_GAS,
        "tick quente excedeu meta <= 40k gas: {warm_sdk_gas}"
    );
}
