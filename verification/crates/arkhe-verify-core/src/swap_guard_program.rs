//! Deterministic reference implementation & wire builders for the on-chain Solana program
//! **`ArkheSwapGuardV1`** (atomic pre/post balance firewall for opaque CPI routes like 0x Settler).
//!
//! Architecture:
//! - Wraps any swap transaction in `[PreCheck, ...0x/Settler instructions..., PostCheck]`.
//! - `PreCheck` (8-byte discriminator) snapshots `(taker_lamports, src_token_amount, dst_token_amount, slot)`
//!   into a writable `guard_state` account (`160` bytes) owned by the guard program and sets `active = 1`.
//! - `PostCheck` (8-byte discriminator + `max_input_asset_debit: u64 LE` + `min_output_net_credit: u64 LE`
//!   + `max_total_sol_debit: u64 LE` = 32 bytes) asserts same-slot, same-taker, same-accounts atomicity
//!     and reverts the entire Solana transaction if any actual balance delta violates the policy bounds,
//!     then clears `active = 0`.
//!
//! This module has zero Solana SDK dependency so it compiles identically in `arkhe-verify-core`,
//! `arkhe-verify-wasm`, host simulations, and matches byte-for-byte the SBF entrypoint in
//! `ops/solana-swap-firewall/programs/arkhe-swap-guard/`.

use crate::rfc9421::base64_encode;
use crate::solana_swap::{
    base58_decode_32, Raw0xAccountMeta, Raw0xInstruction, SwapGuardProgramProfile,
};
use sha2::{Digest, Sha256};

pub const GUARD_STATE_MAGIC: [u8; 8] = *b"ARKHGRD1";
pub const GUARD_STATE_VERSION: u8 = 1;
pub const GUARD_STATE_SIZE: usize = 160;
pub const SPL_TOKEN_ACCOUNT_MIN_LEN: usize = 165;

/// Canonical 32-byte pubkey for SPL Token (`TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`).
pub const SPL_TOKEN_PROGRAM_ID: [u8; 32] = [
    6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172, 28, 180, 133, 237,
    95, 91, 55, 145, 58, 140, 245, 133, 126, 255, 0, 169,
];
/// Canonical 32-byte pubkey for SPL Token-2022 (`TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`).
pub const SPL_TOKEN_2022_PROGRAM_ID: [u8; 32] = [
    6, 221, 246, 225, 238, 117, 143, 222, 24, 66, 93, 188, 228, 108, 205, 218, 182, 26, 252, 77,
    131, 185, 13, 39, 254, 189, 249, 40, 216, 161, 139, 252,
];

pub const ERR_OWNER_MISMATCH: u32 = 6009;
pub const ERR_AUTHORITY_MUTATED: u32 = 6010;

/// Deterministic 8-byte discriminator for `ArkheSwapGuardV1::PreCheck`.
pub const DEFAULT_PRE_CHECK_DISCRIMINATOR: [u8; 8] =
    [0x41, 0x52, 0x4b, 0x48, 0x50, 0x52, 0x45, 0x31]; // "ARKHPRE1"
/// Deterministic 8-byte discriminator for `ArkheSwapGuardV1::PostCheck`.
pub const DEFAULT_POST_CHECK_DISCRIMINATOR: [u8; 8] =
    [0x41, 0x52, 0x4b, 0x48, 0x50, 0x53, 0x54, 0x31]; // "ARKHPST1"

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardError {
    InvalidInstructionData,
    TakerMustSign,
    GuardStateNotWritable,
    GuardStateWrongOwner,
    GuardStateBufferTooSmall,
    GuardAlreadyActive,
    GuardNotActive,
    GuardStateMismatch,
    CrossSlotReplay,
    InvalidSplTokenAccount,
    InvalidSplTokenProgram,
    TokenMintMismatch,
    TokenOwnerMismatch,
    TokenAuthorityMutated,
    InputDebitExceeded { actual: u64, max_allowed: u64 },
    OutputCreditBelowMinimum { actual: u64, min_required: u64 },
    TotalSolDebitExceeded { actual: u64, max_allowed: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardPostCheckOutcome {
    pub actual_input_debit: u64,
    pub actual_output_credit: u64,
    pub actual_sol_debit: u64,
}

/// Returns true iff `program_owner` is SPL Token or SPL Token-2022.
pub fn is_valid_spl_token_program(program_owner: &[u8; 32]) -> bool {
    program_owner == &SPL_TOKEN_PROGRAM_ID || program_owner == &SPL_TOKEN_2022_PROGRAM_ID
}

/// Computes the 16-byte SHA-256 authority digest over `data[72..165]` (delegate, state,
/// is_native, delegated_amount, close_authority) for both `src_token` and `dst_token`.
pub fn spl_authority_digest(src_data: &[u8], dst_data: &[u8]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(b"ARKHAUTH");
    hasher.update(&src_data[72..SPL_TOKEN_ACCOUNT_MIN_LEN]);
    hasher.update(&dst_data[72..SPL_TOKEN_ACCOUNT_MIN_LEN]);
    let full = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

/// Parses `(mint, owner, amount)` from an SPL Token Account's canonical 165-byte layout.
pub fn parse_spl_token_account(data: &[u8]) -> Result<([u8; 32], [u8; 32], u64), GuardError> {
    if data.len() < SPL_TOKEN_ACCOUNT_MIN_LEN {
        return Err(GuardError::InvalidSplTokenAccount);
    }
    let mut mint = [0u8; 32];
    let mut owner = [0u8; 32];
    mint.copy_from_slice(&data[0..32]);
    owner.copy_from_slice(&data[32..64]);
    let amount = u64::from_le_bytes(data[64..72].try_into().unwrap());
    Ok((mint, owner, amount))
}

#[derive(Debug, Clone, Copy)]
pub struct GuardExecutionAccounts<'a> {
    pub guard_program_id: &'a [u8; 32],
    pub taker_pubkey: &'a [u8; 32],
    pub taker_is_signer: bool,
    pub taker_lamports: u64,
    pub guard_state_owner: &'a [u8; 32],
    pub guard_state_is_writable: bool,
    pub src_token_pubkey: &'a [u8; 32],
    pub src_token_program_owner: &'a [u8; 32],
    pub src_token_data: &'a [u8],
    pub dst_token_pubkey: &'a [u8; 32],
    pub dst_token_program_owner: &'a [u8; 32],
    pub dst_token_data: &'a [u8],
    pub input_mint_pubkey: &'a [u8; 32],
    pub output_mint_pubkey: &'a [u8; 32],
    pub current_slot: u64,
}

/// Executes `ArkheSwapGuardV1::PreCheck` on the raw `guard_state_data` buffer (160 bytes).
pub fn execute_pre_check(
    accounts: &GuardExecutionAccounts<'_>,
    guard_state_data: &mut [u8],
    instruction_data: &[u8],
    expected_pre_disc: &[u8; 8],
) -> Result<(), GuardError> {
    if instruction_data.len() != 8 || &instruction_data[0..8] != expected_pre_disc {
        return Err(GuardError::InvalidInstructionData);
    }
    if !accounts.taker_is_signer {
        return Err(GuardError::TakerMustSign);
    }
    if !accounts.guard_state_is_writable {
        return Err(GuardError::GuardStateNotWritable);
    }
    if accounts.guard_state_owner != accounts.guard_program_id {
        return Err(GuardError::GuardStateWrongOwner);
    }
    if guard_state_data.len() < GUARD_STATE_SIZE {
        return Err(GuardError::GuardStateBufferTooSmall);
    }
    // Prevent re-entrancy / overwriting an active pre-check bracket
    if guard_state_data[0..8] == GUARD_STATE_MAGIC && guard_state_data[9] == 1 {
        return Err(GuardError::GuardAlreadyActive);
    }

    if !is_valid_spl_token_program(accounts.src_token_program_owner)
        || !is_valid_spl_token_program(accounts.dst_token_program_owner)
    {
        return Err(GuardError::InvalidSplTokenProgram);
    }

    let (src_mint, src_owner, src_amount) = parse_spl_token_account(accounts.src_token_data)?;
    let (dst_mint, dst_owner, dst_amount) = parse_spl_token_account(accounts.dst_token_data)?;
    if &src_mint != accounts.input_mint_pubkey || &dst_mint != accounts.output_mint_pubkey {
        return Err(GuardError::TokenMintMismatch);
    }
    if &src_owner != accounts.taker_pubkey || &dst_owner != accounts.taker_pubkey {
        return Err(GuardError::TokenOwnerMismatch);
    }
    let authority_digest = spl_authority_digest(accounts.src_token_data, accounts.dst_token_data);

    guard_state_data[0..8].copy_from_slice(&GUARD_STATE_MAGIC);
    guard_state_data[8] = GUARD_STATE_VERSION;
    guard_state_data[9] = 1; // active
    guard_state_data[10..16].fill(0);
    guard_state_data[16..48].copy_from_slice(accounts.taker_pubkey);
    guard_state_data[48..80].copy_from_slice(accounts.src_token_pubkey);
    guard_state_data[80..112].copy_from_slice(accounts.dst_token_pubkey);
    guard_state_data[112..120].copy_from_slice(&accounts.taker_lamports.to_le_bytes());
    guard_state_data[120..128].copy_from_slice(&src_amount.to_le_bytes());
    guard_state_data[128..136].copy_from_slice(&dst_amount.to_le_bytes());
    guard_state_data[136..144].copy_from_slice(&accounts.current_slot.to_le_bytes());
    guard_state_data[144..160].copy_from_slice(&authority_digest);
    Ok(())
}

/// Executes `ArkheSwapGuardV1::PostCheck` and reverts atomically if any actual balance delta
/// violates `max_input_asset_debit`, `min_output_net_credit`, or `max_total_sol_debit`.
pub fn execute_post_check(
    accounts: &GuardExecutionAccounts<'_>,
    guard_state_data: &mut [u8],
    instruction_data: &[u8],
    expected_post_disc: &[u8; 8],
) -> Result<GuardPostCheckOutcome, GuardError> {
    if instruction_data.len() != 32 || &instruction_data[0..8] != expected_post_disc {
        return Err(GuardError::InvalidInstructionData);
    }
    if !accounts.taker_is_signer {
        return Err(GuardError::TakerMustSign);
    }
    if !accounts.guard_state_is_writable {
        return Err(GuardError::GuardStateNotWritable);
    }
    if accounts.guard_state_owner != accounts.guard_program_id {
        return Err(GuardError::GuardStateWrongOwner);
    }
    if guard_state_data.len() < GUARD_STATE_SIZE {
        return Err(GuardError::GuardStateBufferTooSmall);
    }
    if guard_state_data[0..8] != GUARD_STATE_MAGIC
        || guard_state_data[8] != GUARD_STATE_VERSION
        || guard_state_data[9] != 1
    {
        return Err(GuardError::GuardNotActive);
    }

    if &guard_state_data[16..48] != accounts.taker_pubkey
        || &guard_state_data[48..80] != accounts.src_token_pubkey
        || &guard_state_data[80..112] != accounts.dst_token_pubkey
    {
        return Err(GuardError::GuardStateMismatch);
    }
    let pre_slot = u64::from_le_bytes(guard_state_data[136..144].try_into().unwrap());
    if pre_slot != accounts.current_slot {
        return Err(GuardError::CrossSlotReplay);
    }

    if !is_valid_spl_token_program(accounts.src_token_program_owner)
        || !is_valid_spl_token_program(accounts.dst_token_program_owner)
    {
        return Err(GuardError::InvalidSplTokenProgram);
    }

    let (src_mint, src_owner, post_src_amount) = parse_spl_token_account(accounts.src_token_data)?;
    let (dst_mint, dst_owner, post_dst_amount) = parse_spl_token_account(accounts.dst_token_data)?;
    if &src_mint != accounts.input_mint_pubkey || &dst_mint != accounts.output_mint_pubkey {
        return Err(GuardError::TokenMintMismatch);
    }
    if &src_owner != accounts.taker_pubkey || &dst_owner != accounts.taker_pubkey {
        return Err(GuardError::TokenOwnerMismatch);
    }
    let post_authority_digest =
        spl_authority_digest(accounts.src_token_data, accounts.dst_token_data);
    if guard_state_data[144..160] != post_authority_digest {
        return Err(GuardError::TokenAuthorityMutated);
    }

    let pre_taker_lamports = u64::from_le_bytes(guard_state_data[112..120].try_into().unwrap());
    let pre_src_amount = u64::from_le_bytes(guard_state_data[120..128].try_into().unwrap());
    let pre_dst_amount = u64::from_le_bytes(guard_state_data[128..136].try_into().unwrap());

    let max_input_asset_debit = u64::from_le_bytes(instruction_data[8..16].try_into().unwrap());
    let min_output_net_credit = u64::from_le_bytes(instruction_data[16..24].try_into().unwrap());
    let max_total_sol_debit = u64::from_le_bytes(instruction_data[24..32].try_into().unwrap());

    let actual_input_debit = pre_src_amount.saturating_sub(post_src_amount);
    let actual_output_credit = post_dst_amount.saturating_sub(pre_dst_amount);
    let actual_sol_debit = pre_taker_lamports.saturating_sub(accounts.taker_lamports);

    if actual_input_debit > max_input_asset_debit {
        return Err(GuardError::InputDebitExceeded {
            actual: actual_input_debit,
            max_allowed: max_input_asset_debit,
        });
    }
    if actual_output_credit < min_output_net_credit {
        return Err(GuardError::OutputCreditBelowMinimum {
            actual: actual_output_credit,
            min_required: min_output_net_credit,
        });
    }
    if actual_sol_debit > max_total_sol_debit {
        return Err(GuardError::TotalSolDebitExceeded {
            actual: actual_sol_debit,
            max_allowed: max_total_sol_debit,
        });
    }

    // Clear active flag atomically so state cannot be replayed
    guard_state_data[9] = 0;

    Ok(GuardPostCheckOutcome {
        actual_input_debit,
        actual_output_credit,
        actual_sol_debit,
    })
}

/// Builds the exact `(PreCheck, PostCheck)` instruction pair matching `SwapGuardProgramProfile`
/// for wrapping a 0x/Settler swap transaction.
#[allow(clippy::too_many_arguments)]
pub fn build_guard_bracket_instructions(
    guard: &SwapGuardProgramProfile,
    taker: &str,
    guard_state_pda: &str,
    taker_input_token_account: &str,
    authorized_destination_token_account: &str,
    input_mint: &str,
    output_mint: &str,
    max_input_asset_debit: u64,
    min_output_net_credit: u64,
    max_total_sol_debit: u64,
) -> Result<(Raw0xInstruction, Raw0xInstruction), String> {
    for (label, pk) in [
        ("guard.programId", guard.program_id.as_str()),
        ("taker", taker),
        ("guardStatePda", guard_state_pda),
        ("takerInputTokenAccount", taker_input_token_account),
        (
            "authorizedDestinationTokenAccount",
            authorized_destination_token_account,
        ),
        ("inputMint", input_mint),
        ("outputMint", output_mint),
    ] {
        base58_decode_32(pk).map_err(|e| format!("invalid {label}: {e}"))?;
    }
    let pre_disc = hex::decode(guard.pre_check_discriminator_hex.trim())
        .map_err(|e| format!("invalid preCheckDiscriminatorHex: {e}"))?;
    let post_disc = hex::decode(guard.post_check_discriminator_hex.trim())
        .map_err(|e| format!("invalid postCheckDiscriminatorHex: {e}"))?;
    if pre_disc.len() != 8 || post_disc.len() != 8 {
        return Err("guard discriminators must each be 8 bytes".to_string());
    }

    let accounts = vec![
        Raw0xAccountMeta {
            pubkey: taker.to_string(),
            is_signer: true,
            is_writable: true,
        },
        Raw0xAccountMeta {
            pubkey: guard_state_pda.to_string(),
            is_signer: false,
            is_writable: true,
        },
        Raw0xAccountMeta {
            pubkey: taker_input_token_account.to_string(),
            is_signer: false,
            is_writable: false,
        },
        Raw0xAccountMeta {
            pubkey: authorized_destination_token_account.to_string(),
            is_signer: false,
            is_writable: false,
        },
        Raw0xAccountMeta {
            pubkey: input_mint.to_string(),
            is_signer: false,
            is_writable: false,
        },
        Raw0xAccountMeta {
            pubkey: output_mint.to_string(),
            is_signer: false,
            is_writable: false,
        },
    ];

    let pre_ix = Raw0xInstruction {
        program_id: guard.program_id.clone(),
        accounts: accounts.clone(),
        data: base64_encode(&pre_disc),
    };

    let mut post_data = Vec::with_capacity(32);
    post_data.extend_from_slice(&post_disc);
    post_data.extend_from_slice(&max_input_asset_debit.to_le_bytes());
    post_data.extend_from_slice(&min_output_net_credit.to_le_bytes());
    post_data.extend_from_slice(&max_total_sol_debit.to_le_bytes());

    let post_ix = Raw0xInstruction {
        program_id: guard.program_id.clone(),
        accounts,
        data: base64_encode(&post_data),
    };

    Ok((pre_ix, post_ix))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_spl_token_account(mint: [u8; 32], owner: [u8; 32], amount: u64) -> Vec<u8> {
        let mut buf = vec![0u8; SPL_TOKEN_ACCOUNT_MIN_LEN];
        buf[0..32].copy_from_slice(&mint);
        buf[32..64].copy_from_slice(&owner);
        buf[64..72].copy_from_slice(&amount.to_le_bytes());
        buf[108] = 1; // AccountState::Initialized
        buf
    }

    fn post_data(max_in: u64, min_out: u64, max_sol: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(32);
        out.extend_from_slice(&DEFAULT_POST_CHECK_DISCRIMINATOR);
        out.extend_from_slice(&max_in.to_le_bytes());
        out.extend_from_slice(&min_out.to_le_bytes());
        out.extend_from_slice(&max_sol.to_le_bytes());
        out
    }

    #[test]
    fn guard_vm_accepts_honest_swap_and_atomically_reverts_draining_or_skimming_cpi() {
        let prog = [1u8; 32];
        let taker = [2u8; 32];
        let src_pk = [3u8; 32];
        let dst_pk = [4u8; 32];
        let in_mint = [5u8; 32];
        let out_mint = [6u8; 32];
        let slot = 310_000_050;

        let src_pre = make_spl_token_account(in_mint, taker, 200_000_000);
        let dst_pre = make_spl_token_account(out_mint, taker, 10_000_000);

        let pre_accts = GuardExecutionAccounts {
            guard_program_id: &prog,
            taker_pubkey: &taker,
            taker_is_signer: true,
            taker_lamports: 1_000_000_000,
            guard_state_owner: &prog,
            guard_state_is_writable: true,
            src_token_pubkey: &src_pk,
            src_token_program_owner: &SPL_TOKEN_PROGRAM_ID,
            src_token_data: &src_pre,
            dst_token_pubkey: &dst_pk,
            dst_token_program_owner: &SPL_TOKEN_PROGRAM_ID,
            dst_token_data: &dst_pre,
            input_mint_pubkey: &in_mint,
            output_mint_pubkey: &out_mint,
            current_slot: slot,
        };

        // 1. Honest swap within bounds: -80M input, +97M output, -5000 lamports fee
        let mut state = vec![0u8; GUARD_STATE_SIZE];
        execute_pre_check(
            &pre_accts,
            &mut state,
            &DEFAULT_PRE_CHECK_DISCRIMINATOR,
            &DEFAULT_PRE_CHECK_DISCRIMINATOR,
        )
        .expect("pre_check succeeds");
        // Re-entrancy blocked while active == 1
        assert_eq!(
            execute_pre_check(
                &pre_accts,
                &mut state,
                &DEFAULT_PRE_CHECK_DISCRIMINATOR,
                &DEFAULT_PRE_CHECK_DISCRIMINATOR
            ),
            Err(GuardError::GuardAlreadyActive)
        );

        let src_post_ok = make_spl_token_account(in_mint, taker, 120_000_000);
        let dst_post_ok = make_spl_token_account(out_mint, taker, 107_000_000);
        let mut post_accts = pre_accts;
        post_accts.taker_lamports = 999_995_000;
        post_accts.src_token_data = &src_post_ok;
        post_accts.dst_token_data = &dst_post_ok;

        let ok = execute_post_check(
            &post_accts,
            &mut state,
            &post_data(100_000_000, 95_000_000, 3_000_000),
            &DEFAULT_POST_CHECK_DISCRIMINATOR,
        )
        .expect("honest post_check succeeds");
        assert_eq!(ok.actual_input_debit, 80_000_000);
        assert_eq!(ok.actual_output_credit, 97_000_000);
        assert_eq!(ok.actual_sol_debit, 5_000);
        assert_eq!(state[9], 0, "active flag must be cleared after post_check");

        // 2. Malicious CPI drains extra input tokens (-150M > 100M cap) -> ATOMIC REVERT
        execute_pre_check(
            &pre_accts,
            &mut state,
            &DEFAULT_PRE_CHECK_DISCRIMINATOR,
            &DEFAULT_PRE_CHECK_DISCRIMINATOR,
        )
        .unwrap();
        let src_drained = make_spl_token_account(in_mint, taker, 50_000_000);
        let mut drained_accts = post_accts;
        drained_accts.src_token_data = &src_drained;
        assert_eq!(
            execute_post_check(
                &drained_accts,
                &mut state,
                &post_data(100_000_000, 95_000_000, 3_000_000),
                &DEFAULT_POST_CHECK_DISCRIMINATOR,
            ),
            Err(GuardError::InputDebitExceeded {
                actual: 150_000_000,
                max_allowed: 100_000_000
            })
        );

        // 3. Malicious CPI skims output (+50M < 95M min) -> ATOMIC REVERT
        let dst_skimmed = make_spl_token_account(out_mint, taker, 60_000_000);
        let mut skimmed_accts = post_accts;
        skimmed_accts.dst_token_data = &dst_skimmed;
        assert_eq!(
            execute_post_check(
                &skimmed_accts,
                &mut state,
                &post_data(100_000_000, 95_000_000, 3_000_000),
                &DEFAULT_POST_CHECK_DISCRIMINATOR,
            ),
            Err(GuardError::OutputCreditBelowMinimum {
                actual: 50_000_000,
                min_required: 95_000_000
            })
        );

        // 4. Malicious CPI drains taker SOL (-5M lamports > 3M cap) -> ATOMIC REVERT
        let mut sol_drained = post_accts;
        sol_drained.taker_lamports = 995_000_000;
        assert_eq!(
            execute_post_check(
                &sol_drained,
                &mut state,
                &post_data(100_000_000, 95_000_000, 3_000_000),
                &DEFAULT_POST_CHECK_DISCRIMINATOR,
            ),
            Err(GuardError::TotalSolDebitExceeded {
                actual: 5_000_000,
                max_allowed: 3_000_000
            })
        );

        // 5. Cross-slot replay -> ATOMIC REVERT
        let mut cross_slot = post_accts;
        cross_slot.current_slot = slot + 1;
        assert_eq!(
            execute_post_check(
                &cross_slot,
                &mut state,
                &post_data(100_000_000, 95_000_000, 3_000_000),
                &DEFAULT_POST_CHECK_DISCRIMINATOR,
            ),
            Err(GuardError::CrossSlotReplay)
        );
    }

    #[test]
    fn guard_vm_rejects_non_spl_program_third_party_owner_and_delegate_mutation() {
        assert_eq!(
            SPL_TOKEN_PROGRAM_ID,
            base58_decode_32("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA").unwrap()
        );
        assert_eq!(
            SPL_TOKEN_2022_PROGRAM_ID,
            base58_decode_32("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb").unwrap()
        );

        let prog = [1u8; 32];
        let taker = [2u8; 32];
        let attacker = [9u8; 32];
        let forged_program = [8u8; 32];
        let src_pk = [3u8; 32];
        let dst_pk = [4u8; 32];
        let in_mint = [5u8; 32];
        let out_mint = [6u8; 32];
        let slot = 310_000_050;

        let src_pre = make_spl_token_account(in_mint, taker, 200_000_000);
        let dst_pre = make_spl_token_account(out_mint, taker, 10_000_000);

        let base_accts = GuardExecutionAccounts {
            guard_program_id: &prog,
            taker_pubkey: &taker,
            taker_is_signer: true,
            taker_lamports: 1_000_000_000,
            guard_state_owner: &prog,
            guard_state_is_writable: true,
            src_token_pubkey: &src_pk,
            src_token_program_owner: &SPL_TOKEN_PROGRAM_ID,
            src_token_data: &src_pre,
            dst_token_pubkey: &dst_pk,
            dst_token_program_owner: &SPL_TOKEN_2022_PROGRAM_ID,
            dst_token_data: &dst_pre,
            input_mint_pubkey: &in_mint,
            output_mint_pubkey: &out_mint,
            current_slot: slot,
        };

        // 1. Non-SPL program owner rejected in PreCheck
        let mut state = vec![0u8; GUARD_STATE_SIZE];
        let mut forged_src_prog = base_accts;
        forged_src_prog.src_token_program_owner = &forged_program;
        assert_eq!(
            execute_pre_check(
                &forged_src_prog,
                &mut state,
                &DEFAULT_PRE_CHECK_DISCRIMINATOR,
                &DEFAULT_PRE_CHECK_DISCRIMINATOR,
            ),
            Err(GuardError::InvalidSplTokenProgram)
        );

        let mut forged_dst_prog = base_accts;
        forged_dst_prog.dst_token_program_owner = &forged_program;
        assert_eq!(
            execute_pre_check(
                &forged_dst_prog,
                &mut state,
                &DEFAULT_PRE_CHECK_DISCRIMINATOR,
                &DEFAULT_PRE_CHECK_DISCRIMINATOR,
            ),
            Err(GuardError::InvalidSplTokenProgram)
        );

        // 2. Third-party SPL account owner (bytes 32..64 != taker) rejected in PreCheck
        let dst_third_party = make_spl_token_account(out_mint, attacker, 10_000_000);
        let mut third_party_accts = base_accts;
        third_party_accts.dst_token_data = &dst_third_party;
        assert_eq!(
            execute_pre_check(
                &third_party_accts,
                &mut state,
                &DEFAULT_PRE_CHECK_DISCRIMINATOR,
                &DEFAULT_PRE_CHECK_DISCRIMINATOR,
            ),
            Err(GuardError::TokenOwnerMismatch)
        );

        let src_third_party = make_spl_token_account(in_mint, attacker, 200_000_000);
        let mut third_party_src = base_accts;
        third_party_src.src_token_data = &src_third_party;
        assert_eq!(
            execute_pre_check(
                &third_party_src,
                &mut state,
                &DEFAULT_PRE_CHECK_DISCRIMINATOR,
                &DEFAULT_PRE_CHECK_DISCRIMINATOR,
            ),
            Err(GuardError::TokenOwnerMismatch)
        );

        // 3. Valid PreCheck with SPL Token (src) + Token-2022 (dst) succeeds
        execute_pre_check(
            &base_accts,
            &mut state,
            &DEFAULT_PRE_CHECK_DISCRIMINATOR,
            &DEFAULT_PRE_CHECK_DISCRIMINATOR,
        )
        .expect("pre_check succeeds for SPL Token and Token-2022");
        assert_eq!(
            &state[144..160],
            &[142, 144, 235, 110, 157, 228, 12, 49, 187, 3, 219, 184, 35, 151, 83, 222]
        );

        let post_ix = post_data(100_000_000, 95_000_000, 3_000_000);
        let src_post_clean = make_spl_token_account(in_mint, taker, 120_000_000);
        let dst_post_clean = make_spl_token_account(out_mint, taker, 107_000_000);

        // 4. Delegate mutation (bytes 72..108) between PreCheck and PostCheck -> TokenAuthorityMutated
        let mut src_delegated = src_post_clean.clone();
        src_delegated[72..76].copy_from_slice(&1u32.to_le_bytes());
        src_delegated[76..108].copy_from_slice(&attacker);
        let mut post_delegated = base_accts;
        post_delegated.taker_lamports = 999_995_000;
        post_delegated.src_token_data = &src_delegated;
        post_delegated.dst_token_data = &dst_post_clean;
        assert_eq!(
            execute_post_check(
                &post_delegated,
                &mut state,
                &post_ix,
                &DEFAULT_POST_CHECK_DISCRIMINATOR,
            ),
            Err(GuardError::TokenAuthorityMutated)
        );

        // 5. Delegated amount mutation (bytes 121..129) -> TokenAuthorityMutated
        let mut src_delegated_amt = src_post_clean.clone();
        src_delegated_amt[121..129].copy_from_slice(&50_000_000u64.to_le_bytes());
        let mut post_delegated_amt = post_delegated;
        post_delegated_amt.src_token_data = &src_delegated_amt;
        assert_eq!(
            execute_post_check(
                &post_delegated_amt,
                &mut state,
                &post_ix,
                &DEFAULT_POST_CHECK_DISCRIMINATOR,
            ),
            Err(GuardError::TokenAuthorityMutated)
        );

        // 6. Account state mutation (byte 108, e.g. Frozen) -> TokenAuthorityMutated
        let mut dst_frozen = dst_post_clean.clone();
        dst_frozen[108] = 2;
        let mut post_frozen = post_delegated;
        post_frozen.src_token_data = &src_post_clean;
        post_frozen.dst_token_data = &dst_frozen;
        assert_eq!(
            execute_post_check(
                &post_frozen,
                &mut state,
                &post_ix,
                &DEFAULT_POST_CHECK_DISCRIMINATOR,
            ),
            Err(GuardError::TokenAuthorityMutated)
        );

        // 7. Close authority mutation (bytes 129..165) -> TokenAuthorityMutated
        let mut dst_close_auth = dst_post_clean.clone();
        dst_close_auth[129..133].copy_from_slice(&1u32.to_le_bytes());
        dst_close_auth[133..165].copy_from_slice(&attacker);
        let mut post_close_auth = post_delegated;
        post_close_auth.src_token_data = &src_post_clean;
        post_close_auth.dst_token_data = &dst_close_auth;
        assert_eq!(
            execute_post_check(
                &post_close_auth,
                &mut state,
                &post_ix,
                &DEFAULT_POST_CHECK_DISCRIMINATOR,
            ),
            Err(GuardError::TokenAuthorityMutated)
        );

        // 8. Clean PostCheck with unchanged authority tail succeeds
        let mut post_clean = post_delegated;
        post_clean.src_token_data = &src_post_clean;
        post_clean.dst_token_data = &dst_post_clean;
        let ok = execute_post_check(
            &post_clean,
            &mut state,
            &post_ix,
            &DEFAULT_POST_CHECK_DISCRIMINATOR,
        )
        .expect("clean SPL Token + Token-2022 post_check succeeds");
        assert_eq!(ok.actual_input_debit, 80_000_000);
        assert_eq!(ok.actual_output_credit, 97_000_000);
    }
}
