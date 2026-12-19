//! Standalone Solana SBF on-chain program entrypoint for **`ArkheSwapGuardV1`**.
//!
//! Matches byte-for-byte the wire layout, discriminators (`ARKHPRE1` / `ARKHPST1`),
//! 160-byte `guard_state` layout (`ARKHGRD1`), and revert conditions verified offline by
//! `arkhe_verify_core::swap_guard_program` and `arkhe_verify_core::solana_swap`.
//!
//! Build with Solana CLI toolchain:
//!   `cargo build-sbf --manifest-path ops/solana-swap-firewall/programs/arkhe-swap-guard/Cargo.toml`

use solana_program::{
    account_info::{next_account_info, AccountInfo},
    clock::Clock,
    entrypoint,
    entrypoint::ProgramResult,
    program_error::ProgramError,
    pubkey::Pubkey,
    sysvar::Sysvar,
};

const GUARD_STATE_MAGIC: [u8; 8] = *b"ARKHGRD1";
const GUARD_STATE_VERSION: u8 = 1;
const GUARD_STATE_SIZE: usize = 160;
const SPL_TOKEN_ACCOUNT_MIN_LEN: usize = 165;
const PRE_DISC: [u8; 8] = *b"ARKHPRE1";
const POST_DISC: [u8; 8] = *b"ARKHPST1";

const SPL_TOKEN_PROGRAM_ID: Pubkey = Pubkey::new_from_array([
    6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172, 28, 180, 133, 237,
    95, 91, 55, 145, 58, 140, 245, 133, 126, 255, 0, 169,
]);
const SPL_TOKEN_2022_PROGRAM_ID: Pubkey = Pubkey::new_from_array([
    6, 221, 246, 225, 238, 117, 143, 222, 24, 66, 93, 188, 228, 108, 205, 218, 182, 26, 252, 77,
    131, 185, 13, 39, 254, 189, 249, 40, 216, 161, 139, 252,
]);

const ERR_ALREADY_ACTIVE: u32 = 6001;
const ERR_NOT_ACTIVE: u32 = 6002;
const ERR_STATE_MISMATCH: u32 = 6003;
const ERR_CROSS_SLOT: u32 = 6004;
const ERR_MINT_MISMATCH: u32 = 6005;
const ERR_INPUT_DEBIT_EXCEEDED: u32 = 6006;
const ERR_OUTPUT_CREDIT_BELOW_MIN: u32 = 6007;
const ERR_TOTAL_SOL_EXCEEDED: u32 = 6008;
const ERR_UNTRUSTED_TOKEN_PROGRAM: u32 = 6009;
const ERR_TOKEN_AUTHORITY_MISMATCH: u32 = 6010;
const ERR_UNEXPECTED_DELEGATE: u32 = 6011;
const ERR_UNEXPECTED_CLOSE_AUTHORITY: u32 = 6012;

entrypoint!(process_instruction);

struct ParsedSplTokenAccount {
    mint: [u8; 32],
    owner: [u8; 32],
    amount: u64,
    delegate: Option<[u8; 32]>,
    delegated_amount: u64,
    close_authority: Option<[u8; 32]>,
}

fn is_trusted_spl_token_program(owner: &Pubkey) -> bool {
    *owner == SPL_TOKEN_PROGRAM_ID || *owner == SPL_TOKEN_2022_PROGRAM_ID
}

fn parse_coption_pubkey(
    option_bytes: &[u8],
    pubkey_bytes: &[u8],
) -> Result<Option<[u8; 32]>, ProgramError> {
    let disc = u32::from_le_bytes(option_bytes.try_into().unwrap());
    match disc {
        0 => Ok(None),
        1 => {
            let mut pk = [0u8; 32];
            pk.copy_from_slice(pubkey_bytes);
            Ok(Some(pk))
        }
        _ => Err(ProgramError::InvalidAccountData),
    }
}

fn parse_spl_token_account(data: &[u8]) -> Result<ParsedSplTokenAccount, ProgramError> {
    if data.len() < SPL_TOKEN_ACCOUNT_MIN_LEN {
        return Err(ProgramError::InvalidAccountData);
    }
    let mut mint = [0u8; 32];
    let mut owner = [0u8; 32];
    mint.copy_from_slice(&data[0..32]);
    owner.copy_from_slice(&data[32..64]);
    let amount = u64::from_le_bytes(data[64..72].try_into().unwrap());
    let delegate = parse_coption_pubkey(&data[72..76], &data[76..108])?;
    let delegated_amount = u64::from_le_bytes(data[121..129].try_into().unwrap());
    let close_authority = parse_coption_pubkey(&data[129..133], &data[133..165])?;
    Ok(ParsedSplTokenAccount {
        mint,
        owner,
        amount,
        delegate,
        delegated_amount,
        close_authority,
    })
}

fn validate_spl_token_account(
    token_account: &AccountInfo,
    expected_mint: &Pubkey,
    expected_taker: &Pubkey,
) -> Result<u64, ProgramError> {
    if !is_trusted_spl_token_program(token_account.owner) {
        return Err(ProgramError::Custom(ERR_UNTRUSTED_TOKEN_PROGRAM));
    }
    let data = token_account.try_borrow_data()?;
    let parsed = parse_spl_token_account(&data)?;
    if parsed.mint != expected_mint.to_bytes() {
        return Err(ProgramError::Custom(ERR_MINT_MISMATCH));
    }
    if parsed.owner != expected_taker.to_bytes() {
        return Err(ProgramError::Custom(ERR_TOKEN_AUTHORITY_MISMATCH));
    }
    if parsed.delegate.is_some() || parsed.delegated_amount != 0 {
        return Err(ProgramError::Custom(ERR_UNEXPECTED_DELEGATE));
    }
    if parsed.close_authority.is_some() {
        return Err(ProgramError::Custom(ERR_UNEXPECTED_CLOSE_AUTHORITY));
    }
    Ok(parsed.amount)
}

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    if instruction_data.len() < 8 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let iter = &mut accounts.iter();
    let taker = next_account_info(iter)?;
    let guard_state = next_account_info(iter)?;
    let src_token = next_account_info(iter)?;
    let dst_token = next_account_info(iter)?;
    let input_mint = next_account_info(iter)?;
    let output_mint = next_account_info(iter)?;

    if !taker.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !guard_state.is_writable {
        return Err(ProgramError::InvalidAccountData);
    }
    if guard_state.owner != program_id {
        return Err(ProgramError::IllegalOwner);
    }

    let mut state = guard_state.try_borrow_mut_data()?;
    if state.len() < GUARD_STATE_SIZE {
        return Err(ProgramError::AccountDataTooSmall);
    }
    let src_amount = validate_spl_token_account(src_token, input_mint.key, taker.key)?;
    let dst_amount = validate_spl_token_account(dst_token, output_mint.key, taker.key)?;

    let slot = Clock::get()?.slot;
    let taker_lamports = taker.lamports();

    if instruction_data.len() == 8 && instruction_data[0..8] == PRE_DISC {
        if state[0..8] == GUARD_STATE_MAGIC && state[9] == 1 {
            return Err(ProgramError::Custom(ERR_ALREADY_ACTIVE));
        }
        state[0..8].copy_from_slice(&GUARD_STATE_MAGIC);
        state[8] = GUARD_STATE_VERSION;
        state[9] = 1;
        state[10..16].fill(0);
        state[16..48].copy_from_slice(taker.key.as_ref());
        state[48..80].copy_from_slice(src_token.key.as_ref());
        state[80..112].copy_from_slice(dst_token.key.as_ref());
        state[112..120].copy_from_slice(&taker_lamports.to_le_bytes());
        state[120..128].copy_from_slice(&src_amount.to_le_bytes());
        state[128..136].copy_from_slice(&dst_amount.to_le_bytes());
        state[136..144].copy_from_slice(&slot.to_le_bytes());
        state[144..160].fill(0);
        return Ok(());
    }

    if instruction_data.len() == 32 && instruction_data[0..8] == POST_DISC {
        if state[0..8] != GUARD_STATE_MAGIC || state[8] != GUARD_STATE_VERSION || state[9] != 1 {
            return Err(ProgramError::Custom(ERR_NOT_ACTIVE));
        }
        if state[16..48] != *taker.key.as_ref()
            || state[48..80] != *src_token.key.as_ref()
            || state[80..112] != *dst_token.key.as_ref()
        {
            return Err(ProgramError::Custom(ERR_STATE_MISMATCH));
        }
        let pre_slot = u64::from_le_bytes(state[136..144].try_into().unwrap());
        if pre_slot != slot {
            return Err(ProgramError::Custom(ERR_CROSS_SLOT));
        }
        let pre_lamports = u64::from_le_bytes(state[112..120].try_into().unwrap());
        let pre_src = u64::from_le_bytes(state[120..128].try_into().unwrap());
        let pre_dst = u64::from_le_bytes(state[128..136].try_into().unwrap());

        let max_in = u64::from_le_bytes(instruction_data[8..16].try_into().unwrap());
        let min_out = u64::from_le_bytes(instruction_data[16..24].try_into().unwrap());
        let max_sol = u64::from_le_bytes(instruction_data[24..32].try_into().unwrap());

        let actual_in = pre_src.saturating_sub(src_amount);
        let actual_out = dst_amount.saturating_sub(pre_dst);
        let actual_sol = pre_lamports.saturating_sub(taker_lamports);

        if actual_in > max_in {
            return Err(ProgramError::Custom(ERR_INPUT_DEBIT_EXCEEDED));
        }
        if actual_out < min_out {
            return Err(ProgramError::Custom(ERR_OUTPUT_CREDIT_BELOW_MIN));
        }
        if actual_sol > max_sol {
            return Err(ProgramError::Custom(ERR_TOTAL_SOL_EXCEEDED));
        }
        state[9] = 0;
        return Ok(());
    }

    Err(ProgramError::InvalidInstructionData)
}
