#![allow(unexpected_cfgs)]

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

/// SPL Token program ID (`TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`).
pub const SPL_TOKEN_PROGRAM_ID: Pubkey = Pubkey::new_from_array([
    6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172, 28, 180, 133, 237,
    95, 91, 55, 145, 58, 140, 245, 133, 126, 255, 0, 169,
]);
/// SPL Token-2022 program ID (`TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`).
pub const SPL_TOKEN_2022_PROGRAM_ID: Pubkey = Pubkey::new_from_array([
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
pub const ERR_OWNER_MISMATCH: u32 = 6009;
pub const ERR_AUTHORITY_MUTATED: u32 = 6010;
pub const ERR_UNEXPECTED_DELEGATE: u32 = 6011;
pub const ERR_UNEXPECTED_CLOSE_AUTHORITY: u32 = 6012;

entrypoint!(process_instruction);

struct ParsedSplTokenAccount<'a> {
    amount: u64,
    delegate: Option<[u8; 32]>,
    delegated_amount: u64,
    close_authority: Option<[u8; 32]>,
    authority_tail: &'a [u8],
}

fn is_valid_spl_token_program(owner: &Pubkey) -> bool {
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

fn parse_spl_account_full<'a>(
    owner_program: &Pubkey,
    data: &'a [u8],
    expected_mint: &Pubkey,
    expected_owner: &Pubkey,
) -> Result<ParsedSplTokenAccount<'a>, ProgramError> {
    if !is_valid_spl_token_program(owner_program) {
        return Err(ProgramError::IllegalOwner);
    }
    if data.len() < SPL_TOKEN_ACCOUNT_MIN_LEN {
        return Err(ProgramError::InvalidAccountData);
    }
    if data[0..32] != expected_mint.to_bytes() {
        return Err(ProgramError::Custom(ERR_MINT_MISMATCH));
    }
    if data[32..64] != expected_owner.to_bytes() {
        return Err(ProgramError::Custom(ERR_OWNER_MISMATCH));
    }
    let amount = u64::from_le_bytes(data[64..72].try_into().unwrap());
    let delegate = parse_coption_pubkey(&data[72..76], &data[76..108])?;
    let delegated_amount = u64::from_le_bytes(data[121..129].try_into().unwrap());
    let close_authority = parse_coption_pubkey(&data[129..133], &data[133..165])?;
    Ok(ParsedSplTokenAccount {
        amount,
        delegate,
        delegated_amount,
        close_authority,
        authority_tail: &data[72..SPL_TOKEN_ACCOUNT_MIN_LEN],
    })
}

#[cfg(test)]
fn parse_spl_account_checked<'a>(
    owner_program: &Pubkey,
    data: &'a [u8],
    expected_mint: &Pubkey,
    expected_owner: &Pubkey,
) -> Result<(u64, &'a [u8]), ProgramError> {
    let parsed = parse_spl_account_full(owner_program, data, expected_mint, expected_owner)?;
    Ok((parsed.amount, parsed.authority_tail))
}

fn ensure_no_delegate_or_close_authority(
    parsed: &ParsedSplTokenAccount<'_>,
) -> Result<(), ProgramError> {
    if parsed.delegate.is_some() || parsed.delegated_amount != 0 {
        return Err(ProgramError::Custom(ERR_UNEXPECTED_DELEGATE));
    }
    if parsed.close_authority.is_some() {
        return Err(ProgramError::Custom(ERR_UNEXPECTED_CLOSE_AUTHORITY));
    }
    Ok(())
}

fn spl_authority_digest(src_authority_tail: &[u8], dst_authority_tail: &[u8]) -> [u8; 16] {
    let digest =
        solana_program::hash::hashv(&[b"ARKHAUTH", src_authority_tail, dst_authority_tail]);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.to_bytes()[..16]);
    out
}

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    let slot = Clock::get()?.slot;
    process_instruction_with_slot(program_id, accounts, instruction_data, slot)
}

fn process_instruction_with_slot(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
    slot: u64,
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
    let src_data = src_token.try_borrow_data()?;
    let dst_data = dst_token.try_borrow_data()?;
    let src_parsed = parse_spl_account_full(src_token.owner, &src_data, input_mint.key, taker.key)?;
    let dst_parsed =
        parse_spl_account_full(dst_token.owner, &dst_data, output_mint.key, taker.key)?;
    let src_amount = src_parsed.amount;
    let dst_amount = dst_parsed.amount;
    let authority_digest =
        spl_authority_digest(src_parsed.authority_tail, dst_parsed.authority_tail);

    let taker_lamports = taker.lamports();

    if instruction_data.len() == 8 && instruction_data[0..8] == PRE_DISC {
        if state[0..8] == GUARD_STATE_MAGIC && state[9] == 1 {
            return Err(ProgramError::Custom(ERR_ALREADY_ACTIVE));
        }
        ensure_no_delegate_or_close_authority(&src_parsed)?;
        ensure_no_delegate_or_close_authority(&dst_parsed)?;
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
        state[144..160].copy_from_slice(&authority_digest);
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
        if state[144..160] != authority_digest {
            return Err(ProgramError::Custom(ERR_AUTHORITY_MUTATED));
        }
        ensure_no_delegate_or_close_authority(&src_parsed)?;
        ensure_no_delegate_or_close_authority(&dst_parsed)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn make_spl_account(mint: &Pubkey, owner: &Pubkey, amount: u64) -> Vec<u8> {
        let mut buf = vec![0u8; SPL_TOKEN_ACCOUNT_MIN_LEN];
        buf[0..32].copy_from_slice(mint.as_ref());
        buf[32..64].copy_from_slice(owner.as_ref());
        buf[64..72].copy_from_slice(&amount.to_le_bytes());
        buf[108] = 1; // AccountState::Initialized
        buf
    }

    fn make_post_ix(max_in: u64, min_out: u64, max_sol: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(32);
        out.extend_from_slice(&POST_DISC);
        out.extend_from_slice(&max_in.to_le_bytes());
        out.extend_from_slice(&min_out.to_le_bytes());
        out.extend_from_slice(&max_sol.to_le_bytes());
        out
    }

    #[test]
    fn spl_program_ids_match_canonical_base58() {
        assert_eq!(
            SPL_TOKEN_PROGRAM_ID,
            Pubkey::from_str("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA").unwrap()
        );
        assert_eq!(
            SPL_TOKEN_2022_PROGRAM_ID,
            Pubkey::from_str("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb").unwrap()
        );
    }

    #[test]
    fn rejects_non_spl_program_third_party_owner_and_authority_mutations() {
        let program_id = Pubkey::new_from_array([1u8; 32]);
        let taker_key = Pubkey::new_from_array([2u8; 32]);
        let attacker_key = Pubkey::new_from_array([9u8; 32]);
        let fake_program = Pubkey::new_from_array([8u8; 32]);
        let guard_key = Pubkey::new_from_array([3u8; 32]);
        let src_key = Pubkey::new_from_array([4u8; 32]);
        let dst_key = Pubkey::new_from_array([5u8; 32]);
        let in_mint_key = Pubkey::new_from_array([6u8; 32]);
        let out_mint_key = Pubkey::new_from_array([7u8; 32]);
        let sys_owner = Pubkey::default();
        let slot = 310_000_050;

        // 1. Arbitrary program owner rejected with IllegalOwner
        let src_buf = make_spl_account(&in_mint_key, &taker_key, 200_000_000);
        let dst_buf = make_spl_account(&out_mint_key, &taker_key, 10_000_000);
        assert_eq!(
            parse_spl_account_checked(&fake_program, &src_buf, &in_mint_key, &taker_key),
            Err(ProgramError::IllegalOwner)
        );

        // 2. Third-party token owner rejected with ERR_OWNER_MISMATCH (6009)
        let third_party_dst = make_spl_account(&out_mint_key, &attacker_key, 10_000_000);
        assert_eq!(
            parse_spl_account_checked(
                &SPL_TOKEN_PROGRAM_ID,
                &third_party_dst,
                &out_mint_key,
                &taker_key
            ),
            Err(ProgramError::Custom(ERR_OWNER_MISMATCH))
        );

        // 3. Full entrypoint flow with SPL Token + Token-2022 and authority mutation checks
        let mut taker_lamports = 1_000_000_000u64;
        let mut guard_lamports = 2_000_000u64;
        let mut src_lamports = 2_039_280u64;
        let mut dst_lamports = 2_039_280u64;
        let mut mint_in_lamports = 1_000_000u64;
        let mut mint_out_lamports = 1_000_000u64;

        let mut taker_data = vec![];
        let mut guard_data = vec![0u8; GUARD_STATE_SIZE];
        let mut src_data = src_buf.clone();
        let mut dst_data = dst_buf.clone();
        let mut in_mint_data = vec![];
        let mut out_mint_data = vec![];

        let mut run_ix = |ix_data: &[u8],
                          src_owner: &Pubkey,
                          dst_owner: &Pubkey,
                          taker_l: &mut u64,
                          guard_d: &mut Vec<u8>,
                          src_d: &mut Vec<u8>,
                          dst_d: &mut Vec<u8>| {
            let accounts = [
                AccountInfo::new(
                    &taker_key,
                    true,
                    true,
                    taker_l,
                    &mut taker_data,
                    &sys_owner,
                    false,
                    0,
                ),
                AccountInfo::new(
                    &guard_key,
                    false,
                    true,
                    &mut guard_lamports,
                    guard_d,
                    &program_id,
                    false,
                    0,
                ),
                AccountInfo::new(
                    &src_key,
                    false,
                    false,
                    &mut src_lamports,
                    src_d,
                    src_owner,
                    false,
                    0,
                ),
                AccountInfo::new(
                    &dst_key,
                    false,
                    false,
                    &mut dst_lamports,
                    dst_d,
                    dst_owner,
                    false,
                    0,
                ),
                AccountInfo::new(
                    &in_mint_key,
                    false,
                    false,
                    &mut mint_in_lamports,
                    &mut in_mint_data,
                    src_owner,
                    false,
                    0,
                ),
                AccountInfo::new(
                    &out_mint_key,
                    false,
                    false,
                    &mut mint_out_lamports,
                    &mut out_mint_data,
                    dst_owner,
                    false,
                    0,
                ),
            ];
            process_instruction_with_slot(&program_id, &accounts, ix_data, slot)
        };

        // Forged owner program in PreCheck fails closed
        assert_eq!(
            run_ix(
                &PRE_DISC,
                &fake_program,
                &SPL_TOKEN_2022_PROGRAM_ID,
                &mut taker_lamports,
                &mut guard_data,
                &mut src_data,
                &mut dst_data,
            ),
            Err(ProgramError::IllegalOwner)
        );

        // Valid PreCheck with SPL Token (src) and Token-2022 (dst) succeeds
        run_ix(
            &PRE_DISC,
            &SPL_TOKEN_PROGRAM_ID,
            &SPL_TOKEN_2022_PROGRAM_ID,
            &mut taker_lamports,
            &mut guard_data,
            &mut src_data,
            &mut dst_data,
        )
        .expect("pre_check succeeds for SPL Token + Token-2022");
        assert_eq!(
            &guard_data[144..160],
            &[142, 144, 235, 110, 157, 228, 12, 49, 187, 3, 219, 184, 35, 151, 83, 222]
        );

        let post_ix = make_post_ix(100_000_000, 95_000_000, 3_000_000);
        let mut post_src = make_spl_account(&in_mint_key, &taker_key, 120_000_000);
        let mut post_dst = make_spl_account(&out_mint_key, &taker_key, 107_000_000);
        taker_lamports = 999_995_000;

        // Mutating delegate (bytes 72..108) on src_token -> ERR_AUTHORITY_MUTATED (6010)
        post_src[72..76].copy_from_slice(&1u32.to_le_bytes());
        post_src[76..108].copy_from_slice(attacker_key.as_ref());
        assert_eq!(
            run_ix(
                &post_ix,
                &SPL_TOKEN_PROGRAM_ID,
                &SPL_TOKEN_2022_PROGRAM_ID,
                &mut taker_lamports,
                &mut guard_data,
                &mut post_src,
                &mut post_dst,
            ),
            Err(ProgramError::Custom(ERR_AUTHORITY_MUTATED))
        );
        post_src[72..108].fill(0);

        // Mutating close_authority (bytes 129..165) on dst_token -> ERR_AUTHORITY_MUTATED (6010)
        post_dst[129..133].copy_from_slice(&1u32.to_le_bytes());
        post_dst[133..165].copy_from_slice(attacker_key.as_ref());
        assert_eq!(
            run_ix(
                &post_ix,
                &SPL_TOKEN_PROGRAM_ID,
                &SPL_TOKEN_2022_PROGRAM_ID,
                &mut taker_lamports,
                &mut guard_data,
                &mut post_src,
                &mut post_dst,
            ),
            Err(ProgramError::Custom(ERR_AUTHORITY_MUTATED))
        );
        post_dst[129..165].fill(0);

        // Unmutated authority tail commits cleanly
        run_ix(
            &post_ix,
            &SPL_TOKEN_PROGRAM_ID,
            &SPL_TOKEN_2022_PROGRAM_ID,
            &mut taker_lamports,
            &mut guard_data,
            &mut post_src,
            &mut post_dst,
        )
        .expect("honest post_check succeeds");
        assert_eq!(guard_data[9], 0);
    }
}
