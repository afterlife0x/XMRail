//! Escrow program interface: ids, PDAs and instruction builders.
//!
//! Pure functions with no RPC dependency, so a wallet can build instructions
//! here and submit them with its own Solana stack. The byte layout is pinned
//! to the Anchor program by the `layout` tests.

use sha2::{Digest, Sha256};
pub use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::{pubkey, Pubkey};

pub use swap_core::memo::MEMO_LEN;

/// Genesis hash of Solana mainnet-beta, base58.
pub const MAINNET_GENESIS: &str = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";

/// Whether `genesis` is Solana mainnet-beta's.
pub fn is_mainnet(genesis: &[u8; 32]) -> bool {
    bs58::encode(genesis).into_string() == MAINNET_GENESIS
}

pub const SYSTEM_PROGRAM: Pubkey = pubkey!("11111111111111111111111111111111");
pub const TOKEN_PROGRAM: Pubkey = pubkey!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
pub const TOKEN_2022_PROGRAM: Pubkey = pubkey!("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
pub const ASSOCIATED_TOKEN_PROGRAM: Pubkey = pubkey!("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
pub const CLOCK_SYSVAR: Pubkey = pubkey!("SysvarC1ock11111111111111111111111111111111");
pub const COMPUTE_BUDGET_PROGRAM: Pubkey = pubkey!("ComputeBudget111111111111111111111111111111");
pub const BPF_LOADER_UPGRADEABLE: Pubkey = pubkey!("BPFLoaderUpgradeab1e11111111111111111111111");
/// The loader of programs that can never be upgraded.
pub const BPF_LOADER: Pubkey = pubkey!("BPFLoader2111111111111111111111111111111111");

/// Address of an upgradeable program's `ProgramData` account.
pub fn program_data_address(program_id: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[program_id.as_ref()], &BPF_LOADER_UPGRADEABLE).0
}

/// Who can change a program, and what it runs (ONC-6, I8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramStatus {
    /// `None` once the upgrade authority is revoked (or for a program of the
    /// non-upgradeable loader): nobody can change the code.
    pub upgrade_authority: Option<Pubkey>,
    /// SHA-256 of the executable without its trailing zero padding, as
    /// `solana-verify get-program-hash` computes it.
    pub executable_hash: [u8; 32],
}

/// SHA-256 of an executable without trailing zero bytes (the loader pads
/// program data with zeros; `solana-verify` hashes it the same way).
pub fn executable_hash(elf: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let end = elf.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    Sha256::digest(&elf[..end]).into()
}

/// Reads a program's status from its account and, for the upgradeable
/// loader, its `ProgramData` account. Layouts: `Program` is a u32 tag 2 and
/// the ProgramData address; `ProgramData` is a u32 tag 3, the deploy slot
/// (u64), an optional authority (1 + 32 bytes), then the executable.
pub fn decode_program_status(
    program_id: &Pubkey,
    program_owner: &Pubkey,
    program_data: &[u8],
    programdata: Option<&[u8]>,
) -> Result<ProgramStatus, String> {
    if *program_owner == BPF_LOADER {
        return Ok(ProgramStatus { upgrade_authority: None, executable_hash: executable_hash(program_data) });
    }
    if *program_owner != BPF_LOADER_UPGRADEABLE {
        return Err(format!("program {program_id} is not owned by a BPF loader"));
    }
    let tag = |d: &[u8]| d.get(..4).map(|t| u32::from_le_bytes(t.try_into().expect("4 bytes")));
    if tag(program_data) != Some(2) || program_data.get(4..36) != Some(program_data_address(program_id).as_ref()) {
        return Err(format!("program {program_id} does not point at its canonical ProgramData account"));
    }
    let pd = programdata.ok_or("ProgramData account missing (program closed?)")?;
    if tag(pd) != Some(3) || pd.len() < 45 {
        return Err("malformed ProgramData account".into());
    }
    let upgrade_authority = match pd[12] {
        0 => None,
        1 => Some(Pubkey::new_from_array(pd[13..45].try_into().expect("32 bytes"))),
        _ => return Err("malformed ProgramData authority".into()),
    };
    Ok(ProgramStatus { upgrade_authority, executable_hash: executable_hash(&pd[45..]) })
}

/// `ComputeBudgetInstruction::SetComputeUnitLimit` (Borsh variant 2).
pub fn set_compute_unit_limit(units: u32) -> Instruction {
    let mut data = vec![2u8];
    data.extend_from_slice(&units.to_le_bytes());
    Instruction { program_id: COMPUTE_BUDGET_PROGRAM, accounts: vec![], data }
}

/// `ComputeBudgetInstruction::SetComputeUnitPrice` in micro-lamports per
/// compute unit (Borsh variant 3).
pub fn set_compute_unit_price(micro_lamports: u64) -> Instruction {
    let mut data = vec![3u8];
    data.extend_from_slice(&micro_lamports.to_le_bytes());
    Instruction { program_id: COMPUTE_BUDGET_PROGRAM, accounts: vec![], data }
}

pub const SWAP_SEED: &[u8] = b"swap";
pub const VAULT_SEED: &[u8] = b"vault";

/// Anchor instruction discriminator: `sha256("global:<name>")[..8]`.
pub fn ix_discriminator(name: &str) -> [u8; 8] {
    let h = Sha256::digest(format!("global:{name}").as_bytes());
    h[..8].try_into().expect("8 bytes")
}

/// Anchor account discriminator: `sha256("account:<Name>")[..8]`.
pub fn account_discriminator(name: &str) -> [u8; 8] {
    let h = Sha256::digest(format!("account:{name}").as_bytes());
    h[..8].try_into().expect("8 bytes")
}

pub fn swap_address(program_id: &Pubkey, depositor: &Pubkey, swap_id: &[u8; 32]) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[SWAP_SEED, depositor.as_ref(), swap_id], program_id)
}

pub fn vault_address(program_id: &Pubkey, swap: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[VAULT_SEED, swap.as_ref()], program_id)
}

/// `lock`, preceded in the same transaction by the gas top-up the terms
/// promise the recipient (§8.1, A1). `lock` succeeds once per escrow address
/// (I9), so the top-up is paid at most once.
pub fn lock_with_top_up(depositor: &Pubkey, recipient: &Pubkey, lamports: u64, lock: Instruction) -> Vec<Instruction> {
    let mut ixs = Vec::with_capacity(2);
    if lamports > 0 {
        ixs.push(system_transfer(depositor, recipient, lamports));
    }
    ixs.push(lock);
    ixs
}

/// System program `Transfer` (instruction index 2, then the lamports).
pub fn system_transfer(from: &Pubkey, to: &Pubkey, lamports: u64) -> Instruction {
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend_from_slice(&lamports.to_le_bytes());
    Instruction {
        program_id: SYSTEM_PROGRAM,
        accounts: vec![AccountMeta::new(*from, true), AccountMeta::new(*to, false)],
        data,
    }
}

pub fn associated_token_address(wallet: &Pubkey, mint: &Pubkey, token_program: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[wallet.as_ref(), token_program.as_ref(), mint.as_ref()], &ASSOCIATED_TOKEN_PROGRAM).0
}

/// Arguments of `lock_native` / `lock_token` (borsh layout of `LockParams`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockParams {
    pub swap_id: [u8; 32],
    pub recipient: Pubkey,
    pub amount: u64,
    pub claim_point: [u8; 32],
    pub refund_point: [u8; 32],
    pub t0: i64,
    pub t1: i64,
    /// The recipient can claim only after the depositor's `ready` (§6.3).
    pub ready_required: bool,
    pub depositor_memo: [u8; MEMO_LEN],
    pub recipient_memo: [u8; MEMO_LEN],
}

impl LockParams {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.swap_id);
        out.extend_from_slice(self.recipient.as_ref());
        out.extend_from_slice(&self.amount.to_le_bytes());
        out.extend_from_slice(&self.claim_point);
        out.extend_from_slice(&self.refund_point);
        out.extend_from_slice(&self.t0.to_le_bytes());
        out.extend_from_slice(&self.t1.to_le_bytes());
        out.push(u8::from(self.ready_required));
        out.extend_from_slice(&self.depositor_memo);
        out.extend_from_slice(&self.recipient_memo);
    }
}

fn data(name: &str, args: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut out = ix_discriminator(name).to_vec();
    args(&mut out);
    out
}

/// Builders for every escrow instruction. Account order mirrors the Anchor
/// `#[derive(Accounts)]` structs.
#[derive(Clone, Copy, Debug)]
pub struct Escrow {
    pub program_id: Pubkey,
}

impl Escrow {
    pub fn new(program_id: Pubkey) -> Self {
        Self { program_id }
    }

    pub fn swap(&self, depositor: &Pubkey, swap_id: &[u8; 32]) -> Pubkey {
        swap_address(&self.program_id, depositor, swap_id).0
    }

    pub fn vault(&self, swap: &Pubkey) -> Pubkey {
        vault_address(&self.program_id, swap).0
    }

    pub fn lock_native(&self, depositor: &Pubkey, params: &LockParams) -> Instruction {
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new(*depositor, true),
                AccountMeta::new(self.swap(depositor, &params.swap_id), false),
                // Indexes the lock in the recipient's history (§14.3).
                AccountMeta::new_readonly(params.recipient, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
            ],
            data: data("lock_native", |o| params.encode(o)),
        }
    }

    pub fn lock_token(
        &self,
        depositor: &Pubkey,
        mint: &Pubkey,
        token_program: &Pubkey,
        depositor_token: &Pubkey,
        params: &LockParams,
    ) -> Instruction {
        let swap = self.swap(depositor, &params.swap_id);
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new(*depositor, true),
                AccountMeta::new(swap, false),
                AccountMeta::new_readonly(params.recipient, false),
                AccountMeta::new_readonly(*mint, false),
                AccountMeta::new(*depositor_token, false),
                AccountMeta::new(self.vault(&swap), false),
                AccountMeta::new_readonly(*token_program, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
            ],
            data: data("lock_token", |o| params.encode(o)),
        }
    }

    pub fn ready(&self, depositor: &Pubkey, swap: &Pubkey) -> Instruction {
        Instruction {
            program_id: self.program_id,
            accounts: vec![AccountMeta::new_readonly(*depositor, true), AccountMeta::new(*swap, false)],
            data: data("ready", |_| {}),
        }
    }

    /// Permissionless: any fee payer may submit it.
    pub fn claim(&self, swap: &Pubkey, secret: &[u8; 32]) -> Instruction {
        Instruction {
            program_id: self.program_id,
            accounts: vec![AccountMeta::new(*swap, false)],
            data: data("claim", |o| o.extend_from_slice(secret)),
        }
    }

    /// Permissionless: any fee payer may submit it.
    pub fn refund(&self, swap: &Pubkey, secret: &[u8; 32]) -> Instruction {
        Instruction {
            program_id: self.program_id,
            accounts: vec![AccountMeta::new(*swap, false)],
            data: data("refund", |o| o.extend_from_slice(secret)),
        }
    }

    pub fn settle_native(&self, swap: &Pubkey, beneficiary: &Pubkey) -> Instruction {
        Instruction {
            program_id: self.program_id,
            accounts: vec![AccountMeta::new(*swap, false), AccountMeta::new(*beneficiary, false)],
            data: data("settle_native", |_| {}),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn settle_token(
        &self,
        payer: &Pubkey,
        swap: &Pubkey,
        mint: &Pubkey,
        token_program: &Pubkey,
        beneficiary: &Pubkey,
        depositor: &Pubkey,
    ) -> Instruction {
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new(*payer, true),
                AccountMeta::new(*swap, false),
                AccountMeta::new_readonly(*mint, false),
                AccountMeta::new(self.vault(swap), false),
                AccountMeta::new_readonly(*beneficiary, false),
                AccountMeta::new(associated_token_address(beneficiary, mint, token_program), false),
                AccountMeta::new(*depositor, false),
                AccountMeta::new_readonly(*token_program, false),
                AccountMeta::new_readonly(ASSOCIATED_TOKEN_PROGRAM, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
            ],
            data: data("settle_token", |_| {}),
        }
    }

    pub fn settle_token_to(
        &self,
        beneficiary: &Pubkey,
        swap: &Pubkey,
        mint: &Pubkey,
        token_program: &Pubkey,
        destination: &Pubkey,
        depositor: &Pubkey,
    ) -> Instruction {
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new_readonly(*beneficiary, true),
                AccountMeta::new(*swap, false),
                AccountMeta::new_readonly(*mint, false),
                AccountMeta::new(self.vault(swap), false),
                AccountMeta::new(*destination, false),
                AccountMeta::new(*depositor, false),
                AccountMeta::new_readonly(*token_program, false),
            ],
            data: data("settle_token_to", |_| {}),
        }
    }

    pub fn close(&self, closer: &Pubkey, swap: &Pubkey, depositor: &Pubkey) -> Instruction {
        Instruction {
            program_id: self.program_id,
            accounts: vec![
                AccountMeta::new_readonly(*closer, true),
                AccountMeta::new(*swap, false),
                AccountMeta::new(*depositor, false),
            ],
            data: data("close", |_| {}),
        }
    }
}
