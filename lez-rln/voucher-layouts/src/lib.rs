//! Shared layouts of the RLN membership VOUCHER program (spike).
//!
//! A giver deposits native tokens into a voucher held by the voucher program
//! at a PDA derived from the voucher's PUBLIC key (`voucher_seed`). Whoever
//! knows the voucher's SECRET key can turn it into one RLN membership for an
//! identity commitment of their choice: they sign `redeem_digest(..)`, and any
//! relayer submits `Redeem`. In that one transaction the voucher program
//!
//! 1. verifies the signature (in the guest),
//! 2. marks the voucher redeemed,
//! 3. sends `Register { payer: relayer }` to the RLN registry's config actor,
//!    passing on the relayer's grant over its native balance (the relayer
//!    signed the transaction, so its root call holds that grant), and
//! 4. pays the voucher's whole amount from the escrow (the native balance of
//!    the voucher's own PDA, debited with the PDA seed) to the relayer.
//!
//! Any failure reverts all four. After `expiry_ms` an unredeemed voucher can
//! be refunded to the giver by anyone (`Refund`).
//!
//! Byte layouts here are shared by guest and host: Borsh encodes enum
//! variants by declaration index, so append, never reorder.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use rln_layouts::{combine_seeds, label_seed};
use sha2::{Digest, Sha256};

/// Messages of the voucher program. All are ENTRY messages, sent by the
/// transaction to the voucher actor (`voucher_seed(voucher_pubkey)`).
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub enum VoucherMessage {
    /// Create the voucher and move `amount` from `giver` into its escrow.
    /// `giver` must sign the transaction (its native grant reaches the root
    /// call); `deposit_signature` is the voucher key's signature over
    /// `deposit_digest(..)`, so nobody who merely saw the public key in the
    /// mempool can squat the voucher's PDA with terms of their own.
    Deposit {
        voucher_pubkey: [u8; 32],
        giver: [u8; 32],
        amount: u128,
        expiry_ms: u64,
        rln_program: [u8; 32],
        tree_id: [u8; 32],
        rate_limit: u64,
        deposit_signature: [u8; 64],
    },
    /// Turn the voucher into an RLN membership for `id_commitment`, paid by
    /// `relayer`, who signs the transaction and is reimbursed `amount`.
    Redeem {
        voucher_pubkey: [u8; 32],
        id_commitment: [u8; 32],
        relayer: [u8; 32],
        now_ms: u64,
        signature: [u8; 64],
    },
    /// After expiry: return the escrow to the giver. Permissionless (the
    /// destination is fixed in the state).
    Refund { voucher_pubkey: [u8; 32], now_ms: u64 },
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoucherStatus {
    Active,
    /// Redeemed for `id_commitment`, reimbursing `relayer`.
    Redeemed { id_commitment: [u8; 32], relayer: [u8; 32] },
    Refunded,
}

/// The voucher program's state at `voucher_seed(voucher_pubkey)`. Kept after
/// redeem/refund (status) so a voucher key can never be funded twice and an
/// old signature can never be replayed against a new deposit.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct VoucherState {
    pub voucher_pubkey: [u8; 32],
    pub giver: [u8; 32],
    pub amount: u128,
    pub expiry_ms: u64,
    pub rln_program: [u8; 32],
    pub tree_id: [u8; 32],
    pub rate_limit: u64,
    pub status: VoucherStatus,
}

/// Seed of a voucher's PDA: `["voucher", voucher_pubkey]`. The same account
/// holds the voucher program's state and, as its native balance, the escrow.
pub fn voucher_seed(voucher_pubkey: &[u8; 32]) -> [u8; 32] {
    combine_seeds(&[&label_seed("voucher"), voucher_pubkey])
}

const REDEEM_DOMAIN: &[u8] = b"lez-rln-voucher/redeem/v1";
const DEPOSIT_DOMAIN: &[u8] = b"lez-rln-voucher/deposit/v1";

fn digest(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// What the voucher key signs to redeem. Binds the voucher program, the
/// voucher, the registry (program + tree + rate) and BOTH choices the
/// redeemer makes — the identity commitment and the relayer reimbursed — so a
/// mempool observer can redirect neither.
pub fn redeem_digest(
    voucher_program: &[u8; 32],
    voucher_pubkey: &[u8; 32],
    rln_program: &[u8; 32],
    tree_id: &[u8; 32],
    rate_limit: u64,
    id_commitment: &[u8; 32],
    relayer: &[u8; 32],
) -> [u8; 32] {
    digest(&[
        REDEEM_DOMAIN,
        voucher_program,
        voucher_pubkey,
        rln_program,
        tree_id,
        &rate_limit.to_le_bytes(),
        id_commitment,
        relayer,
    ])
}

/// What the voucher key signs to be funded: the deposit's terms.
#[allow(clippy::too_many_arguments)]
pub fn deposit_digest(
    voucher_program: &[u8; 32],
    voucher_pubkey: &[u8; 32],
    giver: &[u8; 32],
    amount: u128,
    expiry_ms: u64,
    rln_program: &[u8; 32],
    tree_id: &[u8; 32],
    rate_limit: u64,
) -> [u8; 32] {
    digest(&[
        DEPOSIT_DOMAIN,
        voucher_program,
        voucher_pubkey,
        giver,
        &amount.to_le_bytes(),
        &expiry_ms.to_le_bytes(),
        rln_program,
        tree_id,
        &rate_limit.to_le_bytes(),
    ])
}

/// Exit codes (cheap halts for checks an honest client can fail because the
/// chain moved): the voucher was already redeemed/refunded, or the clock is
/// on the wrong side of the expiry.
pub mod exit {
    pub const EXIT_VOUCHER_NOT_ACTIVE: u8 = 40;
    pub const EXIT_VOUCHER_EXPIRED: u8 = 41;
    pub const EXIT_VOUCHER_NOT_EXPIRED: u8 = 42;
    pub const EXIT_VOUCHER_MISSING: u8 = 43;
}

/// Borsh bytes of a value (infallible for these types).
pub fn encode<T: BorshSerialize>(value: &T) -> Vec<u8> {
    borsh::to_vec(value).expect("borsh serialization is infallible")
}
