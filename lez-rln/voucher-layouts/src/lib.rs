//! Shared layouts of the RLN membership VOUCHER program (spike).
//!
//! A giver deposits native tokens into a voucher held by the voucher program
//! at a PDA derived from the giver and the voucher's PUBLIC key
//! (`voucher_seed`). Whoever knows the voucher's SECRET key can turn it into
//! one RLN membership for an identity commitment of their choice: they sign
//! `redeem_digest(..)` ONCE, and any relayer submits `Redeem`. In that one
//! transaction the voucher program
//!
//! 1. verifies the signature (in the guest; a one-time Winternitz signature
//!    over SHA-256, see [`wots`] for why not ed25519/secp256k1),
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
/// transaction to the voucher actor (`voucher_seed(giver, voucher_pubkey)`).
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub enum VoucherMessage {
    /// Create the voucher and move `amount` from `giver` into its escrow.
    /// `giver` must sign the transaction (its native grant reaches the root
    /// call), and the PDA is the giver's own, so nobody else can create or
    /// squat it.
    Deposit {
        voucher_pubkey: [u8; 32],
        giver: [u8; 32],
        amount: u128,
        expiry_ms: u64,
        rln_program: [u8; 32],
        tree_id: [u8; 32],
        rate_limit: u64,
    },
    /// Turn the voucher into an RLN membership for `id_commitment`, paid by
    /// `relayer`, who signs the transaction and is reimbursed `amount`.
    Redeem {
        voucher_pubkey: [u8; 32],
        giver: [u8; 32],
        id_commitment: [u8; 32],
        relayer: [u8; 32],
        now_ms: u64,
        signature: wots::Signature,
    },
    /// After expiry: return the escrow to the giver. Permissionless (the
    /// destination is fixed in the state).
    Refund {
        voucher_pubkey: [u8; 32],
        giver: [u8; 32],
        now_ms: u64,
    },
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoucherStatus {
    Active,
    /// Redeemed for `id_commitment`, reimbursing `relayer`.
    Redeemed {
        id_commitment: [u8; 32],
        relayer: [u8; 32],
    },
    Refunded,
}

/// The voucher program's state at `voucher_seed(giver, voucher_pubkey)`.
/// Kept after redeem/refund (status) so a voucher can never be funded twice
/// and a signature can never be replayed against a new deposit.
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

/// Seed of a voucher's PDA: `["voucher", giver, voucher_pubkey]`. The same
/// account holds the voucher program's state and, as its native balance, the
/// escrow. The giver is part of the seed so a mempool observer who sees a
/// deposit's public key cannot front-run it with a junk voucher at the same
/// address (only the giver's signature moves the giver's funds).
pub fn voucher_seed(giver: &[u8; 32], voucher_pubkey: &[u8; 32]) -> [u8; 32] {
    combine_seeds(&[&label_seed("voucher"), giver, voucher_pubkey])
}

const REDEEM_DOMAIN: &[u8] = b"lez-rln-voucher/redeem/v1";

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
#[allow(clippy::too_many_arguments)]
pub fn redeem_digest(
    voucher_program: &[u8; 32],
    voucher_pubkey: &[u8; 32],
    giver: &[u8; 32],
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
        giver,
        rln_program,
        tree_id,
        &rate_limit.to_le_bytes(),
        id_commitment,
        relayer,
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
    /// The signature does not verify. An exit, not a panic, so the relayer that
    /// submitted it pays the cycles run, not the full declared gas.
    pub const EXIT_VOUCHER_BAD_SIGNATURE: u8 = 44;
}

/// Borsh bytes of a value (infallible for these types).
pub fn encode<T: BorshSerialize>(value: &T) -> Vec<u8> {
    borsh::to_vec(value).expect("borsh serialization is infallible")
}

pub mod wots {
    //! A one-time Winternitz signature (W-OTS, w = 16) over SHA-256.
    //!
    //! Why not ed25519 or secp256k1: a Redeem transaction already spends
    //! 9.12M of LEZ's 10M gas ceiling on the RLN registration it carries
    //! (config 0.93M + membership 0.02M + merkle insert 8.18M on a one-leaf
    //! tree), leaving < 0.88M for the voucher session. An ed25519
    //! `verify_strict` session measured 917,467 cycles even with risc0's
    //! curve25519 patch: the transaction ran out of gas. A voucher is spent
    //! exactly once, which is what a one-time signature is for, and SHA-256 is
    //! accelerated in the zkVM (risc0 sha2 patch): verification is ~500
    //! single-block compressions on average.
    //!
    //! ONE signature per key, ever: a second signature by the same key over
    //! a different digest leaks chain positions and makes forgeries feasible.
    //! The claimer therefore signs exactly one (id_commitment, relayer). If
    //! that relayer never submits, the voucher stays unspent until expiry
    //! and is refunded to the giver.
    //!
    //! Public key = SHA-256(DOMAIN || salt || pk_0 .. pk_66), pk_i the end of
    //! chain i. Signature = salt + 67 chain values at the positions given by
    //! the digest's 64 nibbles and a 3-nibble checksum. A chain step is one
    //! SHA-256 block: `x' = H(x || salt || i || j)` (50 bytes), keyed by the
    //! chain and step index and the per-key salt (no multi-target shortcuts).

    use alloc::vec::Vec;

    use borsh::{BorshDeserialize, BorshSerialize};
    use sha2::{Digest, Sha256};

    pub const W: u8 = 16;
    pub const LEN1: usize = 64;
    pub const LEN2: usize = 3;
    pub const LEN: usize = LEN1 + LEN2;
    const DOMAIN: &[u8] = b"lez-rln-voucher/wots/v1";

    #[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
    pub struct Signature {
        pub salt: [u8; 16],
        /// `LEN` chain values.
        pub chains: Vec<[u8; 32]>,
    }

    fn step(x: &[u8; 32], salt: &[u8; 16], chain: u8, index: u8) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(x);
        h.update(salt);
        h.update([chain, index]);
        h.finalize().into()
    }

    fn walk(mut x: [u8; 32], salt: &[u8; 16], chain: u8, from: u8, to: u8) -> [u8; 32] {
        for index in from..to {
            x = step(&x, salt, chain, index);
        }
        x
    }

    /// The 67 base-16 digits a digest is signed at: its 64 nibbles, then the
    /// checksum `sum(15 - d)` (at most 960) in 3 nibbles.
    pub fn digits(digest: &[u8; 32]) -> [u8; LEN] {
        let mut out = [0u8; LEN];
        for (i, byte) in digest.iter().enumerate() {
            out[2 * i] = byte >> 4;
            out[2 * i + 1] = byte & 0x0f;
        }
        let checksum: u32 = out[..LEN1].iter().map(|d| u32::from(W - 1 - d)).sum();
        out[LEN1] = ((checksum >> 8) & 0x0f) as u8;
        out[LEN1 + 1] = ((checksum >> 4) & 0x0f) as u8;
        out[LEN1 + 2] = (checksum & 0x0f) as u8;
        out
    }

    fn root(salt: &[u8; 16], ends: &[[u8; 32]]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(DOMAIN);
        h.update(salt);
        for end in ends {
            h.update(end);
        }
        h.finalize().into()
    }

    /// Whether `sig` is the key `pubkey`'s signature over `digest`.
    pub fn verify(pubkey: &[u8; 32], digest: &[u8; 32], sig: &Signature) -> bool {
        if sig.chains.len() != LEN {
            return false;
        }
        let digits = digits(digest);
        let mut ends = [[0u8; 32]; LEN];
        for (i, (value, d)) in sig.chains.iter().zip(digits).enumerate() {
            ends[i] = walk(*value, &sig.salt, i as u8, d, W - 1);
        }
        root(&sig.salt, &ends) == *pubkey
    }

    /// A one-time signing key: a 32-byte secret seed and a public salt.
    #[derive(Clone)]
    pub struct SecretKey {
        pub seed: [u8; 32],
        pub salt: [u8; 16],
    }

    impl SecretKey {
        fn start(&self, chain: u8) -> [u8; 32] {
            let mut h = Sha256::new();
            h.update(DOMAIN);
            h.update(b"/sk");
            h.update(self.seed);
            h.update([chain]);
            h.finalize().into()
        }

        pub fn public_key(&self) -> [u8; 32] {
            let ends: Vec<[u8; 32]> = (0..LEN as u8)
                .map(|i| walk(self.start(i), &self.salt, i, 0, W - 1))
                .collect();
            root(&self.salt, &ends)
        }

        /// Sign `digest`. Call ONCE per key.
        pub fn sign(&self, digest: &[u8; 32]) -> Signature {
            let chains = digits(digest)
                .iter()
                .enumerate()
                .map(|(i, &d)| walk(self.start(i as u8), &self.salt, i as u8, 0, d))
                .collect();
            Signature {
                salt: self.salt,
                chains,
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn key() -> SecretKey {
            SecretKey {
                seed: [3; 32],
                salt: [9; 16],
            }
        }

        #[test]
        fn a_signature_verifies_and_binds_digest_and_key() {
            let k = key();
            let pk = k.public_key();
            for digest in [[0u8; 32], [0xff; 32], [0x5a; 32]] {
                let sig = k.sign(&digest);
                assert!(verify(&pk, &digest, &sig));
                let mut other = digest;
                other[31] ^= 1;
                assert!(!verify(&pk, &other, &sig), "another digest");
                let mut bad = sig.clone();
                bad.chains[5][0] ^= 1;
                assert!(!verify(&pk, &digest, &bad), "a tampered chain");
                let mut short = sig.clone();
                short.chains.pop();
                assert!(!verify(&pk, &digest, &short), "a short signature");
            }
            let other_key = SecretKey {
                seed: [4; 32],
                ..key()
            };
            assert!(!verify(
                &other_key.public_key(),
                &[0; 32],
                &k.sign(&[0; 32])
            ));
        }

        #[test]
        fn the_checksum_stops_advancing_a_chain() {
            // Raising any message digit must lower a checksum digit, which
            // would need a chain walked BACKWARDS.
            let d = digits(&[0u8; 32]);
            assert_eq!(&d[LEN1..], &[3, 12, 0]); // 960 = 0x3c0
            let d = digits(&[0xff; 32]);
            assert_eq!(&d[LEN1..], &[0, 0, 0]);
        }
    }
}
