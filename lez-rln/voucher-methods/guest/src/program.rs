//! The RLN membership voucher program: one handler, run once per delivery to
//! a voucher actor (this program's PDA at `voucher_seed(voucher_pubkey)`).
//!
//! Every message is an ENTRY message sent by the transaction; the program
//! sends, never receives, internal messages. Its outgoing messages are:
//!
//! - native `Transfer` from the GIVER's balance (Deposit), carrying the grant
//!   the root call holds because the giver signed;
//! - RLN `Register` to the registry's config actor (Redeem), carrying the
//!   RELAYER's native grant (the relayer signed), which the registration
//!   program passes to its own native payment (`payer_grant`);
//! - native `Transfer` from the voucher PDA's own balance, the ESCROW
//!   (Redeem, Refund), authorized by the PDA seed: the native actor of
//!   `for_public_pda(this program, seed)` holds the grant over itself when
//!   this program sends it the seed.
//!
//! Sync messages run in emission order, each subtree to completion; any
//! failure anywhere reverts the whole transaction, so "spent" and
//! "registered" and "reimbursed" land together or not at all.

use ed25519_dalek::{Signature, VerifyingKey};
use lee_core::{
    account::{AccountId, Actor},
    native_token,
    program::{PdaSeed, ReceiveInput, Response, SyncMessage},
};
use rln_layouts::{CLOCK_CLAIM_TOLERANCE_MS, Message as RlnMessage, config_seed};
use voucher_layouts::{
    VoucherMessage, VoucherState, VoucherStatus, deposit_digest, encode,
    exit::{
        EXIT_VOUCHER_EXPIRED, EXIT_VOUCHER_MISSING, EXIT_VOUCHER_NOT_ACTIVE,
        EXIT_VOUCHER_NOT_EXPIRED,
    },
    redeem_digest, voucher_seed,
};

use crate::ensure;

fn pda(program: &AccountId, seed: [u8; 32]) -> AccountId {
    AccountId::for_public_pda(program, &PdaSeed::new(seed))
}

/// The message reached this program's PDA of the voucher it names.
fn require_receiver(input: &ReceiveInput, seed: [u8; 32]) {
    assert!(
        input.receiver.account_id == pda(&input.receiver.program_account_id, seed),
        "voucher message delivered to the wrong actor"
    );
}

/// Verify an ed25519 signature by the voucher key over a 32-byte digest.
/// `verify_strict` refuses small-order keys and non-canonical encodings.
pub fn verify_voucher_signature(pubkey: &[u8; 32], digest: &[u8; 32], signature: &[u8; 64]) {
    let key = VerifyingKey::from_bytes(pubkey).expect("voucher pubkey is not a valid ed25519 key");
    let sig = Signature::from_bytes(signature);
    assert!(
        key.verify_strict(digest, &sig).is_ok(),
        "invalid voucher signature"
    );
}

/// The grant over `account`'s native balance, if this delivery holds it.
/// Attached only when held: an unheld attach fails the transaction as this
/// program's fault (`UnheldGrant`), a missing one is refused by the native
/// program as `UnauthorizedSender`.
fn native_grant(input: &ReceiveInput, account: [u8; 32]) -> Option<Actor> {
    input
        .grants
        .get(&Actor::native_balance(AccountId::new(account)))
        .copied()
}

/// Pin the transaction to blocks with timestamp in
/// `[now_ms, now_ms + CLOCK_CLAIM_TOLERANCE_MS)`, as the RLN program does.
fn time_window(response: Response, now_ms: u64) -> Response {
    let end = now_ms
        .checked_add(CLOCK_CLAIM_TOLERANCE_MS)
        .expect("now_ms plus the tolerance overflows u64");
    response
        .try_timestamp_window((Some(now_ms), Some(end)))
        .expect("the window is non-empty")
}

fn decode_state(input: &ReceiveInput) -> VoucherState {
    ensure!(
        !input.pre_state.is_empty(),
        EXIT_VOUCHER_MISSING,
        "no voucher at this key"
    );
    borsh::from_slice(&input.pre_state).expect("decode VoucherState")
}

pub fn handle_message(input: &ReceiveInput, msg: VoucherMessage) -> Response {
    let program = input.receiver.program_account_id;
    match msg {
        VoucherMessage::Deposit {
            voucher_pubkey,
            giver,
            amount,
            expiry_ms,
            rln_program,
            tree_id,
            rate_limit,
            deposit_signature,
        } => {
            let seed = voucher_seed(&voucher_pubkey);
            require_receiver(input, seed);
            assert!(input.from.is_none(), "Deposit is an entry message");
            assert!(
                input.pre_state.is_empty(),
                "AccountAlreadyInitialized: voucher already exists"
            );
            assert!(amount > 0, "a voucher must hold something");
            verify_voucher_signature(
                &voucher_pubkey,
                &deposit_digest(
                    program.value(),
                    &voucher_pubkey,
                    &giver,
                    amount,
                    expiry_ms,
                    &rln_program,
                    &tree_id,
                    rate_limit,
                ),
                &deposit_signature,
            );
            let state = VoucherState {
                voucher_pubkey,
                giver,
                amount,
                expiry_ms,
                rln_program,
                tree_id,
                rate_limit,
                status: VoucherStatus::Active,
            };
            Response::set_state(encode(&state)).send(
                SyncMessage::new(
                    Actor::native_balance(AccountId::new(giver)),
                    &native_token::Message::Transfer {
                        to: input.receiver.account_id,
                        amount,
                    },
                )
                .with_grants(native_grant(input, giver)),
            )
        }
        VoucherMessage::Redeem {
            voucher_pubkey,
            id_commitment,
            relayer,
            now_ms,
            signature,
        } => {
            let seed = voucher_seed(&voucher_pubkey);
            require_receiver(input, seed);
            assert!(input.from.is_none(), "Redeem is an entry message");
            let mut state = decode_state(input);
            ensure!(
                state.status == VoucherStatus::Active,
                EXIT_VOUCHER_NOT_ACTIVE,
                "voucher already redeemed or refunded"
            );
            ensure!(
                now_ms < state.expiry_ms,
                EXIT_VOUCHER_EXPIRED,
                "voucher expired"
            );
            verify_voucher_signature(
                &voucher_pubkey,
                &redeem_digest(
                    program.value(),
                    &voucher_pubkey,
                    &state.rln_program,
                    &state.tree_id,
                    state.rate_limit,
                    &id_commitment,
                    &relayer,
                ),
                &signature,
            );
            state.status = VoucherStatus::Redeemed {
                id_commitment,
                relayer,
            };
            let rln_program = AccountId::new(state.rln_program);
            let config = Actor::new(pda(&rln_program, config_seed(&state.tree_id)), rln_program);
            time_window(Response::set_state(encode(&state)), now_ms)
                // The registry charges its price from the relayer, whose grant
                // the root call holds because the relayer signed.
                .send(
                    SyncMessage::new(
                        config,
                        &RlnMessage::Register {
                            tree_id: state.tree_id,
                            id_commitment,
                            rate_limit: state.rate_limit,
                            payer: relayer,
                            now_ms,
                        },
                    )
                    .with_grants(native_grant(input, relayer)),
                )
                // Reimburse the relayer from the escrow.
                .send(native_token::custody_transfer(
                    input.receiver.account_id,
                    PdaSeed::new(seed),
                    AccountId::new(relayer),
                    state.amount,
                ))
        }
        VoucherMessage::Refund {
            voucher_pubkey,
            now_ms,
        } => {
            let seed = voucher_seed(&voucher_pubkey);
            require_receiver(input, seed);
            assert!(input.from.is_none(), "Refund is an entry message");
            let mut state = decode_state(input);
            ensure!(
                state.status == VoucherStatus::Active,
                EXIT_VOUCHER_NOT_ACTIVE,
                "voucher already redeemed or refunded"
            );
            ensure!(
                now_ms >= state.expiry_ms,
                EXIT_VOUCHER_NOT_EXPIRED,
                "voucher has not expired yet"
            );
            state.status = VoucherStatus::Refunded;
            let giver = AccountId::new(state.giver);
            let amount = state.amount;
            time_window(Response::set_state(encode(&state)), now_ms).send(
                native_token::custody_transfer(
                    input.receiver.account_id,
                    PdaSeed::new(seed),
                    giver,
                    amount,
                ),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use ed25519_dalek::{Signer, SigningKey};
    use lee_core::{account::ActorState, native_token::NATIVE_TOKEN_PROGRAM_ID};

    use super::*;

    const PROGRAM: [u8; 32] = [0x55; 32];
    const RLN: [u8; 32] = [0x66; 32];
    const TREE: [u8; 32] = [0x11; 32];
    const GIVER: [u8; 32] = [0x44; 32];
    const RELAYER: [u8; 32] = [0x77; 32];
    const OTHER: [u8; 32] = [0x78; 32];
    const AMOUNT: u128 = 500_000_000;
    const EXPIRY: u64 = 2_000_000;
    const NOW: u64 = 1_000_000;
    const RATE: u64 = 100;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn pubkey() -> [u8; 32] {
        key().verifying_key().to_bytes()
    }

    fn commitment() -> [u8; 32] {
        let mut c = [0u8; 32];
        c[0] = 42;
        c
    }

    fn program() -> AccountId {
        AccountId::new(PROGRAM)
    }

    fn voucher_actor() -> Actor {
        Actor::new(pda(&program(), voucher_seed(&pubkey())), program())
    }

    fn state(status: VoucherStatus) -> VoucherState {
        VoucherState {
            voucher_pubkey: pubkey(),
            giver: GIVER,
            amount: AMOUNT,
            expiry_ms: EXPIRY,
            rln_program: RLN,
            tree_id: TREE,
            rate_limit: RATE,
            status,
        }
    }

    fn input(pre: Option<&VoucherState>, grants: &[[u8; 32]]) -> ReceiveInput {
        ReceiveInput {
            receiver: voucher_actor(),
            from: None,
            grants: grants
                .iter()
                .map(|a| Actor::native_balance(AccountId::new(*a)))
                .collect::<BTreeSet<_>>(),
            pre_state: pre.map_or_else(ActorState::empty, |s| ActorState::from(encode(s))),
            message: Vec::new(),
        }
    }

    fn deposit_msg() -> VoucherMessage {
        let digest = deposit_digest(&PROGRAM, &pubkey(), &GIVER, AMOUNT, EXPIRY, &RLN, &TREE, RATE);
        VoucherMessage::Deposit {
            voucher_pubkey: pubkey(),
            giver: GIVER,
            amount: AMOUNT,
            expiry_ms: EXPIRY,
            rln_program: RLN,
            tree_id: TREE,
            rate_limit: RATE,
            deposit_signature: key().sign(&digest).to_bytes(),
        }
    }

    fn redeem_sig(id_commitment: &[u8; 32], relayer: &[u8; 32]) -> [u8; 64] {
        let digest = redeem_digest(&PROGRAM, &pubkey(), &RLN, &TREE, RATE, id_commitment, relayer);
        key().sign(&digest).to_bytes()
    }

    fn redeem_msg(id_commitment: [u8; 32], relayer: [u8; 32], sig: [u8; 64]) -> VoucherMessage {
        VoucherMessage::Redeem {
            voucher_pubkey: pubkey(),
            id_commitment,
            relayer,
            now_ms: NOW,
            signature: sig,
        }
    }

    fn decode(resp: &Response) -> VoucherState {
        borsh::from_slice(resp.post_state.as_ref().expect("state written")).unwrap()
    }

    fn transfer_of(msg: &SyncMessage) -> native_token::Message {
        borsh::from_slice(&msg.message).unwrap()
    }

    #[test]
    fn deposit_writes_state_and_debits_the_giver_with_its_grant() {
        let resp = handle_message(&input(None, &[GIVER, RELAYER]), deposit_msg());
        assert_eq!(decode(&resp), state(VoucherStatus::Active));
        assert_eq!(resp.sync_messages.len(), 1);
        let pay = &resp.sync_messages[0];
        assert_eq!(pay.to, Actor::native_balance(AccountId::new(GIVER)));
        assert_eq!(
            pay.grants,
            BTreeSet::from([Actor::native_balance(AccountId::new(GIVER))]),
            "only the giver's grant travels"
        );
        assert_eq!(
            transfer_of(pay),
            native_token::Message::Transfer {
                to: voucher_actor().account_id,
                amount: AMOUNT
            }
        );
    }

    #[test]
    fn deposit_without_giver_signature_attaches_no_grant() {
        let resp = handle_message(&input(None, &[]), deposit_msg());
        assert!(resp.sync_messages[0].grants.is_empty());
    }

    #[test]
    #[should_panic(expected = "AccountAlreadyInitialized")]
    fn deposit_is_one_shot() {
        let _ = handle_message(
            &input(Some(&state(VoucherStatus::Active)), &[GIVER]),
            deposit_msg(),
        );
    }

    #[test]
    #[should_panic(expected = "invalid voucher signature")]
    fn deposit_terms_are_bound_by_the_voucher_key() {
        let VoucherMessage::Deposit {
            voucher_pubkey,
            giver,
            expiry_ms,
            rln_program,
            tree_id,
            rate_limit,
            deposit_signature,
            ..
        } = deposit_msg()
        else {
            unreachable!()
        };
        let _ = handle_message(
            &input(None, &[GIVER]),
            VoucherMessage::Deposit {
                voucher_pubkey,
                giver,
                amount: 1, // squatter changes the terms
                expiry_ms,
                rln_program,
                tree_id,
                rate_limit,
                deposit_signature,
            },
        );
    }

    #[test]
    fn redeem_registers_with_relayer_grant_and_reimburses_from_escrow() {
        let resp = handle_message(
            &input(Some(&state(VoucherStatus::Active)), &[RELAYER, OTHER]),
            redeem_msg(commitment(), RELAYER, redeem_sig(&commitment(), &RELAYER)),
        );
        assert_eq!(
            decode(&resp).status,
            VoucherStatus::Redeemed {
                id_commitment: commitment(),
                relayer: RELAYER
            }
        );
        assert_eq!(resp.sync_messages.len(), 2);

        let register = &resp.sync_messages[0];
        let rln = AccountId::new(RLN);
        assert_eq!(
            register.to,
            Actor::new(pda(&rln, config_seed(&TREE)), rln)
        );
        assert_eq!(
            register.grants,
            BTreeSet::from([Actor::native_balance(AccountId::new(RELAYER))])
        );
        assert_eq!(
            borsh::from_slice::<RlnMessage>(&register.message).unwrap(),
            RlnMessage::Register {
                tree_id: TREE,
                id_commitment: commitment(),
                rate_limit: RATE,
                payer: RELAYER,
                now_ms: NOW,
            }
        );

        let reimburse = &resp.sync_messages[1];
        let escrow = voucher_actor().account_id;
        assert_eq!(reimburse.to, Actor::new(escrow, NATIVE_TOKEN_PROGRAM_ID));
        assert_eq!(
            reimburse.pda_seeds,
            BTreeSet::from([PdaSeed::new(voucher_seed(&pubkey()))])
        );
        assert_eq!(
            AccountId::for_public_pda(&program(), reimburse.pda_seeds.first().unwrap()),
            escrow,
            "the seed authorizes this program's escrow"
        );
        assert!(reimburse.grants.is_empty());
        assert_eq!(
            transfer_of(reimburse),
            native_token::Message::Transfer {
                to: AccountId::new(RELAYER),
                amount: AMOUNT
            }
        );
        assert!(
            resp.validity.timestamps.is_valid_for(NOW)
                && !resp.validity.timestamps.is_valid_for(NOW - 1),
            "pinned to the claimed time"
        );
    }

    #[test]
    #[should_panic(expected = "invalid voucher signature")]
    fn redeem_for_another_commitment_is_refused() {
        let mut other = commitment();
        other[1] = 1;
        let _ = handle_message(
            &input(Some(&state(VoucherStatus::Active)), &[RELAYER]),
            redeem_msg(other, RELAYER, redeem_sig(&commitment(), &RELAYER)),
        );
    }

    #[test]
    #[should_panic(expected = "invalid voucher signature")]
    fn redeem_for_another_relayer_is_refused() {
        let _ = handle_message(
            &input(Some(&state(VoucherStatus::Active)), &[OTHER]),
            redeem_msg(commitment(), OTHER, redeem_sig(&commitment(), &RELAYER)),
        );
    }

    #[test]
    #[should_panic(expected = "exit 40")]
    fn redeem_twice_is_refused() {
        let _ = handle_message(
            &input(
                Some(&state(VoucherStatus::Redeemed {
                    id_commitment: commitment(),
                    relayer: RELAYER,
                })),
                &[RELAYER],
            ),
            redeem_msg(commitment(), RELAYER, redeem_sig(&commitment(), &RELAYER)),
        );
    }

    #[test]
    #[should_panic(expected = "exit 41")]
    fn redeem_after_expiry_is_refused() {
        let _ = handle_message(
            &input(Some(&state(VoucherStatus::Active)), &[RELAYER]),
            VoucherMessage::Redeem {
                voucher_pubkey: pubkey(),
                id_commitment: commitment(),
                relayer: RELAYER,
                now_ms: EXPIRY,
                signature: redeem_sig(&commitment(), &RELAYER),
            },
        );
    }

    #[test]
    #[should_panic(expected = "exit 43")]
    fn redeem_of_unknown_voucher_is_refused() {
        let _ = handle_message(
            &input(None, &[RELAYER]),
            redeem_msg(commitment(), RELAYER, redeem_sig(&commitment(), &RELAYER)),
        );
    }

    #[test]
    #[should_panic(expected = "exit 42")]
    fn refund_before_expiry_is_refused() {
        let _ = handle_message(
            &input(Some(&state(VoucherStatus::Active)), &[]),
            VoucherMessage::Refund {
                voucher_pubkey: pubkey(),
                now_ms: EXPIRY - 1,
            },
        );
    }

    #[test]
    fn refund_after_expiry_returns_the_escrow_to_the_giver() {
        let resp = handle_message(
            &input(Some(&state(VoucherStatus::Active)), &[]),
            VoucherMessage::Refund {
                voucher_pubkey: pubkey(),
                now_ms: EXPIRY,
            },
        );
        assert_eq!(decode(&resp).status, VoucherStatus::Refunded);
        assert_eq!(resp.sync_messages.len(), 1);
        assert_eq!(
            transfer_of(&resp.sync_messages[0]),
            native_token::Message::Transfer {
                to: AccountId::new(GIVER),
                amount: AMOUNT
            }
        );
    }

    #[test]
    #[should_panic(expected = "exit 40")]
    fn refund_after_redeem_is_refused() {
        let _ = handle_message(
            &input(
                Some(&state(VoucherStatus::Redeemed {
                    id_commitment: commitment(),
                    relayer: RELAYER,
                })),
                &[],
            ),
            VoucherMessage::Refund {
                voucher_pubkey: pubkey(),
                now_ms: EXPIRY,
            },
        );
    }

    #[test]
    #[should_panic(expected = "wrong actor")]
    fn a_message_for_another_voucher_is_refused() {
        let other = SigningKey::from_bytes(&[8u8; 32]).verifying_key().to_bytes();
        let _ = handle_message(
            &input(Some(&state(VoucherStatus::Active)), &[]),
            VoucherMessage::Refund {
                voucher_pubkey: other,
                now_ms: EXPIRY,
            },
        );
    }
}
