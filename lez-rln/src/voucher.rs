//! Host client of the RLN membership VOUCHER program (spike): deploy, deposit,
//! redeem, refund, reads, and a session-by-session cycle replay of a redeem.
//!
//! See `voucher-layouts` for the protocol. Every transaction here is rooted at
//! the voucher actor (the voucher program at `voucher_seed(pubkey)`) and
//! declares every actor the program tree touches:
//!
//! - Deposit: voucher actor + its native balance (the escrow, credited), the
//!   giver's native balance (signer, debited).
//! - Redeem: voucher actor + escrow (debited by seed), the RLN config,
//!   membership (new, PDA evidence) and tree, the relayer's native balance
//!   (signer: debited the price, credited the reimbursement, pays the fee),
//!   the treasury's native balance (credited the price).
//! - Refund: voucher actor + escrow, the giver's native balance (credited).

use std::collections::{BTreeSet, HashMap};

use nssa::{AccountId, Actor, program::Program};
use nssa_core::{
    account::ActorState,
    native_token::NATIVE_TOKEN_PROGRAM_ID,
    program::{PdaSeed, ReceiveInput, Transition},
};
use voucher_layouts::{
    VoucherMessage, VoucherState, encode, redeem_digest, voucher_seed,
    wots::{SecretKey, Signature},
};
use wallet::{AccountIdentity, AccountMention, FeeParams};

use crate::rln::{
    ProgramIds,
    client::{
        Wallet, config_mention, membership_mention, pda_mention, quoted_fee_reserve,
        read_actor_state, tree_mention,
    },
    config_seed, membership_seed,
};

/// The voucher guest, as `voucher-methods`' local build leaves it (stripped).
pub const VOUCHER_BINARY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/voucher-methods/target/riscv-guest/lez_rln_voucher_methods/lez_rln_voucher_guest/riscv32im-risc0-zkvm-elf/release/rln_voucher.bin"
);

pub fn voucher_binary() -> String {
    std::env::var("LEZ_RLN_VOUCHER_BINARY").unwrap_or_else(|_| VOUCHER_BINARY.to_owned())
}

pub fn load_voucher_program() -> Program {
    let bytes = std::fs::read(voucher_binary()).expect("voucher .bin built (see README-voucher)");
    Program::new(bytes.into()).expect("voucher .bin parses")
}

/// A fresh one-time voucher key (seed and salt from the OS RNG).
pub fn new_voucher_key() -> SecretKey {
    use rand_core::RngCore as _;
    let mut key = SecretKey {
        seed: [0; 32],
        salt: [0; 16],
    };
    rand_core::OsRng.fill_bytes(&mut key.seed);
    rand_core::OsRng.fill_bytes(&mut key.salt);
    key
}

pub fn voucher_account(
    voucher_program: &AccountId,
    giver: &AccountId,
    pubkey: &[u8; 32],
) -> AccountId {
    AccountId::for_public_pda(
        voucher_program,
        &PdaSeed::new(voucher_seed(giver.value(), pubkey)),
    )
}

pub fn voucher_actor(voucher_program: &AccountId, giver: &AccountId, pubkey: &[u8; 32]) -> Actor {
    Actor::new(
        voucher_account(voucher_program, giver, pubkey),
        *voucher_program,
    )
}

pub async fn read_voucher(
    wallet: &Wallet,
    voucher_program: &AccountId,
    giver: &AccountId,
    pubkey: &[u8; 32],
) -> Option<VoucherState> {
    let bytes = read_actor_state(
        wallet,
        voucher_actor(voucher_program, giver, pubkey),
        "voucher",
    )
    .await;
    (!bytes.is_empty()).then(|| borsh::from_slice(&bytes).expect("voucher state decodes"))
}

/// The voucher actor (root) and the escrow (its native balance).
fn voucher_mentions(
    voucher_program: &AccountId,
    giver: &AccountId,
    pubkey: &[u8; 32],
) -> [AccountMention; 2] {
    let seed = voucher_seed(giver.value(), pubkey);
    [
        pda_mention(*voucher_program, seed, *voucher_program),
        pda_mention(*voucher_program, seed, NATIVE_TOKEN_PROGRAM_ID),
    ]
}

/// The terms a giver funds a voucher with.
#[derive(Clone, Copy, Debug)]
pub struct VoucherTerms {
    pub amount: u128,
    pub expiry_ms: u64,
    pub rln_program: AccountId,
    pub tree_id: [u8; 32],
    pub rate_limit: u64,
}

pub fn deposit_message(key: &SecretKey, giver: &AccountId, terms: &VoucherTerms) -> VoucherMessage {
    VoucherMessage::Deposit {
        voucher_pubkey: key.public_key(),
        giver: *giver.value(),
        amount: terms.amount,
        expiry_ms: terms.expiry_ms,
        rln_program: *terms.rln_program.value(),
        tree_id: terms.tree_id,
        rate_limit: terms.rate_limit,
    }
}

/// What the CLAIMER does offline with the voucher secret: authorize one
/// relayer to register one commitment. No chain access, no funds.
/// ONE signature per voucher key (it is a one-time signature).
pub fn sign_redeem(
    voucher_program: &AccountId,
    key: &SecretKey,
    giver: &AccountId,
    terms: &VoucherTerms,
    id_commitment: &[u8; 32],
    relayer: &AccountId,
) -> Signature {
    let digest = redeem_digest(
        voucher_program.value(),
        &key.public_key(),
        giver.value(),
        terms.rln_program.value(),
        &terms.tree_id,
        terms.rate_limit,
        id_commitment,
        relayer.value(),
    );
    key.sign(&digest)
}

/// Deposit: the giver signs and pays the fee; the wallet simulates first, so
/// a deposit that would revert is refused for free.
pub async fn send_deposit(
    wallet: &Wallet,
    voucher_program: &AccountId,
    key: &SecretKey,
    giver: &AccountId,
    terms: &VoucherTerms,
) -> Result<common::HashType, wallet::ExecutionFailureKind> {
    let accounts = deposit_accounts(voucher_program, &key.public_key(), giver);
    let message =
        Program::serialize_message(deposit_message(key, giver, terms)).expect("message serializes");
    wallet
        .send_pub_tx_paid_by(accounts, 0, message, Some(*giver))
        .await
}

pub fn deposit_accounts(
    voucher_program: &AccountId,
    pubkey: &[u8; 32],
    giver: &AccountId,
) -> Vec<AccountMention> {
    let [voucher, escrow] = voucher_mentions(voucher_program, giver, pubkey);
    vec![voucher, escrow, AccountIdentity::Public(*giver).balance()]
}

/// The accounts a redeem declares. The voucher state names the registry.
#[allow(clippy::too_many_arguments)]
pub fn redeem_accounts(
    voucher_program: &AccountId,
    rln: &ProgramIds,
    giver: &AccountId,
    pubkey: &[u8; 32],
    tree_id: &[u8; 32],
    id_commitment: &[u8; 32],
    relayer: &AccountId,
    treasury: &AccountId,
) -> Vec<AccountMention> {
    let [voucher, escrow] = voucher_mentions(voucher_program, giver, pubkey);
    vec![
        voucher,
        escrow,
        config_mention(rln, tree_id),
        membership_mention(rln, tree_id, id_commitment),
        tree_mention(rln, tree_id),
        AccountIdentity::Public(*relayer).balance(),
        AccountIdentity::PublicNoSign(*treasury).balance(),
    ]
}

/// How a send is metered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Send {
    /// Simulate first (the wallet refuses a reverting tx for free).
    Simulated,
    /// Declare the gas ceiling and a quoted fee cap: no simulation, so a
    /// reverting tx is SUBMITTED and its fate is read from the block.
    Unsimulated,
    /// Simulate only; returns the measured cycles in the error report.
    DryRun,
}

/// Submit `message` rooted at `accounts[0]`, paid by `payer`.
pub async fn send(
    wallet: &mut Wallet,
    accounts: Vec<AccountMention>,
    message: &VoucherMessage,
    payer: &AccountId,
    mode: Send,
) -> Result<common::HashType, wallet::ExecutionFailureKind> {
    let data = Program::serialize_message(message.clone()).expect("message serializes");
    match mode {
        Send::Simulated => {}
        Send::Unsimulated => {
            let (reserve, _) = quoted_fee_reserve(wallet, "voucher").await;
            wallet.set_fee_params(FeeParams {
                gas_limit: Some(10_000_000),
                max_fee: Some(reserve),
                ..FeeParams::default()
            });
        }
        Send::DryRun => wallet.set_dry_run(true),
    }
    let sent = wallet
        .send_pub_tx_paid_by(accounts, 0, data, Some(*payer))
        .await;
    wallet.set_fee_params(FeeParams::default());
    wallet.set_dry_run(false);
    sent
}

pub fn redeem_message(
    pubkey: [u8; 32],
    giver: &AccountId,
    id_commitment: [u8; 32],
    relayer: &AccountId,
    now_ms: u64,
    signature: Signature,
) -> VoucherMessage {
    VoucherMessage::Redeem {
        voucher_pubkey: pubkey,
        giver: *giver.value(),
        id_commitment,
        relayer: *relayer.value(),
        now_ms,
        signature,
    }
}

pub fn refund_accounts(
    voucher_program: &AccountId,
    pubkey: &[u8; 32],
    giver: &AccountId,
) -> Vec<AccountMention> {
    let [voucher, escrow] = voucher_mentions(voucher_program, giver, pubkey);
    vec![
        voucher,
        escrow,
        AccountIdentity::PublicNoSign(*giver).balance(),
    ]
}

// ─── cycle replay ───────────────────────────────────────────────────────

/// One zkVM session delivering `input` to `program` (r0vm executor, as lee).
fn session(program: &Program, input: &ReceiveInput) -> (u64, Transition) {
    use risc0_zkvm::{ExecutorEnv, default_executor};
    let mut builder = ExecutorEnv::builder();
    builder.session_limit(Some(1 << 25));
    Program::write_receive_input(input, &mut builder).expect("frame receive input");
    let env = builder.build().expect("executor env");
    let info = default_executor()
        .execute(env, program.elf())
        .expect("guest trapped");
    let payload = nssa_core::from_frame(&info.journal.bytes).expect("framed journal");
    (
        info.cycles(),
        borsh::from_slice(payload).expect("journal decodes as Transition"),
    )
}

/// Replay a Redeem session by session against the chain's CURRENT states, as
/// lee would deliver it (grants from the root's signers, then attached grants
/// plus seed grants), skipping the native program (protocol Rust, no
/// session). Returns `(label, cycles)` per session.
#[allow(clippy::too_many_arguments)]
pub async fn replay_redeem(
    wallet: &Wallet,
    voucher_program: (&AccountId, &Program),
    rln: &ProgramIds,
    rln_programs: (&Program, &Program),
    giver: &AccountId,
    pubkey: &[u8; 32],
    tree_id: &[u8; 32],
    id_commitment: &[u8; 32],
    relayer: &AccountId,
    message: &VoucherMessage,
) -> Vec<(String, u64)> {
    let mut programs: HashMap<AccountId, (&str, &Program)> = HashMap::new();
    programs.insert(*voucher_program.0, ("voucher", voucher_program.1));
    programs.insert(rln.registration, ("registration", rln_programs.0));
    programs.insert(rln.merkle, ("merkle", rln_programs.1));

    let config = Actor::new(
        AccountId::for_public_pda(&rln.registration, &PdaSeed::new(config_seed(tree_id))),
        rln.registration,
    );
    let membership = Actor::new(
        AccountId::for_public_pda(
            &rln.registration,
            &PdaSeed::new(membership_seed(tree_id, id_commitment)),
        ),
        rln.registration,
    );
    let tree = crate::merkle_tree::tree_actor(rln, tree_id);
    let root = voucher_actor(voucher_program.0, giver, pubkey);
    let mut states = HashMap::new();
    for actor in [root, config, membership, tree] {
        states.insert(
            actor,
            ActorState::from(read_actor_state(wallet, actor, "replay").await),
        );
    }

    let mut log = Vec::new();
    // (to, from, grants, message)
    let mut stack = vec![(
        root,
        None,
        BTreeSet::from([Actor::native_balance(*relayer)]),
        encode(message),
    )];
    while let Some((to, from, grants, msg)) = stack.pop() {
        if to.program_account_id == NATIVE_TOKEN_PROGRAM_ID {
            continue;
        }
        let (name, program) = programs[&to.program_account_id];
        let input = ReceiveInput {
            receiver: to,
            from,
            grants,
            pre_state: states.get(&to).cloned().unwrap_or_default(),
            message: msg,
        };
        let (cycles, transition) = session(program, &input);
        log.push((name.to_owned(), cycles));
        if let Some(post) = transition.response.post_state {
            states.insert(to, post);
        }
        // LIFO: push in reverse so emission order runs first.
        for next in transition.response.sync_messages.into_iter().rev() {
            let mut grants = next.grants;
            if next.pda_seeds.iter().any(|seed| {
                AccountId::for_public_pda(&to.program_account_id, seed) == next.to.account_id
            }) {
                grants.insert(next.to);
            }
            stack.push((next.to, Some(to), grants, next.message));
        }
    }
    log
}
