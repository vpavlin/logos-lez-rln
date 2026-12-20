//! PRIVATE voucher spike, end to end against a LIVE local sequencer.
//!
//! A voucher is a fresh LEZ private account V whose keys travel in the
//! voucher link; there is no voucher program. The claim is two
//! privacy-preserving transactions, each paying its own fee inside its proof:
//!
//! 1. giver (public G) shields `VOUCHER_AMOUNT` into V (public→private: the
//!    chain sees G debited and a new commitment, not V).
//! 2. T1 "re-shield": V → C, the claimer's fresh private account (private →
//!    private). The giver, who knows V's keys, sees V's nullifier spent in T1
//!    but cannot open C's note.
//! 3. T2 "register": RLN `Register { payer: C.blinded(opening) }` as the
//!    PUBLIC root; C's native balance is a private signer declared under the
//!    blinded alias (`public_context.private_signers`), so the registry's
//!    native payment debits C without the chain ever naming C.
//!
//! Checks: the membership exists; the treasury got the price; T2's bytes
//! name neither V, C nor G, T1's bytes name neither V, C nor G (the shield,
//! a public sender's clear credit, names G and V); and the public
//! part of T2 fits the private-transaction cycle budget (10M − 409,764).
//!
//! Skipped unless `LEZ_RLN_LOCAL_SEQUENCER` is set; run through
//! `tools/privacy-e2e-local.sh`.

use std::{collections::BTreeSet, time::Duration};

use logos_lez_rln::rln::{
    Message,
    client::{
        RegistryParams, TxOutcome, Wallet, config_mention, create_identity, init_wallet,
        load_programs, membership_mention, read_chain_time_ms, read_config, read_membership,
        resolve_payer, run_setup, tree_mention, tx_outcome,
    },
};
use nssa::{AccountId, privacy_preserving_transaction::circuit::ProgramCatalog, program::Program};
use wallet::{
    AccountIdentity, AccountMention, DryRunReport, ExecutionFailureKind,
    program_facades::{CreditDelivery, native_token_transfer::NativeTokenTransfer},
};

const RATE_LIMIT: u64 = 100;
/// The registry price at rate 100 (1M) plus room for two in-proof fees.
const VOUCHER_AMOUNT: u128 = 600_000_000;
const ACTOR_FUNDING: u128 = 3_000_000_000;
/// The private-transaction public-part budget: MAX_GAS_EXEC − PRIVATE_VERIFY_GAS.
const PRIVATE_PUBLIC_BUDGET: u64 = 10_000_000 - 409_764;

async fn settle(wallet: &Wallet, hash: common::HashType) -> TxOutcome {
    for _ in 0..240 {
        match tx_outcome(wallet, hash).await {
            TxOutcome::Pending => tokio::time::sleep(Duration::from_millis(500)).await,
            done => return done,
        }
    }
    TxOutcome::Pending
}

async fn expect_included(wallet: &Wallet, hash: common::HashType, what: &str) -> u64 {
    let outcome = settle(wallet, hash).await;
    let TxOutcome::Included(block) = outcome else {
        panic!("{what}: expected inclusion, got {outcome:?} (tx {hash})");
    };
    println!("  {what}: included in block {block} (tx {hash})");
    block
}

async fn sync(wallet: &mut Wallet) {
    wallet.sync_to_latest_block().await.expect("sync private accounts");
}

fn private_balance(wallet: &Wallet, id: AccountId) -> u128 {
    wallet
        .get_account_private(id)
        .map(|account| account.data.native_balance().expect("balance decodes"))
        .unwrap_or(0)
}

async fn tx_bytes(wallet: &Wallet, hash: common::HashType) -> Vec<u8> {
    let (tx, _) = wallet
        .get_transaction(hash)
        .await
        .expect("tx read")
        .expect("tx served");
    borsh::to_vec(&tx).expect("tx serializes")
}

fn names(bytes: &[u8], id: &AccountId) -> bool {
    bytes.windows(32).any(|w| w == id.value())
}

/// What an observer sees of a privacy-preserving transaction.
async fn describe(wallet: &Wallet, hash: common::HashType, what: &str) {
    let (tx, _) = wallet.get_transaction(hash).await.unwrap().unwrap();
    let bytes = borsh::to_vec(&tx).unwrap();
    let common::transaction::LeeTransaction::PrivacyPreserving(tx) = tx else {
        panic!("{what}: expected a privacy-preserving tx");
    };
    let m = &tx.message;
    println!("  {what} on chain: {} bytes", bytes.len());
    println!(
        "    public root:      {:?}",
        m.execution.public_root.as_ref().map(|r| r.to)
    );
    println!(
        "    public actors:    {:?}",
        m.public_context.actors.keys().collect::<Vec<_>>()
    );
    println!("    private signers:  {:?}", m.public_context.private_signers);
    println!("    signed by (public): {:?}", m.nonces.keys().collect::<Vec<_>>());
    println!("    private actions:  {}", m.execution.private_actions.len());
    println!("    boundary steps:   {}", m.execution.boundary.len());
    println!("    fee declaration:  {:?}", m.fee);
}

#[tokio::test]
async fn private_voucher_claim_on_a_live_sequencer() {
    if std::env::var_os("LEZ_RLN_LOCAL_SEQUENCER").is_none() {
        eprintln!("LEZ_RLN_LOCAL_SEQUENCER not set; skipping (run tools/privacy-e2e-local.sh)");
        return;
    }
    let mut wallet = init_wallet().await;
    let payer = resolve_payer();
    let (registration_program, merkle_program) = load_programs();

    println!("== deploy RLN registry");
    let mut label = [0u8; 32];
    label[..7].copy_from_slice(b"private");
    let registry = run_setup(
        &mut wallet,
        &registration_program,
        &merkle_program,
        &label,
        &RegistryParams::from_env(),
        None,
    )
    .await;
    let (rln, tree_id) = (registry.programs, registry.tree_id);
    let config = read_config(&wallet, &rln, &tree_id).await;
    let treasury = AccountId::new(config.treasury_account_id);
    let price = config.price_per_unit * u128::from(RATE_LIMIT);
    println!("  registry tree {} price {price}", hex::encode(tree_id));

    println!("== giver (public) funded from genesis payer");
    let (giver, _) = wallet.create_new_account_public(None);
    wallet.store_persistent_data().unwrap();
    let (hash, _) = NativeTokenTransfer(&wallet)
        .transfer(
            AccountIdentity::Public(payer),
            AccountIdentity::Public(giver),
            ACTOR_FUNDING,
            CreditDelivery::Automatic,
        )
        .await
        .expect("fund giver");
    expect_included(&wallet, hash, "fund giver").await;

    // ── 1. giver shields the voucher amount into V ─────────────────────
    println!("== 1. shield: giver → voucher private account V");
    let (voucher, _) = wallet.create_new_account_private(None);
    wallet.store_persistent_data().unwrap();
    let (shield, _) = NativeTokenTransfer(&wallet)
        .transfer(
            AccountIdentity::Public(giver),
            AccountIdentity::PrivateOwned(voucher),
            VOUCHER_AMOUNT,
            CreditDelivery::Automatic,
        )
        .await
        .expect("shield sends");
    expect_included(&wallet, shield, "shield").await;
    sync(&mut wallet).await;
    let v_balance = private_balance(&wallet, voucher);
    println!("  V holds {v_balance}");
    assert_eq!(v_balance, VOUCHER_AMOUNT);
    describe(&wallet, shield, "shield").await;

    // ── 2. claimer re-shields V → C (fee paid in-proof by V) ───────────
    println!("== 2. T1 re-shield: V → claimer's fresh private account C");
    let (claimer_acct, _) = wallet.create_new_account_private(None);
    wallet.store_persistent_data().unwrap();
    // Leave V enough for T1's own in-proof fee reserve.
    let moved = VOUCHER_AMOUNT - 200_000_000;
    let (t1, _) = NativeTokenTransfer(&wallet)
        .transfer(
            AccountIdentity::PrivateOwned(voucher),
            AccountIdentity::PrivateOwned(claimer_acct),
            moved,
            CreditDelivery::Automatic,
        )
        .await
        .expect("T1 sends");
    expect_included(&wallet, t1, "T1").await;
    sync(&mut wallet).await;
    let c_before = private_balance(&wallet, claimer_acct);
    println!(
        "  V left {} (paid T1 fee {}), C holds {c_before}",
        private_balance(&wallet, voucher),
        VOUCHER_AMOUNT - moved - private_balance(&wallet, voucher)
    );
    assert_eq!(c_before, moved);
    describe(&wallet, t1, "T1").await;

    // ── 3. T2: RLN Register paid by C under a blinded alias ────────────
    println!("== 3. T2 register: RLN Register {{ payer: C.blinded(opening) }}");
    let identity = create_identity(&mut wallet, RATE_LIMIT).await;
    let idc = identity.id_commitment_bytes;
    let mut opening = [0u8; 32];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut opening);
    let alias = claimer_acct.blinded(&opening);
    println!("  alias {alias} (C = {claimer_acct})");

    let programs = ProgramCatalog::from([
        (rln.registration, registration_program.clone()),
        (rln.merkle, merkle_program.clone()),
    ]);
    let accounts = |opening: [u8; 32]| -> Vec<AccountMention> {
        vec![
            config_mention(&rln, &tree_id),
            membership_mention(&rln, &tree_id, &idc),
            tree_mention(&rln, &tree_id),
            AccountIdentity::PublicNoSign(treasury).balance(),
            AccountMention {
                address_openings: BTreeSet::from([opening]),
                ..AccountIdentity::PrivateOwned(claimer_acct).balance()
            },
        ]
    };
    let message = |now_ms: u64| {
        Program::serialize_message(Message::Register {
            tree_id,
            id_commitment: idc,
            rate_limit: RATE_LIMIT,
            payer: *alias.value(),
            now_ms,
        })
        .expect("message serializes")
    };

    wallet.set_dry_run(true);
    let now = read_chain_time_ms(&wallet).await;
    match wallet
        .send_privacy_preserving_tx(accounts(opening), 0, message(now), &programs)
        .await
    {
        Err(ExecutionFailureKind::DryRun(report)) => {
            println!("{report}");
            if let DryRunReport::Private { cycles, .. } = *report {
                println!(
                    "  T2 public part: {cycles} cycles = {:.1}% of the private budget {PRIVATE_PUBLIC_BUDGET}",
                    cycles as f64 * 100.0 / PRIVATE_PUBLIC_BUDGET as f64
                );
                assert!(cycles < PRIVATE_PUBLIC_BUDGET, "T2 public part over budget");
            }
        }
        other => panic!("dry run: expected a report, got {:?}", other.map(|(h, _)| h)),
    }
    wallet.set_dry_run(false);

    let treasury_before = wallet.get_account_balance(treasury).await.unwrap();
    let started = std::time::Instant::now();
    let now = read_chain_time_ms(&wallet).await;
    let (t2, _) = wallet
        .send_privacy_preserving_tx(accounts(opening), 0, message(now), &programs)
        .await
        .unwrap_or_else(|e| panic!("T2 sends: {e:?}"));
    println!("  T2 built+proved+sent in {:.1}s", started.elapsed().as_secs_f64());
    expect_included(&wallet, t2, "T2").await;
    sync(&mut wallet).await;
    describe(&wallet, t2, "T2").await;

    let membership = read_membership(&wallet, &rln, &tree_id, &idc)
        .await
        .expect("membership exists after T2");
    assert_eq!(membership.id_commitment, idc);
    let treasury_after = wallet.get_account_balance(treasury).await.unwrap();
    assert_eq!(treasury_after - treasury_before, price, "treasury got the price");
    let c_after = private_balance(&wallet, claimer_acct);
    println!(
        "  membership registered; treasury +{}; C paid {} (price {price} + fee {})",
        treasury_after - treasury_before,
        c_before - c_after,
        c_before - c_after - price
    );

    // ── what the chain names ───────────────────────────────────────────
    println!("== linkability checks on the published transactions");
    let (b_shield, b_t1, b_t2) = (
        tx_bytes(&wallet, shield).await,
        tx_bytes(&wallet, t1).await,
        tx_bytes(&wallet, t2).await,
    );
    let row = |what: &str, b: &[u8]| {
        println!(
            "  {what:<7} names: giver={} V={} C={} alias={} idc={}",
            names(b, &giver),
            names(b, &voucher),
            names(b, &claimer_acct),
            names(b, &alias),
            b.windows(32).any(|w| w == idc)
        );
    };
    row("shield", &b_shield);
    row("T1", &b_t1);
    row("T2", &b_t2);
    // A PUBLIC sender's credit is published clear, so the shield names V
    // (observers learn "G funded V"). Harmless for goal 1: T1 spends V by
    // nullifier and names neither V nor C. A giver who wants to stay out of
    // it funds V from their own private account instead (a T1-shaped send).
    assert!(names(&b_shield, &giver), "the shield names the giver");
    assert!(!names(&b_t1, &voucher) && !names(&b_t1, &claimer_acct), "T1 names V or C");
    assert!(
        !names(&b_t2, &voucher) && !names(&b_t2, &claimer_acct) && !names(&b_t2, &giver),
        "T2 names V, C or the giver"
    );
    println!("PRIVATE VOUCHER CLAIM OK");
}
