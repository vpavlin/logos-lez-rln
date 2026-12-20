//! The RLN membership VOUCHER end to end against a LIVE local sequencer.
//!
//! Deploy RLN + voucher → initialize a registry → the giver deposits → a
//! funded relayer redeems for a fresh id_commitment of a claimer whose
//! account holds nothing → the membership exists, the relayer is reimbursed
//! from the escrow in the same transaction → a second redeem, a tampered
//! commitment and a tampered relayer are refused on chain → refund before
//! expiry refused, after expiry works.
//!
//! Skipped unless `LEZ_RLN_LOCAL_SEQUENCER` is set; run through
//! `tools/voucher-e2e-local.sh` (boots `dev.sh` with a genesis-funded payer).

use std::time::Duration;

use logos_lez_rln::{
    merkle_tree::{fetch_tree_state, find_leaf_index},
    rln::client::{
        RegistryParams, TxOutcome, Wallet, await_outcome, create_identity, init_wallet,
        load_programs, read_chain_time_ms, read_config, read_membership, resolve_payer, run_setup,
        tx_outcome,
    },
    voucher::{
        Send, VoucherTerms, deposit_accounts, deposit_message, load_voucher_program,
        new_voucher_key, read_voucher, redeem_accounts, redeem_message, refund_accounts,
        replay_redeem, send, send_deposit, sign_redeem, voucher_account, voucher_binary,
    },
};
use nssa::AccountId;
use voucher_layouts::{VoucherMessage, VoucherStatus};
use wallet::{
    AccountIdentity, ExecutionFailureKind,
    program_facades::{CreditDelivery, native_token_transfer::NativeTokenTransfer},
};

const RATE_LIMIT: u64 = 100;
/// What a voucher holds: the registry price (1M at rate 100) plus a fee
/// allowance for the relayer.
const VOUCHER_AMOUNT: u128 = 400_000_000;
const ACTOR_FUNDING: u128 = 3_000_000_000;

async fn balance(wallet: &Wallet, id: &AccountId) -> u128 {
    wallet.get_account_balance(*id).await.expect("balance read")
}

/// Wait for `hash` to land in a block; its outcome.
async fn settle(wallet: &Wallet, hash: common::HashType) -> TxOutcome {
    for _ in 0..240 {
        match tx_outcome(wallet, hash).await {
            TxOutcome::Pending => tokio::time::sleep(Duration::from_millis(500)).await,
            done => return done,
        }
    }
    TxOutcome::Pending
}

async fn expect_included(wallet: &Wallet, hash: common::HashType, what: &str) {
    let outcome = settle(wallet, hash).await;
    assert!(
        matches!(outcome, TxOutcome::Included(_)),
        "{what}: expected inclusion, got {outcome:?} (tx {hash})"
    );
    println!("  {what}: included ({outcome:?}, tx {hash})");
}

async fn expect_reverted(wallet: &Wallet, hash: common::HashType, what: &str) {
    let outcome = settle(wallet, hash).await;
    assert!(
        matches!(outcome, TxOutcome::Reverted(_)),
        "{what}: expected an on-chain revert, got {outcome:?} (tx {hash})"
    );
    println!("  {what}: REVERTED on chain as expected ({outcome:?}, tx {hash})");
}

/// A new wallet account funded by the genesis payer.
async fn funded_account(
    wallet: &mut Wallet,
    payer: AccountId,
    amount: u128,
    what: &str,
) -> AccountId {
    let (id, _) = wallet.create_new_account_public(None);
    wallet.store_persistent_data().expect("store wallet");
    let (hash, _) = NativeTokenTransfer(&*wallet)
        .transfer(
            AccountIdentity::Public(payer),
            AccountIdentity::Public(id),
            amount,
            CreditDelivery::Automatic,
        )
        .await
        .unwrap_or_else(|e| panic!("funding {what}: {e:?}"));
    await_outcome(wallet, hash, async || {
        (balance(wallet, &id).await == amount).then_some(())
    })
    .await
    .unwrap_or_else(|o| panic!("funding {what}: {o:?}"));
    println!("  {what}: {id} funded with {amount}");
    id
}

async fn wait_for_clock(wallet: &Wallet, threshold_ms: u64) -> u64 {
    for _ in 0..600 {
        let now = read_chain_time_ms(wallet).await;
        if now >= threshold_ms {
            return now;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    panic!("chain time never reached {threshold_ms}");
}

#[tokio::test]
async fn voucher_lifecycle_on_a_live_sequencer() {
    if std::env::var_os("LEZ_RLN_LOCAL_SEQUENCER").is_none() {
        eprintln!("LEZ_RLN_LOCAL_SEQUENCER not set; skipping (run tools/voucher-e2e-local.sh)");
        return;
    }
    let mut wallet = init_wallet().await;
    let payer = resolve_payer();
    let (registration_program, merkle_program) = load_programs();
    let voucher_program_bin = load_voucher_program();

    // ── deploy RLN + init a registry ──────────────────────────────────
    println!("== deploy RLN registry");
    let mut tree_label = [0u8; 32];
    tree_label[..7].copy_from_slice(b"voucher");
    let registry = run_setup(
        &mut wallet,
        &registration_program,
        &merkle_program,
        &tree_label,
        &RegistryParams::from_env(),
        None,
    )
    .await;
    let (rln, tree_id) = (registry.programs, registry.tree_id);
    let config = read_config(&wallet, &rln, &tree_id).await;
    let treasury = AccountId::new(config.treasury_account_id);
    let price = config.price_per_unit * u128::from(RATE_LIMIT);
    println!("  registry tree {} price {price}", hex::encode(tree_id));

    // ── deploy the voucher program ────────────────────────────────────
    println!("== deploy voucher program");
    let voucher_program = logos_lez_rln::rln::client::deploy_program(
        &mut wallet,
        &voucher_program_bin,
        &voucher_binary(),
        "Voucher program",
        None,
    )
    .await;

    // ── actors ────────────────────────────────────────────────────────
    println!("== actors");
    let giver = funded_account(&mut wallet, payer, ACTOR_FUNDING, "giver").await;
    let relayer = funded_account(&mut wallet, payer, ACTOR_FUNDING, "relayer").await;
    // The claimer: an RLN identity whose LEZ account is never funded. It
    // signs the redeem authorization off-chain and sends nothing.
    let claimer = create_identity(&mut wallet, RATE_LIMIT).await;
    let idc = claimer.id_commitment_bytes;

    // ── giver deposits voucher A ──────────────────────────────────────
    println!("== deposit voucher A");
    let key_a = new_voucher_key();
    let pub_a = key_a.public_key();
    let now = read_chain_time_ms(&wallet).await;
    let terms_a = VoucherTerms {
        amount: VOUCHER_AMOUNT,
        expiry_ms: now + 3_600_000,
        rln_program: rln.registration,
        tree_id,
        rate_limit: RATE_LIMIT,
    };
    let escrow_a = voucher_account(&voucher_program, &giver, &pub_a);
    let giver_before = balance(&wallet, &giver).await;
    let hash = send_deposit(&wallet, &voucher_program, &key_a, &giver, &terms_a)
        .await
        .expect("deposit A sends");
    expect_included(&wallet, hash, "deposit A").await;
    let state_a = read_voucher(&wallet, &voucher_program, &giver, &pub_a)
        .await
        .expect("voucher A exists");
    assert_eq!(state_a.status, VoucherStatus::Active);
    assert_eq!(state_a.amount, VOUCHER_AMOUNT);
    assert_eq!(
        balance(&wallet, &escrow_a).await,
        VOUCHER_AMOUNT,
        "escrow funded"
    );
    let giver_after = balance(&wallet, &giver).await;
    println!(
        "  giver paid {} = amount {VOUCHER_AMOUNT} + deposit fee {}",
        giver_before - giver_after,
        giver_before - giver_after - VOUCHER_AMOUNT
    );

    // A replayed deposit (same key, same terms) is refused: one-shot.
    let hash = send(
        &mut wallet,
        deposit_accounts(&voucher_program, &pub_a, &giver),
        &deposit_message(&key_a, &giver, &terms_a),
        &giver,
        Send::Unsimulated,
    )
    .await
    .expect("replayed deposit submits");
    expect_reverted(&wallet, hash, "replayed deposit").await;
    assert_eq!(balance(&wallet, &escrow_a).await, VOUCHER_AMOUNT);

    // ── the claimer authorizes (relayer, idc); relayer measures ───────
    let sig = sign_redeem(&voucher_program, &key_a, &giver, &terms_a, &idc, &relayer);

    println!("== cycle replay of Redeem (per session, current chain state)");
    let now = read_chain_time_ms(&wallet).await;
    let good = redeem_message(pub_a, &giver, idc, &relayer, now, sig.clone());
    let log = replay_redeem(
        &wallet,
        (&voucher_program, &voucher_program_bin),
        &rln,
        (&registration_program, &merkle_program),
        &giver,
        &pub_a,
        &tree_id,
        &idc,
        &relayer,
        &good,
    )
    .await;
    let mut total = 0;
    for (what, cycles) in &log {
        println!("  {what:<14} {cycles:>10}");
        total += cycles;
    }
    println!(
        "  {:<14} {total:>10} ({:.1}% of 10M)",
        "Redeem total",
        total as f64 / 1e5
    );

    let accounts = |idc: &[u8; 32], relayer: &AccountId| {
        redeem_accounts(
            &voucher_program,
            &rln,
            &giver,
            &pub_a,
            &tree_id,
            idc,
            relayer,
            &treasury,
        )
    };
    match send(
        &mut wallet,
        accounts(&idc, &relayer),
        &good,
        &relayer,
        Send::DryRun,
    )
    .await
    {
        Err(ExecutionFailureKind::DryRun(report)) => println!("  wallet dry run: {report:?}"),
        other => println!("  wallet dry run returned {other:?}"),
    }

    // ── tampered redeems are refused ON CHAIN (unsimulated, charged) ──
    println!("== tampered redeems");
    let mut other_idc = idc;
    other_idc[0] ^= 1;
    let now = read_chain_time_ms(&wallet).await;
    let relayer_before_bad = balance(&wallet, &relayer).await;
    let hash = send(
        &mut wallet,
        accounts(&other_idc, &relayer),
        &redeem_message(pub_a, &giver, other_idc, &relayer, now, sig.clone()),
        &relayer,
        Send::Unsimulated,
    )
    .await
    .expect("tampered-commitment redeem submits");
    expect_reverted(&wallet, hash, "redeem with a tampered id_commitment").await;
    println!(
        "  the relayer paid {} for submitting a bad signature",
        relayer_before_bad - balance(&wallet, &relayer).await
    );
    // A front-runner (the giver here, funded) replays the claimer's signature
    // naming itself as relayer.
    let hash = send(
        &mut wallet,
        accounts(&idc, &giver),
        &redeem_message(pub_a, &giver, idc, &giver, now, sig.clone()),
        &giver,
        Send::Unsimulated,
    )
    .await
    .expect("tampered-relayer redeem submits");
    expect_reverted(&wallet, hash, "redeem with a tampered relayer").await;
    assert_eq!(
        read_voucher(&wallet, &voucher_program, &giver, &pub_a)
            .await
            .unwrap()
            .status,
        VoucherStatus::Active,
        "tampered redeems leave the voucher active"
    );
    assert!(
        read_membership(&wallet, &rln, &tree_id, &idc)
            .await
            .is_none()
    );

    // ── refund of an unexpired voucher is refused ─────────────────────
    let now = read_chain_time_ms(&wallet).await;
    let hash = send(
        &mut wallet,
        refund_accounts(&voucher_program, &pub_a, &giver),
        &VoucherMessage::Refund {
            voucher_pubkey: pub_a,
            giver: *giver.value(),
            now_ms: now,
        },
        &giver,
        Send::Unsimulated,
    )
    .await
    .expect("early refund submits");
    expect_reverted(&wallet, hash, "refund before expiry").await;

    // ── THE redeem: one tx, relayer pays Register, escrow reimburses ──
    println!("== redeem voucher A");
    let relayer_before = balance(&wallet, &relayer).await;
    let treasury_before = balance(&wallet, &treasury).await;
    let now = read_chain_time_ms(&wallet).await;
    let hash = send(
        &mut wallet,
        accounts(&idc, &relayer),
        &redeem_message(pub_a, &giver, idc, &relayer, now, sig.clone()),
        &relayer,
        Send::Simulated,
    )
    .await
    .expect("redeem sends");
    expect_included(&wallet, hash, "redeem A").await;
    let membership = read_membership(&wallet, &rln, &tree_id, &idc)
        .await
        .expect("THE MEMBERSHIP EXISTS for the claimer's commitment");
    assert_eq!(membership.id_commitment, idc);
    assert_eq!(membership.rate_limit, RATE_LIMIT);
    let leaf = find_leaf_index(
        &fetch_tree_state(&wallet, &rln, &tree_id).await,
        &claimer.leaf_bytes,
    );
    assert!(leaf.is_some(), "the leaf is in the tree");
    let relayer_after = balance(&wallet, &relayer).await;
    let treasury_after = balance(&wallet, &treasury).await;
    assert_eq!(
        treasury_after - treasury_before,
        price,
        "treasury got the price"
    );
    assert_eq!(balance(&wallet, &escrow_a).await, 0, "escrow emptied");
    assert_eq!(
        read_voucher(&wallet, &voucher_program, &giver, &pub_a)
            .await
            .unwrap()
            .status,
        VoucherStatus::Redeemed {
            id_commitment: idc,
            relayer: *relayer.value()
        }
    );
    let gained = relayer_after as i128 - relayer_before as i128;
    let fee = VOUCHER_AMOUNT as i128 - price as i128 - gained;
    println!(
        "  membership leaf {leaf:?}; relayer {relayer_before} -> {relayer_after} (net {gained:+}) \
         = +{VOUCHER_AMOUNT} reimbursement - {price} price - {fee} tx fee"
    );
    assert!(fee > 0, "the relayer paid a fee");
    assert!(
        gained >= 0,
        "the voucher amount covers price + fee: relayer not out of pocket"
    );

    // ── second redeem refused ─────────────────────────────────────────
    println!("== double redeem");
    let now = read_chain_time_ms(&wallet).await;
    let hash = send(
        &mut wallet,
        accounts(&idc, &relayer),
        &redeem_message(pub_a, &giver, idc, &relayer, now, sig.clone()),
        &relayer,
        Send::Unsimulated,
    )
    .await
    .expect("second redeem submits");
    expect_reverted(&wallet, hash, "second redeem").await;
    let hash = send(
        &mut wallet,
        refund_accounts(&voucher_program, &pub_a, &giver),
        &VoucherMessage::Refund {
            voucher_pubkey: pub_a,
            giver: *giver.value(),
            now_ms: now,
        },
        &giver,
        Send::Unsimulated,
    )
    .await
    .expect("refund of redeemed submits");
    expect_reverted(&wallet, hash, "refund of a redeemed voucher").await;

    // ── voucher B: refund after expiry ────────────────────────────────
    println!("== voucher B: expiry + refund");
    let key_b = new_voucher_key();
    let pub_b = key_b.public_key();
    let now = read_chain_time_ms(&wallet).await;
    let terms_b = VoucherTerms {
        expiry_ms: now + 20_000,
        ..terms_a
    };
    let hash = send_deposit(&wallet, &voucher_program, &key_b, &giver, &terms_b)
        .await
        .expect("deposit B sends");
    expect_included(&wallet, hash, "deposit B").await;
    let escrow_b = voucher_account(&voucher_program, &giver, &pub_b);
    assert_eq!(balance(&wallet, &escrow_b).await, VOUCHER_AMOUNT);
    wait_for_clock(&wallet, terms_b.expiry_ms).await;
    let giver_before = balance(&wallet, &giver).await;
    let now = read_chain_time_ms(&wallet).await;
    let hash = send(
        &mut wallet,
        refund_accounts(&voucher_program, &pub_b, &giver),
        &VoucherMessage::Refund {
            voucher_pubkey: pub_b,
            giver: *giver.value(),
            now_ms: now,
        },
        &giver,
        Send::Simulated,
    )
    .await
    .expect("refund B sends");
    expect_included(&wallet, hash, "refund B after expiry").await;
    assert_eq!(balance(&wallet, &escrow_b).await, 0, "escrow B emptied");
    assert_eq!(
        read_voucher(&wallet, &voucher_program, &giver, &pub_b)
            .await
            .unwrap()
            .status,
        VoucherStatus::Refunded
    );
    let giver_after = balance(&wallet, &giver).await;
    println!(
        "  giver {giver_before} -> {giver_after}: +{VOUCHER_AMOUNT} refund - {} fee",
        giver_before as i128 + VOUCHER_AMOUNT as i128 - giver_after as i128
    );
    assert!(giver_after > giver_before, "the giver got the escrow back");

    // A redeem of the refunded voucher is refused.
    let sig_b = sign_redeem(
        &voucher_program,
        &key_b,
        &giver,
        &terms_b,
        &other_idc,
        &relayer,
    );
    let hash = send(
        &mut wallet,
        redeem_accounts(
            &voucher_program,
            &rln,
            &giver,
            &pub_b,
            &tree_id,
            &other_idc,
            &relayer,
            &treasury,
        ),
        &redeem_message(pub_b, &giver, other_idc, &relayer, now, sig_b.clone()),
        &relayer,
        Send::Unsimulated,
    )
    .await
    .expect("redeem of refunded submits");
    expect_reverted(&wallet, hash, "redeem of a refunded voucher").await;
    println!("== voucher lifecycle OK");
}
