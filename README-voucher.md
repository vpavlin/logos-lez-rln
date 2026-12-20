# RLN membership voucher (spike)

> **Status: spike.** Works end to end on a local LEZ v0.4.1 sequencer; not audited,
> not deployed to testnet. Built on top of the unmodified RLN registry in this repo.
> Report with context and open questions:
> https://data.vpavlin.xyz/reviews/rln-voucher-2026-12-20/

A LEZ program that holds a giver's native tokens in a voucher bound to a
one-time key. Whoever holds the key's secret can turn the voucher into ONE RLN
membership for an identity commitment they choose, without funds: any relayer
with a funded account submits `Redeem` and is reimbursed from the voucher in
the same transaction. An unredeemed voucher can be refunded to the giver after
it expires. The RLN programs (`lez-rln/methods`) are unchanged.

## How it works

- State + escrow: one PDA of the voucher program,
  `voucher_seed(giver, voucher_pubkey)`. The voucher program's actor state
  there is a `VoucherState`; the native balance of the same account is the
  escrow.
- `Deposit` (giver signs): writes the state (refused if the state is not
  empty), and sends a native `Transfer` giver → escrow with the giver's
  grant. The giver is part of the seed, so nobody can take the giver's address
  first.
- `Redeem { voucher_pubkey, giver, id_commitment, relayer, now_ms, signature }`
  (relayer signs and pays the fee): checks the voucher is active and not
  expired, verifies the voucher key's signature over
  `redeem_digest(voucher program, pubkey, giver, rln program, tree, rate,
  id_commitment, relayer)`, marks the voucher redeemed, then
  1. sends RLN `Register { payer: relayer }` to the registry config with the
     relayer's native grant attached. The transaction's root call holds that
     grant because the relayer signed it.
  2. sends `custody_transfer(escrow, seed, relayer, amount)`. The PDA seed
     authorizes the debit.

  If any step fails, the whole transaction reverts.
- `Refund { voucher_pubkey, giver, now_ms }` (anyone can submit it): once
  `now_ms >= expiry_ms` and the voucher is still active, it moves the escrow
  back to the giver.

## Signature: one-time Winternitz over SHA-256

The RLN `Register` that a redeem carries already uses 9.12M of the 10M gas
ceiling, leaving less than 0.88M for the voucher session. ed25519
(`verify_strict`, with risc0's curve25519 patch) took 917,467 cycles, so the
transaction ran out of gas (commit `voucher spike: ed25519 …`).

A voucher is spent exactly once, so a one-time signature fits. The program
uses W-OTS with w=16, 67 chains, and one SHA-256 block per step; risc0
accelerates SHA-256. The voucher session costs 180,670 cycles, and the whole
`Redeem` 9,300,733 (93.0%).

The signature is 2,160 bytes. Sign only once per key (see
`voucher-layouts/src/lib.rs`, `wots`).

## What the end-to-end test proves

On a local sequencer (`tools/voucher-e2e-local.sh`), with a 400M voucher and a
registry priced at 1M per membership at rate 100:

- A claimer whose account holds nothing gets a membership for their own
  `id_commitment`. The relayer signs and pays the fee; the treasury receives
  exactly the price; the escrow ends at 0; the relayer nets
  +400M reimbursement − 1M price − ~74.4M fee.
- Refused on chain: a replayed deposit, a tampered `id_commitment`, a tampered
  relayer (a front-runner reusing the signature), a refund before expiry, a
  second redeem, a refund of a redeemed voucher, a redeem of a refunded voucher.
- An expired voucher is refunded to its giver.

## Caveats

- **Gas headroom is thin.** `Redeem` uses 93% of the 10M ceiling, almost all of
  it RLN's own merkle insert. RLN registration already fails from leaf 384 as
  the tree grows; through a voucher it fails earlier. A cheaper insert upstream
  helps both.
- **A bad signature is cheap for the relayer.** The program fails it with an
  error exit (code 44), not a panic, so the submitter is charged the cycles run
  (a 1,478,544 debit in the e2e run) instead of the full declared gas (~80M with a panic).
  Relayers should still verify the signature off-chain first; that's free.
- **The relayer fronts price + fee**; native credits (the reimbursement) land
  at the end of the transaction.
- **One signature per voucher key.** The claimer signs for one relayer. If that
  relayer never submits, the voucher expires and goes back to the giver; signing
  again with the same W-OTS key would leak it.
- **Not private.** Anyone, the giver included, can see which `id_commitment`
  a voucher became. Privacy is a separate exploration.
- LEZ `dev` has moved past the v0.4.x actor/grant model this is written in;
  porting will be needed when testnet upgrades.

## Wiring into allocators (not built)

An allocator would accept an auth type `lez-voucher` whose payload carries the
voucher program id, giver, voucher pubkey and the W-OTS signature, and submit
`Redeem` (with its own payer as relayer) instead of `Register`. That needs a
`redeem` method in the registry module, a branch in the allocator service's
`execute`, and an in-service check of the signature and the voucher's on-chain
state (`verify_auth` today doesn't see the `id_commitment` and relayer the
signature covers). Allocators also need to advertise their payer account so
claimers can sign for it.

## Run

```bash
# once: risc0 rust 1.91.1 for the RLN guests, in a private RISC0_HOME
RISC0_HOME=$HOME/.cache/lez-voucher-risc0 ~/.risc0/bin/rzup install rust 1.91.1
# also needs ~/.risc0/extensions/v3.1.0-cargo-risczero-*/r0vm (rzup install r0vm 3.1.0)

bash tools/voucher-build-guests.sh            # RLN guests (staged) + voucher guest
(cd lez-rln/voucher-methods/guest && cargo test)   # handler unit tests
(cd lez-rln && cargo test -p voucher-layouts)      # W-OTS tests
bash tools/voucher-e2e-local.sh               # dev.sh sequencer + live test (~6 min)
```

`voucher-e2e-local.sh` uses one shared `CARGO_TARGET_DIR`
(`~/lez-voucher-spike-target`) for the sequencer and the host test, with
debuginfo turned off.
