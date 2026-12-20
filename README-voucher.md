# RLN membership voucher (spike)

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
