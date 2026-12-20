# Private RLN membership vouchers (spike)

> **Status: spike, dev-mode proofs only.** Works end to end on a local LEZ v0.4.1
> sequencer with `RISC0_DEV_MODE=1`; real proving time and memory are not measured.
> Report: https://data.vpavlin.xyz/reviews/rln-voucher-2026-12-20/#privacy

The public voucher (`README-voucher.md`, branch `voucher-spike`) lets anyone,
the giver included, see which `id_commitment` a voucher became. This branch shows
that LEZ's own private accounts make the claim unlinkable **without any new
program**: the RLN registry is unchanged and there is no voucher program and no
relayer.

## How it works

1. **Shield.** The giver moves the voucher amount into a fresh private account V
   and hands over V's keys (the voucher link).
2. **T1, re-shield.** The claimer moves V's funds into their own fresh private
   account C (private → private). The giver knows V's keys, so they see V spent,
   but they can't open C's note, compute C's nullifiers or follow the funds.
3. **T2, register.** The claimer sends RLN `Register { payer: C.blinded(opening) }`
   with C declared as a private signer under a blinded alias. The fee is paid
   inside the proof by C. The registry stores nothing about the payer.

A claimer needs no public funds. Invoice variant: if the claimer first gives the
giver C's address, the giver shields straight to C and T1 is skipped.

## What the test checks (`lez-rln/tests/privacy_local_sequencer.rs`)

Which identifiers each published transaction contains:

| Transaction | giver | V | C | alias | id_commitment |
|---|---|---|---|---|---|
| shield (public → private) | yes | yes | no | no | no |
| T1 (V → C) | no | no | no | no | no |
| T2 (Register) | no | no | no | yes | yes |

And the membership exists for the claimer's `id_commitment`.

Cost (one-leaf tree): T2's public part is 9,119,476 cycles = **95.1%** of the
private-transaction budget (9,590,236 = 10M − 409,764 proof-verification gas).
Fee ≈ 78M at the current base fee; T1 ≈ 8.4M (plus ~1.8M storage for a real
proof).

## Leaks and caveats

- **Timing.** The giver learns when V is spent. The anonymity set of T2 is every
  privately paid registration after that; on a quiet network, few. Claimers
  should wait a random delay between T1 and T2, or use the invoice variant.
- **The giver is visible when shielding from a public account.** A giver who
  wants to stay hidden funds V from their own private account (T1's shape).
- **The giver can take the funds back before the claim** (they hold V's keys).
- **Headroom.** Register cost grows with the tree's lifetime registrations; at
  95% on a one-leaf tree, the private path stops fitting before the public one.
- Not tested: handing V's keys to a separate wallet (`AccountIdentity::PrivateShared`
  looks like the right link format); real proving.

## Run

```bash
# needs the RLN guest .bins staged (tools/voucher-build-guests.sh on voucher-spike)
LEZ_RLN_PORT=3140 bash tools/privacy-e2e-local.sh        # ~4 min, dev-mode proofs
PRIVACY_REAL_PROVING=1 bash tools/privacy-e2e-local.sh   # real proofs (untested)
```
