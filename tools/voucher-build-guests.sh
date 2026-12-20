#!/usr/bin/env bash
# Build the three guests the voucher spike deploys, locally (no docker):
#   - the RLN registration + merkle guests (unmodified), staged into the
#     docker/ dir the host reads (see lez-rln/CLAUDE.md "stale-binary traps");
#   - the voucher guest (lez-rln/voucher-methods).
#
# The RLN guests need the risc0 rust toolchain 1.91.1 (poseidon does not
# compile with 1.97). To leave the machine's rzup DEFAULT alone, the 1.91.1
# toolchain lives in a private RISC0_HOME (VOUCHER_RISC0_HOME); install it once:
#   RISC0_HOME=$HOME/.cache/lez-voucher-risc0 rzup install rust 1.91.1
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export CARGO_INCREMENTAL=0
R0HOME="${VOUCHER_RISC0_HOME:-$HOME/.cache/lez-voucher-risc0}"

echo "== RLN guests (risc0 rust from $R0HOME)"
(cd "$REPO/lez-rln/methods" && RISC0_HOME="$R0HOME" cargo build --release)
REL="$REPO/lez-rln/methods/target/riscv-guest/logos_lez_rln_methods/logos_lez_rln_guest/riscv32im-risc0-zkvm-elf/release"
DOCKER="$REPO/lez-rln/methods/guest/target/riscv32im-risc0-zkvm-elf/docker"
mkdir -p "$DOCKER"
cp "$REL/rln_registration.bin" "$REL/incremental_merkle_tree.bin" "$DOCKER/"

echo "== voucher guest (risc0 rust: default toolchain)"
(cd "$REPO/lez-rln/voucher-methods" && cargo build --release)
ls -la "$DOCKER"/*.bin "$REPO/lez-rln/voucher-methods/target/riscv-guest/lez_rln_voucher_methods/lez_rln_voucher_guest/riscv32im-risc0-zkvm-elf/release/rln_voucher.bin"
