#!/usr/bin/env bash
# Run the PRIVATE voucher spike (tests/privacy_local_sequencer.rs) against a local
# pinned LEZ tag: boot `dev.sh` with a payer funded at genesis, run
# `lez-rln/tests/privacy_local_sequencer.rs`, shut the sequencer down.
# Build the guests first: tools/voucher-build-guests.sh.
#
# One shared CARGO_TARGET_DIR (VOUCHER_TARGET_DIR) for the sequencer and the
# host test keeps disk use down; debuginfo off for the same reason.
#
#   bash tools/e2e-local.sh [-- <extra cargo test args>]
#
# Everything throwaway lives under dev/e2e/ (wallet, sequencer log). The guest
# `.bin`s must already be built and staged in
# lez-rln/methods/guest/target/riscv32im-risc0-zkvm-elf/docker/.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
E2E="$REPO/dev/privacy-e2e"
SEQ_LOG="$E2E/sequencer.log"
PORT="${LEZ_RLN_PORT:-3040}"
export LEZ_RLN_PORT="$PORT"
# The sequencer's home is wiped on every start, so it is this run's own.
export LEZ_RLN_SEQUENCER_HOME="${LEZ_RLN_SEQUENCER_HOME:-$E2E/sequencer-home}"

# Seconds, so `extend` becomes legal within a few blocks and `erase` a minute
# later. The guest refuses a zero active duration.
export LEZ_RLN_ACTIVE_DURATION_SECS="${LEZ_RLN_ACTIVE_DURATION_SECS:-1}"
export LEZ_RLN_GRACE_PERIOD_DURATION_SECS="${LEZ_RLN_GRACE_PERIOD_DURATION_SECS:-60}"
export LEZ_RLN_LOCAL_SEQUENCER=1
# Private transactions: fake receipts, accepted only by a dev-mode verifier.
# PRIVACY_REAL_PROVING=1 proves for real (CPU, ~90-120 s and several GB per tx).
[ -n "${PRIVACY_REAL_PROVING:-}" ] || export RISC0_DEV_MODE=1
export CARGO_TARGET_DIR="${VOUCHER_TARGET_DIR:-$HOME/lez-voucher-spike-target}"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
export LEE_WALLET_HOME_DIR="$E2E/wallet"
# A throwaway wallet, unencrypted: the tools never prompt.
export LEE_WALLET_PASSWORD=""
export RUST_LOG="${RUST_LOG:-warn}"
# The executor needs the r0vm that matches risc0-zkvm (3.1.0); a machine whose
# default r0vm is older names the newer one in RISC0_SERVER_PATH.
R0VM_310="$(ls -d "$HOME"/.risc0/extensions/v3.1.0-cargo-risczero-*/r0vm 2>/dev/null | head -n 1 || true)"
[ -n "${RISC0_SERVER_PATH:-}" ] || [ -z "$R0VM_310" ] || export RISC0_SERVER_PATH="$R0VM_310"

if nc -z 127.0.0.1 "$PORT" 2>/dev/null; then
  echo "error: port $PORT is already in use; stop that sequencer first" >&2
  exit 1
fi

rm -rf "$E2E"
mkdir -p "$LEE_WALLET_HOME_DIR"
cat > "$LEE_WALLET_HOME_DIR/wallet_config.json" <<JSON
{
  "sequencer": { "sequencer_addr": "http://127.0.0.1:$PORT/" },
  "seq_poll_timeout": "30s",
  "seq_tx_poll_max_blocks": 15,
  "seq_poll_max_retries": 10,
  "seq_block_poll_max_amount": 100
}
JSON

echo "Building host binaries and the lifecycle test..."
cargo build --manifest-path "$REPO/lez-rln/Cargo.toml" --bin mint_payer
cargo test --manifest-path "$REPO/lez-rln/Cargo.toml" --test privacy_local_sequencer --no-run

# mint_payer prints the account id, then its initial key: the id is what
# signs and pays, the key is what genesis credits.
PAYER_LINES="$("$CARGO_TARGET_DIR/debug/mint_payer")"
PAYER="$(printf '%s\n' "$PAYER_LINES" | sed -n 1p)"
PAYER_PK="$(printf '%s\n' "$PAYER_LINES" | sed -n 2p)"
export LEZ_RLN_PAYER="$PAYER"
echo "Payer: $PAYER (initial key $PAYER_PK)"

echo "Starting the sequencer (log: $SEQ_LOG)..."
LEZ_RLN_GENESIS_FUND="$PAYER_PK" "$REPO/dev.sh" > "$SEQ_LOG" 2>&1 &
SEQ_PID=$!
cleanup() {
  # dev.sh execs cargo run, which spawns the sequencer binary; kill the
  # listener, not whoever is connected to the port.
  kill "$(lsof -ti tcp:$PORT -sTCP:LISTEN 2>/dev/null)" "$SEQ_PID" 2>/dev/null || true
}
trap cleanup EXIT

python3 - "$PORT" <<'PY'
import json, sys, time, urllib.request
port = sys.argv[1]
deadline = time.time() + 600
while time.time() < deadline:
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/",
            data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "getLastBlockId", "params": []}).encode(),
            headers={"content-type": "application/json"},
        )
        print("sequencer up at block", json.load(urllib.request.urlopen(req, timeout=3))["result"])
        sys.exit(0)
    except Exception:
        time.sleep(3)
print("sequencer never came up; see the log", file=sys.stderr)
sys.exit(1)
PY

echo "Running the lifecycle test..."
DYLD_FRAMEWORK_PATH="${DYLD_FRAMEWORK_PATH:-/Library/Developer/CommandLineTools/Library/Frameworks}" \
  cargo test --manifest-path "$REPO/lez-rln/Cargo.toml" --test privacy_local_sequencer -- --nocapture "$@"
