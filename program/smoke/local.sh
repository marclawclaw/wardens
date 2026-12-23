#!/usr/bin/env bash
# Runs the smoke test against a new standalone LEZ v0.4.1 sequencer on this machine, as CI does.
#
#   smoke/local.sh <LEZ v0.4.1 checkout, built> <wardens-smoke> [<seats> <threshold> <secrets>]
#
# The checkout needs `target/release/sequencer_service`, built with `--features standalone`, and `target/release/wallet`.
# Everything else goes into a new directory, which it names, and the sequencer stops when the test ends.
set -euo pipefail

lez=$(realpath "$1")
smoke=$(realpath "$2")
shift 2
port=${PORT:-3040}
dir=$(mktemp -d "${TMPDIR:-/tmp}/wardens-smoke.XXXXXX")
echo "in $dir"

# The accounts that LEZ's local genesis funds have well-known keys, as in module/e2e/cohort.py.
payer=7VDm7YRPvimbZgCzuFqCGf6RwPsTV3XY5W9DzT71oain
payer_secret=10a26a9aec7d34b82364eeae45c5294dbb0a764b000b94eeb9b58511dc487c4d
funding_key=2e03b2eff5a45478e7e79668d2a146cf2c5c7925bce927f2b1c67f2ab4fc0d26

jq --arg home "$dir/data" 'del(.gossip) | .block_create_timeout = "1s" | .home = $home' \
    "$lez/lez/sequencer/service/networks/local.json" > "$dir/config.json"
"$lez/target/release/sequencer_service" setup "$dir/data" --config "$dir/config.json" \
    --funding-public-key "$funding_key" --create-channel > "$dir/setup.log" 2>&1
RUST_LOG=warn "$lez/target/release/sequencer_service" start "$dir/data" --rpc-listen-address "127.0.0.1:$port" \
    --metrics-listen-address "127.0.0.1:$((port + 3))" > "$dir/sequencer.log" 2>&1 &
sequencer=$!
trap 'kill $sequencer 2>/dev/null || true' EXIT

for _ in $(seq 200); do
    kill -0 $sequencer 2>/dev/null || { echo "the sequencer ended:"; tail -n 20 "$dir/sequencer.log"; exit 1; }
    (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break
    sleep 0.3
done

export LEE_WALLET_HOME_DIR="$dir/wallet" LEE_WALLET_PASSWORD=
mkdir -m 700 "$LEE_WALLET_HOME_DIR"
jq --arg at "http://127.0.0.1:$port" \
    '.sequencer.sequencer_addr = $at | .seq_poll_timeout = "1s" | .seq_poll_max_retries = 120 | .seq_tx_poll_max_blocks = 120' \
    "$lez/lez/wallet/configs/debug/wallet_config.json" > "$LEE_WALLET_HOME_DIR/wallet_config.json"
"$lez/target/release/wallet" account import public --secret "$payer_secret" > "$dir/wallet.log" 2>&1

"$smoke" "$payer" "$@"
