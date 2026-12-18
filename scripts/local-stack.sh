#!/usr/bin/env bash
# Local development stack: Solana test validator with the escrow program,
# monerod in regtest mode and one monero-wallet-rpc per party.
#
#   scripts/local-stack.sh up      # start everything (idempotent)
#   scripts/local-stack.sh down    # stop everything
#   scripts/local-stack.sh mine N [ADDRESS]   # mine N regtest blocks
#
# Ports: Solana RPC 8899, monerod 18081, wallet-rpc alice 18083 / bob 18084.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STACK="${STACK_DIR:-$ROOT/.localstack}"
SOLANA_BIN="${SOLANA_BIN:-$HOME/.local/share/solana/install/active_release/bin}"
MONERO_BIN="${MONERO_BIN:-$(dirname "$(command -v monerod 2>/dev/null || echo /opt/homebrew/opt/monero/bin/monerod)")}"
PROGRAM_SO="$ROOT/onchain/target/deploy/xmr_sol_escrow.so"
PROGRAM_ID="$("$SOLANA_BIN/solana-keygen" pubkey "$ROOT/onchain/target/deploy/xmr_sol_escrow-keypair.json")"
# A throwaway regtest address used only to mine the first blocks.
BURN_ADDR="${BURN_ADDR:-}"

start() { # name, command...
  local name=$1; shift
  if [[ -f "$STACK/$name.pid" ]] && kill -0 "$(cat "$STACK/$name.pid")" 2>/dev/null; then
    echo "$name already running"; return
  fi
  nohup "$@" >"$STACK/$name.log" 2>&1 &
  echo $! >"$STACK/$name.pid"
  echo "started $name (pid $!)"
}

wait_http() { # url, json body
  for _ in $(seq 1 120); do
    if curl -sf -X POST -H 'content-type: application/json' -d "$2" "$1" >/dev/null 2>&1; then return 0; fi
    sleep 0.5
  done
  echo "timeout waiting for $1" >&2; exit 1
}

up() {
  [[ -f "$PROGRAM_SO" ]] || { echo "build the program first: (cd onchain && anchor build)"; exit 1; }
  # Every start is a fresh, consistent world: the validator starts with
  # --reset, so the regtest chain and the wallets that scanned it go too. A
  # wallet that remembers a longer chain than the daemon refuses to refresh.
  rm -rf "$STACK"/monerod "$STACK"/wallets-alice "$STACK"/wallets-bob
  mkdir -p "$STACK"/{solana,monerod,wallets-alice,wallets-bob}
  # The default (10k shreds) forgets transactions within ~3 minutes, and
  # clients rely on history once an escrow is closed (R7) and on seed recovery
  # (§14.3). 200k shreds keep roughly 50 minutes, enough for the longest E2E
  # mode (refund, ~25 min). Never leave it unbounded. RocksDB reclaims purged
  # slots only when it compacts, so the directory still grows ~2 GB per hour:
  # restart the stack (down, up) between long sessions.
  start solana "$SOLANA_BIN/solana-test-validator" --reset --quiet --ledger "$STACK/solana" \
    --rpc-port 8899 --limit-ledger-size 200000 --bpf-program "$PROGRAM_ID" "$PROGRAM_SO"
  start monerod "$MONERO_BIN/monerod" --regtest --offline --fixed-difficulty 1 --non-interactive \
    --data-dir "$STACK/monerod" --rpc-bind-ip 127.0.0.1 --rpc-bind-port 18081 --p2p-bind-port 18080 \
    --no-igd --hide-my-port --log-level 0
  wait_http http://127.0.0.1:18081/json_rpc '{"jsonrpc":"2.0","id":"0","method":"get_info"}'
  for who in alice:18083 bob:18084; do
    local name=${who%%:*} port=${who##*:}
    start "wallet-$name" "$MONERO_BIN/monero-wallet-rpc" --rpc-bind-ip 127.0.0.1 --rpc-bind-port "$port" \
      --disable-rpc-login --wallet-dir "$STACK/wallets-$name" --daemon-address 127.0.0.1:18081 \
      --trusted-daemon --non-interactive --log-level 0 \
      --allow-mismatched-daemon-version  # regtest activates every fork at height 1
    wait_http "http://127.0.0.1:$port/json_rpc" '{"jsonrpc":"2.0","id":"0","method":"get_version"}'
  done
  wait_http http://127.0.0.1:8899 '{"jsonrpc":"2.0","id":1,"method":"getHealth"}'
  echo "stack is up (program $PROGRAM_ID)"
}

down() {
  for f in "$STACK"/*.pid; do
    [[ -f "$f" ]] || continue
    kill "$(cat "$f")" 2>/dev/null || true
    rm -f "$f"
  done
  echo "stack stopped"
}

mine() { # blocks, address
  local n=${1:-1} addr=${2:-$BURN_ADDR}
  curl -sf -X POST -H 'content-type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":\"0\",\"method\":\"generateblocks\",\"params\":{\"amount_of_blocks\":$n,\"wallet_address\":\"$addr\"}}" \
    http://127.0.0.1:18081/json_rpc
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  mine) shift; mine "$@" ;;
  *) echo "usage: $0 up|down|mine N ADDRESS"; exit 2 ;;
esac
