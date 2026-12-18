#!/usr/bin/env bash
# Real swaps on public test networks: Solana devnet and Monero stagenet.
#
#   scripts/testnet.sh setup        # keys, data dirs and Monero wallets (idempotent)
#   scripts/testnet.sh airdrop [N]  # ask the devnet faucet for N SOL for Alice (rate-limited)
#   scripts/testnet.sh deploy       # deploy your own copy of the escrow program (optional)
#   scripts/testnet.sh upgrade      # replace your copy with the local build (Alice is the authority)
#   scripts/testnet.sh status       # addresses and balances
#   scripts/testnet.sh sell [XMR]   # Bob, starting with 0 SOL, sells XMR to Alice, the maker
#   scripts/testnet.sh buy [XMR]    # Alice buys XMR from Bob, the maker
#   scripts/testnet.sh down         # stop the Monero wallet RPCs
#
# By default the swaps use the program already deployed on devnet (the id in
# onchain/programs/xmr-sol-escrow/src/lib.rs). To use your own deployment, run
# `anchor keys sync && anchor build` in onchain/ first, then `deploy`.
#
# Over Tor: TOR_SOCKS=127.0.0.1:9050 sends the wallets' node traffic, the Solana
# RPCs and the attester node through a running Tor client (run `down` first, so the
# wallet RPCs restart through it). Through a proxy, monero-wallet-rpc talks to a
# clearnet node only over SSL: STAGENET_NODE must serve it (the default does). MAKER_ONION=<address>.onion also has the taker
# reach the maker through an onion service with `HiddenServicePort 7070 127.0.0.1:7070`.
#
# Alice holds the SOL: she pays for her side of the swap (and for a deployment).
# Bob holds the XMR. `setup` prints the addresses to fund: devnet SOL from
# `airdrop` or https://faucet.solana.com, stagenet XMR from a stagenet faucet.
#
# The wallets use a public stagenet node. That is fine for a test; a real
# party verifies the Monero lock with its own node (PROTOCOL.md §7).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CMD="${1:-status}"
DIR="${TESTNET_DIR:-$ROOT/.testnet}"
SOLANA_RPC="${SOLANA_RPC:-https://api.devnet.solana.com}"
STAGENET_NODE="${STAGENET_NODE:-node.monerodevs.org:38089}"
# An independent node that must also serve the XMR lock from the same block (L6).
ATTEST_NODE="${ATTEST_NODE:-http://stagenet.xmr-tw.org:38081}"
SOLANA_BIN="${SOLANA_BIN:-$HOME/.local/share/solana/install/active_release/bin}"
MONERO_BIN="${MONERO_BIN:-$(dirname "$(command -v monero-wallet-rpc 2>/dev/null || echo /opt/homebrew/bin/monero-wallet-rpc)")}"
BIN="$ROOT/target/debug/xmr-sol-swap"
PROGRAM_SO="$ROOT/onchain/target/deploy/xmr_sol_escrow.so"
PROGRAM_KEY="$ROOT/onchain/target/deploy/xmr_sol_escrow-keypair.json"
PRICE="${PRICE:-1500000000}"   # lamports per XMR (1.5 SOL)
ALICE_PORT=38083
BOB_PORT=38084
TOR_SOCKS="${TOR_SOCKS:-}"
MAKER_ONION="${MAKER_ONION:-}"
if [[ -n $TOR_SOCKS ]]; then
  export XSS_PROXY="socks5h://$TOR_SOCKS"
elif [[ -n $MAKER_ONION ]]; then
  echo "MAKER_ONION needs TOR_SOCKS"; exit 1
fi

if [[ -f "$PROGRAM_KEY" ]]; then
  PROGRAM_ID=$("$SOLANA_BIN/solana-keygen" pubkey "$PROGRAM_KEY")
else
  PROGRAM_ID=$(sed -n 's/^declare_id!("\([1-9A-HJ-NP-Za-km-z]*\)");$/\1/p' "$ROOT/onchain/programs/xmr-sol-escrow/src/lib.rs")
fi
PROGRAM_ID="${PROGRAM_ID_OVERRIDE:-$PROGRAM_ID}"
need_program_key() {
  [[ -f "$PROGRAM_KEY" && -f "$PROGRAM_SO" ]] ||
    { echo "no local build: run 'anchor keys sync && anchor build' in onchain/ first" >&2; exit 1; }
}
export XSS_SOLANA_RPC="$SOLANA_RPC" XSS_PROGRAM_ID="$PROGRAM_ID" XSS_MONERO_NETWORK=stagenet
# ATTEST_NODES replaces the whole list, e.g. when the wallets' node serves only SSL.
export XSS_MONERO_ATTEST_NODES="${ATTEST_NODES:-http://$STAGENET_NODE,$ATTEST_NODE}"
# Public RPCs are rate-limited: poll gently.
ALICE=(--data-dir "$DIR/alice" --keypair "$DIR/alice.json" --wallet-rpc "http://127.0.0.1:$ALICE_PORT/json_rpc" --poll-secs 10)
BOB=(--data-dir "$DIR/bob" --keypair "$DIR/bob.json" --wallet-rpc "http://127.0.0.1:$BOB_PORT/json_rpc" --poll-secs 10)

with_timeout() { local t=$1; shift; perl -e 'alarm shift; exec @ARGV' "$t" "$@"; }
solana() { "$SOLANA_BIN/solana" -u "$SOLANA_RPC" "$@"; }
wallet() { # port method [params]
  curl -sf -m 120 -X POST -H 'content-type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":\"0\",\"method\":\"$2\",\"params\":${3:-{\}}}" "http://127.0.0.1:$1/json_rpc"
}
field() { python3 -c 'import json,sys; r=json.load(sys.stdin)["result"]; print(r[sys.argv[1]])' "$1"; }
ensure_wallet() {
  wallet "$1" open_wallet '{"filename":"main","password":""}' | grep -q '"result"' ||
    wallet "$1" create_wallet '{"filename":"main","password":"","language":"English"}' >/dev/null
}
sol_balance() { solana balance --lamports "$("$SOLANA_BIN/solana-keygen" pubkey "$DIR/$1.json")" | awk '{print $1}'; }
xmr_balance() { # port -> "balance unlocked" in piconero, after a refresh
  ensure_wallet "$1"
  wallet "$1" refresh >/dev/null || true
  wallet "$1" get_balance '{"account_index":0}' |
    python3 -c 'import json,sys; r=json.load(sys.stdin)["result"]; print(r["balance"], r["unlocked_balance"])'
}

start_wallet() { # who port
  local pid="$DIR/wallet-$1.pid"
  if [[ -f "$pid" ]] && kill -0 "$(cat "$pid")" 2>/dev/null; then return; fi
  mkdir -p "$DIR/wallets-$1"
  nohup "$MONERO_BIN/monero-wallet-rpc" --stagenet --daemon-address "$STAGENET_NODE" --untrusted-daemon \
    ${TOR_SOCKS:+--proxy "$TOR_SOCKS" --daemon-ssl-allow-any-cert} \
    --rpc-bind-ip 127.0.0.1 --rpc-bind-port "$2" --disable-rpc-login --wallet-dir "$DIR/wallets-$1" \
    --non-interactive --log-level 0 --log-file "$DIR/wallet-$1.log" >/dev/null 2>&1 &
  echo $! >"$pid"
  for _ in $(seq 1 60); do wallet "$2" get_version >/dev/null 2>&1 && return; sleep 1; done
  echo "monero-wallet-rpc for $1 did not start; see $DIR/wallet-$1.log"; exit 1
}
up() { start_wallet alice $ALICE_PORT; start_wallet bob $BOB_PORT; }

status() {
  up
  local a b
  printf 'program   %s on %s\n' "$PROGRAM_ID" "$SOLANA_RPC"
  solana program show "$PROGRAM_ID" --keypair "$DIR/alice.json" >/dev/null 2>&1 && echo "          deployed" || echo "          not deployed yet"
  for who in alice:$ALICE_PORT bob:$BOB_PORT; do
    local name=${who%%:*} port=${who##*:}
    ensure_wallet "$port"
    a=$("$SOLANA_BIN/solana-keygen" pubkey "$DIR/$name.json")
    b=$(wallet "$port" get_address '{"account_index":0}' | field address)
    read -r bal unl <<<"$(xmr_balance "$port")"
    printf '%-5s SOL %s  (%s lamports)\n      XMR %s  (%s piconero, %s unlocked)\n' \
      "$name" "$a" "$(sol_balance "$name")" "$b" "$bal" "$unl"
  done
}

swap() { # sell|buy xmr
  local mode=$1 xmr=$2 maker taker maker_args taker_cmd sol run port at
  sol=$(python3 -c 'import sys; from decimal import Decimal; print(int(Decimal(sys.argv[1]) * int(sys.argv[2])))' "$xmr" "$PRICE")
  run="$DIR/runs/$(date +%Y%m%d-%H%M%S)-$mode"; mkdir -p "$run"
  port=$((17000 + RANDOM % 1000))
  up
  if [[ $mode == sell ]]; then
    maker=alice; taker=bob
    maker_args=("${ALICE[@]}" --only-buy-xmr)
    taker_cmd=(sell-xmr "${BOB[@]}" --min-receive "$sol")
  else
    maker=bob; taker=alice
    maker_args=("${BOB[@]}" --only-sell-xmr)
    taker_cmd=(buy-xmr "${ALICE[@]}" --max-pay "$sol")
  fi
  at="127.0.0.1:$port"
  if [[ -n $MAKER_ONION ]]; then
    # Behind the onion service every taker arrives from 127.0.0.1.
    port=7070; at="$MAKER_ONION:7070"
    maker_args+=(--max-per-peer 0 --negotiations-per-minute 0)
  fi
  echo "== before"; status | tee "$run/before.txt"
  "$BIN" maker "${maker_args[@]}" --listen "127.0.0.1:$port" --price "$PRICE" >"$run/maker.log" 2>&1 &
  local maker_pid=$!
  trap 'kill '"$maker_pid"' 2>/dev/null || true' EXIT
  sleep 3
  echo "== swap: $taker ${mode}s $xmr XMR for $sol lamports, maker at $at (logs in $run)"
  with_timeout 21600 "$BIN" "${taker_cmd[@]}" --maker "$at" \
    --maker-id "$("$BIN" --data-dir "$DIR/$maker" identity)" --xmr "$xmr" 2>&1 | tee "$run/taker.log"
  # The maker finishes on its own: it sweeps the XMR or settles the SOL. A swap
  # that ended before the maker agreed to it left the maker nothing to finish.
  if grep -q "terms agreed with taker" "$run/maker.log"; then
    for _ in $(seq 1 720); do grep -q "finished" "$run/maker.log" && break; sleep 10; done
    grep "finished" "$run/maker.log" || { echo "maker did not finish; see $run/maker.log"; exit 1; }
  else
    echo "the maker agreed to no swap"
  fi
  echo "== after"; status | tee "$run/after.txt"
  grep -q "^outcome: Swapped" "$run/taker.log" || { echo "the swap did not go through; see $run"; exit 1; }
}

mkdir -p "$DIR"
case "$CMD" in
  setup)
    cargo build -q -p swap-cli --manifest-path "$ROOT/Cargo.toml"
    up
    for who in alice bob; do
      [[ -f "$DIR/$who.json" ]] || "$SOLANA_BIN/solana-keygen" new --no-bip39-passphrase --silent -o "$DIR/$who.json" >/dev/null
      port=$ALICE_PORT; [[ "$who" == bob ]] && port=$BOB_PORT
      ensure_wallet "$port"
      # The data directory derives from the Monero wallet (§14.1).
      "$BIN" --data-dir "$DIR/$who" init --wallet-rpc "http://127.0.0.1:$port/json_rpc" >/dev/null
    done
    status ;;
  airdrop) solana airdrop "${2:-2}" "$("$SOLANA_BIN/solana-keygen" pubkey "$DIR/alice.json")" ;;
  deploy)
    need_program_key
    if solana program show "$PROGRAM_ID" --keypair "$DIR/alice.json" >/dev/null 2>&1; then echo "already deployed: $PROGRAM_ID"; exit 0; fi
    solana program deploy "$PROGRAM_SO" --program-id "$PROGRAM_KEY" \
      --keypair "$DIR/alice.json" --upgrade-authority "$DIR/alice.json" ;;
  upgrade)
    need_program_key
    have=$(solana program show "$PROGRAM_ID" --keypair "$DIR/alice.json" | awk '/^Data Length:/ {print $3}')
    want=$(wc -c < "$PROGRAM_SO" | tr -d ' ')
    [[ -n "$have" ]] || { echo "program $PROGRAM_ID is not deployed; run deploy" >&2; exit 1; }
    # The program data account must be at least as large as the new build. The
    # runtime extends by at least 10 240 bytes at a time.
    if (( want > have )); then
      extra=$((want - have)); (( extra >= 10240 )) || extra=10240
      solana program extend "$PROGRAM_ID" "$extra" --keypair "$DIR/alice.json"
    fi
    solana program deploy "$PROGRAM_SO" --program-id "$PROGRAM_KEY" \
      --keypair "$DIR/alice.json" --upgrade-authority "$DIR/alice.json" ;;
  status) status ;;
  sell | buy) swap "$CMD" "${2:-0.05}" ;;
  down)
    for who in alice bob; do
      [[ -f "$DIR/wallet-$who.pid" ]] && kill "$(cat "$DIR/wallet-$who.pid")" 2>/dev/null || true
      rm -f "$DIR/wallet-$who.pid"
    done
    echo "wallet RPCs stopped" ;;
  *) sed -n '2,10p' "$0"; exit 1 ;;
esac
