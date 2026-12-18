#!/usr/bin/env bash
# End-to-end swap on the local stack (scripts/local-stack.sh up).
#
#   scripts/e2e.sh sell   # taker sells XMR for SOL (taker = Bob, maker = Alice)
#   scripts/e2e.sh buy    # taker buys XMR with SOL (taker = Alice, maker = Bob)
#   scripts/e2e.sh refund # Bob pays the upfront fee, then vanishes before locking
#                         # XMR; Alice must refund by herself after the lock
#                         # window (~23 min) and keeps the fee
#   scripts/e2e.sh recover-buy   # the taker (Alice) loses its swap files right
#                                # after locking SOL; `recover` finishes from the seed
#   scripts/e2e.sh recover-sell  # the taker (Bob) loses them right after
#                                # sending XMR; `recover` finishes from the seed
#   scripts/e2e.sh token-buy     # taker buys XMR with an SPL Token (6 decimals)
#   scripts/e2e.sh token-sell    # taker sells XMR for a Token-2022 token
#
# FRESH_SELLER=1 with sell or token-sell: the XMR seller has no SOL at all.
# E2E_BIN=path runs that binary instead of building the working tree.
# PRIVACY=private makes the taker ask for the privacy delays (§12.1): runs take
# up to 30 minutes longer.
#
# Wallet-rpc alice (18083) holds the SOL seller's Monero wallet, bob (18084)
# the XMR seller's. A background miner produces a regtest block every 2 s.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MODE="${1:-sell}"
WORK="${E2E_DIR:-$ROOT/.localstack/e2e}"
SOLANA_BIN="${SOLANA_BIN:-$HOME/.local/share/solana/install/active_release/bin}"
BIN="${E2E_BIN:-$ROOT/target/debug/xmr-sol-swap}"
XMR_AMOUNT=0.5
PRICE=1500000000           # 1.5 SOL per XMR
SOL_AMOUNT=750000000       # 0.75 SOL
PORT=$((17000 + RANDOM % 1000))

# Portable timeout (macOS has no coreutils `timeout` by default).
with_timeout() { local t=$1; shift; perl -e 'alarm shift; exec @ARGV' "$t" "$@"; }
rpc() { curl -sf -X POST -H 'content-type: application/json' -d "$2" "$1"; }
wallet() { rpc "http://127.0.0.1:$1/json_rpc" "{\"jsonrpc\":\"2.0\",\"id\":\"0\",\"method\":\"$2\",\"params\":${3:-{\}}}"; }
mine() { rpc http://127.0.0.1:18081/json_rpc "{\"jsonrpc\":\"2.0\",\"id\":\"0\",\"method\":\"generateblocks\",\"params\":{\"amount_of_blocks\":$1,\"wallet_address\":\"$2\"}}" >/dev/null; }
ensure_wallet() {
  wallet "$1" open_wallet '{"filename":"main","password":""}' | grep -q '"result"' ||
    wallet "$1" create_wallet '{"filename":"main","password":"","language":"English"}' >/dev/null
}
address_of() { ensure_wallet "$1"; wallet "$1" get_address '{"account_index":0}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["result"]["address"])'; }
daemon_height() { rpc http://127.0.0.1:18081/json_rpc '{"jsonrpc":"2.0","id":"0","method":"get_info"}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["result"]["height"])'; }
xmr_balance() { # waits until the wallet is synced to the daemon, then prints its balance
  ensure_wallet "$1"
  for _ in $(seq 1 30); do
    wallet "$1" refresh >/dev/null || true
    local wh; wh=$(wallet "$1" get_height | python3 -c 'import json,sys;print(json.load(sys.stdin).get("result",{}).get("height",0))')
    [[ "$wh" -ge "$(daemon_height)" ]] && break
    sleep 1
  done
  wallet "$1" get_balance '{"account_index":0}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["result"]["balance"])'
}
sol_balance() { "$SOLANA_BIN/solana" balance --lamports -u http://127.0.0.1:8899 "$1" | awk '{print $1}'; }
SPL() { "$SOLANA_BIN/spl-token" -u http://127.0.0.1:8899 "$@"; }
token_balance() { # owner -> base units (0 while the token account does not exist)
  local out
  out=$(SPL balance "$MINT" --owner "$1" ${TOKEN_FLAG[@]+"${TOKEN_FLAG[@]}"} 2>/dev/null) || out=0
  python3 -c 'import sys; from decimal import Decimal; print(int(Decimal(sys.argv[1]) * 10**6))' "${out:-0}"
}

FREE_KB=$(df -Pk "$ROOT" | awk 'NR == 2 {print $4}')
(( FREE_KB > 2 * 1024 * 1024 )) || { echo "less than 2 GB of free disk; the validator ledger grows ~2 GB/h"; exit 1; }
[[ -n "${E2E_BIN:-}" ]] || cargo build -q -p swap-cli --manifest-path "$ROOT/Cargo.toml"
rm -rf "$WORK"; mkdir -p "$WORK"
for who in alice bob; do
  "$SOLANA_BIN/solana-keygen" new --no-bip39-passphrase --silent -o "$WORK/$who.json" >/dev/null
  # FRESH_SELLER=1: the XMR seller (Bob) starts with no SOL at all and relies
  # on the gas top-up the maker pays with its lock (§8.1).
  [[ "$who" == bob && "${FRESH_SELLER:-0}" == 1 ]] ||
    "$SOLANA_BIN/solana" airdrop 10 "$("$SOLANA_BIN/solana-keygen" pubkey "$WORK/$who.json")" -u http://127.0.0.1:8899 >/dev/null
  # The data directory derives from the party's Monero wallet (§14.1).
  port=18083; [[ "$who" == bob ]] && port=18084
  ensure_wallet "$port"
  "$BIN" --data-dir "$WORK/$who" init --wallet-rpc "http://127.0.0.1:$port/json_rpc" >/dev/null
done
ALICE_SOL=$("$SOLANA_BIN/solana-keygen" pubkey "$WORK/alice.json")
BOB_SOL=$("$SOLANA_BIN/solana-keygen" pubkey "$WORK/bob.json")
ALICE_XMR=$(address_of 18083)
BOB_XMR=$(address_of 18084)
# A `recover-sell` before this run may have left outputs set aside: its seller,
# restored from the seed, cannot know them. Start from none, for check_no_frozen.
wallet 18084 incoming_transfers '{"transfer_type":"all"}' | python3 -c '
import json, sys
for t in json.load(sys.stdin)["result"].get("transfers", []):
    if t.get("frozen"):
        print(t["key_image"])' | while read -r image; do
  wallet 18084 thaw "{\"key_image\":\"$image\"}" >/dev/null
done

# Fund Bob's Monero wallet (coinbase unlocks after 60 blocks), then keep mining.
mine 70 "$BOB_XMR"
( while true; do mine 1 "$BOB_XMR" || true; sleep 2; done ) & MINER=$!
trap 'kill ${MINER:-} ${MAKER:-} 2>/dev/null || true; rm -rf "${SIGNERS:-}"' EXIT

# Per-party CLI options, as arrays so paths with spaces stay one argument.
# The regtest daemon doubles as the attester (L6), so every run decodes the
# XMR lock locally from a daemon queried directly.
COMMON=(--poll-secs 2 --monero-attest-node "http://127.0.0.1:18081")
export XSS_PRIVACY="${PRIVACY:-fast}"
ALICE=(--data-dir "$WORK/alice" --keypair "$WORK/alice.json" --wallet-rpc "http://127.0.0.1:18083/json_rpc" "${COMMON[@]}")
BOB=(--data-dir "$WORK/bob" --keypair "$WORK/bob.json" --wallet-rpc "http://127.0.0.1:18084/json_rpc" "${COMMON[@]}")

# Token modes: a 6-decimal mint held by Alice (the SOL-side seller).
TOKEN_FLAG=(); TOKEN_OPTS=""; MAKER_GAS=""
if [[ "$MODE" == token-* ]]; then
  TOKEN_PROGRAM=TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA
  if [[ "$MODE" == token-sell ]]; then TOKEN_FLAG=(--program-2022); TOKEN_PROGRAM=TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb; fi
  # spl-token parses a keypair path as a URI and refuses one with spaces.
  SIGNERS=$(mktemp -d); cp "$WORK/alice.json" "$SIGNERS/alice.json"; PAYER="$SIGNERS/alice.json"
  MINT=$(SPL create-token ${TOKEN_FLAG[@]+"${TOKEN_FLAG[@]}"} --decimals 6 --fee-payer "$PAYER" --mint-authority "$ALICE_SOL" \
    --output json | python3 -c 'import json,sys; print(json.load(sys.stdin)["commandOutput"]["address"])')
  SPL create-account "$MINT" --owner "$ALICE_SOL" --fee-payer "$PAYER" ${TOKEN_FLAG[@]+"${TOKEN_FLAG[@]}"} >/dev/null
  SPL mint "$MINT" 1000 --recipient-owner "$ALICE_SOL" --mint-authority "$PAYER" --fee-payer "$PAYER" ${TOKEN_FLAG[@]+"${TOKEN_FLAG[@]}"} >/dev/null
  TOKEN_OPTS="--token-mint $MINT --token-program $TOKEN_PROGRAM"
  MAKER_GAS="--gas-price $PRICE"   # lamports per XMR, to price a seller's gas top-up
  PRICE=150000000          # 150 tokens per XMR
  SOL_AMOUNT=75000000      # 75 tokens for 0.5 XMR
  echo "mint $MINT ($TOKEN_PROGRAM)"
fi

A0_SOL=$(sol_balance "$ALICE_SOL"); B0_SOL=$(sol_balance "$BOB_SOL")
if [[ "$MODE" == token-* ]]; then A0_TOK=$(token_balance "$ALICE_SOL"); B0_TOK=$(token_balance "$BOB_SOL"); fi
A0_XMR=$(xmr_balance 18083); B0_XMR=$(xmr_balance 18084)

# Coin control (§8.1) must give every output it set aside back to the wallet.
check_no_frozen() {
  ensure_wallet 18084
  wallet 18084 incoming_transfers '{"transfer_type":"all"}' | python3 -c '
import json, sys
frozen = [t for t in json.load(sys.stdin)["result"].get("transfers", []) if t.get("frozen")]
assert not frozen, f"{len(frozen)} outputs of the seller are still set aside"'
}

# Device loss: wait for `marker` in the taker's log, kill it and delete its
# whole data directory. Only the Monero wallet (its seed) and the Solana
# keypair survive: `init` rebuilds the directory from the wallet (§14.1) and
# `recover` finishes the swap from chain data.
lose_and_recover() { # who, marker
  for _ in $(seq 1 300); do grep -q "$2" "$WORK/taker.log" && break; sleep 1; done
  grep -q "$2" "$WORK/taker.log" || { echo "taker never reached: $2"; tail -20 "$WORK/taker.log"; exit 1; }
  kill -9 $TAKER; rm -rf "${WORK:?}/$1"
  echo "taker lost its whole data directory after: $2"
  local port=18084; [[ "$1" == alice ]] && port=18083
  "$BIN" --data-dir "$WORK/$1" init --wallet-rpc "http://127.0.0.1:$port/json_rpc" >/dev/null
  local args=("${BOB[@]}"); [[ "$1" == alice ]] && args=("${ALICE[@]}")
  with_timeout 900 "$BIN" recover "${args[@]}" 2>&1 | tee "$WORK/recover.log"
  grep -q "outcome: Swapped" "$WORK/recover.log" || { echo "recovery did not finish the swap"; exit 1; }
}

if [[ "$MODE" == recover-buy ]]; then
  MAKER_ID=$("$BIN" --data-dir "$WORK/bob" identity)
  "$BIN" maker "${BOB[@]}" --listen "127.0.0.1:$PORT" --price $PRICE --only-sell-xmr >"$WORK/maker.log" 2>&1 & MAKER=$!
  sleep 3
  "$BIN" buy-xmr "${ALICE[@]}" --maker "127.0.0.1:$PORT" --maker-id "$MAKER_ID" \
    --xmr $XMR_AMOUNT --max-pay $SOL_AMOUNT >"$WORK/taker.log" 2>&1 & TAKER=$!
  lose_and_recover alice "lock finalized"
elif [[ "$MODE" == recover-sell ]]; then
  MAKER_ID=$("$BIN" --data-dir "$WORK/alice" identity)
  "$BIN" maker "${ALICE[@]}" --listen "127.0.0.1:$PORT" --price $PRICE --only-buy-xmr >"$WORK/maker.log" 2>&1 & MAKER=$!
  sleep 3
  "$BIN" sell-xmr "${BOB[@]}" --maker "127.0.0.1:$PORT" --maker-id "$MAKER_ID" \
    --xmr $XMR_AMOUNT --min-receive $SOL_AMOUNT >"$WORK/taker.log" 2>&1 & TAKER=$!
  lose_and_recover bob "XMR lock relayed"
elif [[ "$MODE" == token-buy ]]; then
  MAKER_ID=$("$BIN" --data-dir "$WORK/bob" identity)
  "$BIN" maker "${BOB[@]}" $TOKEN_OPTS --listen "127.0.0.1:$PORT" --price $PRICE --only-sell-xmr >"$WORK/maker.log" 2>&1 & MAKER=$!
  sleep 3
  with_timeout 900 "$BIN" buy-xmr "${ALICE[@]}" $TOKEN_OPTS --maker "127.0.0.1:$PORT" --maker-id "$MAKER_ID" \
    --xmr $XMR_AMOUNT --max-pay $SOL_AMOUNT 2>&1 | tee "$WORK/taker.log"
elif [[ "$MODE" == token-sell ]]; then
  MAKER_ID=$("$BIN" --data-dir "$WORK/alice" identity)
  "$BIN" maker "${ALICE[@]}" $TOKEN_OPTS $MAKER_GAS --listen "127.0.0.1:$PORT" --price $PRICE --only-buy-xmr >"$WORK/maker.log" 2>&1 & MAKER=$!
  sleep 3
  with_timeout 900 "$BIN" sell-xmr "${BOB[@]}" $TOKEN_OPTS --maker "127.0.0.1:$PORT" --maker-id "$MAKER_ID" \
    --xmr $XMR_AMOUNT --min-receive $SOL_AMOUNT 2>&1 | tee "$WORK/taker.log"
elif [[ "$MODE" == sell ]]; then
  MAKER_ID=$("$BIN" --data-dir "$WORK/alice" identity)
  "$BIN" maker "${ALICE[@]}" --listen "127.0.0.1:$PORT" --price $PRICE --only-buy-xmr >"$WORK/maker.log" 2>&1 & MAKER=$!
  sleep 3
  with_timeout 900 "$BIN" sell-xmr "${BOB[@]}" --maker "127.0.0.1:$PORT" --maker-id "$MAKER_ID" \
    --xmr $XMR_AMOUNT --min-receive $SOL_AMOUNT 2>&1 | tee "$WORK/taker.log"
elif [[ "$MODE" == refund ]]; then
  MAKER_ID=$("$BIN" --data-dir "$WORK/alice" identity)
  "$BIN" maker "${ALICE[@]}" --listen "127.0.0.1:$PORT" --price $PRICE --only-buy-xmr >"$WORK/maker.log" 2>&1 & MAKER=$!
  sleep 3
  "$BIN" sell-xmr "${BOB[@]}" --maker "127.0.0.1:$PORT" --maker-id "$MAKER_ID" \
    --xmr $XMR_AMOUNT --min-receive $SOL_AMOUNT >"$WORK/taker.log" 2>&1 & TAKER=$!
  # The maker locks only once the fee is paid (§8.1): Bob vanishes after it.
  for _ in $(seq 1 300); do grep -q "upfront fee relayed" "$WORK/taker.log" && break; sleep 0.2; done
  grep -q "upfront fee relayed" "$WORK/taker.log" || { echo "taker never paid the fee"; tail -20 "$WORK/taker.log"; exit 1; }
  kill -9 $TAKER; echo "taker killed right after paying the upfront fee"
  for _ in $(seq 1 1500); do grep -q "finished" "$WORK/maker.log" && break; sleep 2; done
  grep -q "outcome=Refunded" "$WORK/maker.log" || { echo "maker did not refund"; tail -20 "$WORK/maker.log"; exit 1; }
  "$BIN" resume "${BOB[@]}" 2>&1 | tee -a "$WORK/taker.log" | grep -q "outcome: Aborted" || { echo "Bob did not abort"; exit 1; }
  kill $MAKER $MINER 2>/dev/null || true
  check_no_frozen
  A1_SOL=$(sol_balance "$ALICE_SOL"); B1_SOL=$(sol_balance "$BOB_SOL")
  python3 - "$A0_SOL" "$A1_SOL" "$B0_SOL" "$B1_SOL" <<'PY'
import sys
a0, a1, b0, b1 = map(int, sys.argv[1:])
print(f"Alice SOL  {a0} -> {a1}  ({a1 - a0:+})  (rent stays in the account until close)")
print(f"Bob   SOL  {b0} -> {b1}  ({b1 - b0:+})")
assert a0 - a1 < 10_000_000, "Alice got her SOL back (minus fees and account rent)"
assert b1 == b0, "Bob spent nothing"
print("E2E REFUND OK")
PY
  exit 0
else
  MAKER_ID=$("$BIN" --data-dir "$WORK/bob" identity)
  "$BIN" maker "${BOB[@]}" --listen "127.0.0.1:$PORT" --price $PRICE --only-sell-xmr >"$WORK/maker.log" 2>&1 & MAKER=$!
  sleep 3
  with_timeout 900 "$BIN" buy-xmr "${ALICE[@]}" --maker "127.0.0.1:$PORT" --maker-id "$MAKER_ID" \
    --xmr $XMR_AMOUNT --max-pay $SOL_AMOUNT 2>&1 | tee "$WORK/taker.log"
fi

# The maker finishes on its own; give it time to sweep / settle / close.
# With privacy delays its sweep alone may wait up to 30 minutes (§12.1).
MAKER_WAIT=120; [[ "$XSS_PRIVACY" == private ]] && MAKER_WAIT=1200
for _ in $(seq 1 $MAKER_WAIT); do grep -q "finished" "$WORK/maker.log" && break; sleep 2; done
grep -q "finished" "$WORK/maker.log" || { echo "maker did not finish"; tail -30 "$WORK/maker.log"; exit 1; }
sleep 6
kill $MAKER 2>/dev/null || true
mine 2 "$BOB_XMR"; kill $MINER 2>/dev/null || true; sleep 1   # include the sweep, then freeze the chain
A1_SOL=$(sol_balance "$ALICE_SOL"); B1_SOL=$(sol_balance "$BOB_SOL")
A1_XMR=$(xmr_balance 18083); B1_XMR=$(xmr_balance 18084)
# A seller restored from its seed alone cannot know what it had set aside.
[[ "$MODE" == recover-sell ]] || check_no_frozen

if [[ "$MODE" == token-* ]]; then
  A1_TOK=$(token_balance "$ALICE_SOL"); B1_TOK=$(token_balance "$BOB_SOL")
  python3 - "$A0_TOK" "$A1_TOK" "$B0_TOK" "$B1_TOK" "$A0_SOL" "$A1_SOL" "$A0_XMR" "$A1_XMR" <<'PY'
import sys
t_a0, t_a1, t_b0, t_b1, a0, a1, ax0, ax1 = map(int, sys.argv[1:])
tok, xmr = 75_000_000, 500_000_000_000
print(f"Alice token  {t_a0} -> {t_a1}  ({t_a1 - t_a0:+})")
print(f"Bob   token  {t_b0} -> {t_b1}  ({t_b1 - t_b0:+})")
print(f"Alice SOL    {a0} -> {a1}  ({a1 - a0:+})  (fees and rent)")
print(f"Alice XMR    {ax0} -> {ax1}  ({ax1 - ax0:+})")
assert t_a0 - t_a1 == tok, "Alice paid exactly the token amount"
assert t_b1 - t_b0 == tok, "Bob received exactly the token amount"
assert a0 - a1 < 20_000_000, "Alice spent at most 0.02 SOL on fees and rent"
assert ax1 - ax0 > xmr * 99 // 100, "Alice received the XMR"
print("E2E OK")
PY
  exit 0
fi

python3 - "$A0_SOL" "$A1_SOL" "$B0_SOL" "$B1_SOL" "$A0_XMR" "$A1_XMR" <<'PY'
import sys
a0, a1, b0, b1, ax0, ax1 = map(int, sys.argv[1:])
sol, xmr = 750_000_000, 500_000_000_000
print(f"Alice SOL  {a0} -> {a1}  ({a1 - a0:+})")
print(f"Bob   SOL  {b0} -> {b1}  ({b1 - b0:+})")
print(f"Alice XMR  {ax0} -> {ax1}  ({ax1 - ax0:+})")
assert a0 - a1 >= sol and a0 - a1 < sol + 10_000_000, "Alice paid the swap amount plus at most 0.01 SOL of fees"
assert b1 - b0 > sol - 10_000_000, "Bob received the SOL"
assert ax1 - ax0 > xmr * 99 // 100, "Alice received the XMR"
print("E2E OK")
PY
