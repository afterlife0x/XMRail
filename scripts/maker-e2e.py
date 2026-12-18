#!/usr/bin/env python3
"""The autonomous maker on the local stack (scripts/local-stack.sh up).

    scripts/maker-e2e.py            everything the maker does
    scripts/maker-e2e.py crashes    both parties die at every write and send
                                    (`crashes buy` or `crashes sell`: one half)
    scripts/maker-e2e.py failover   a standby takes over from the state mirror
    scripts/maker-e2e.py liars      one of three Solana RPCs lies to everybody
    scripts/maker-e2e.py cheats     buyers, sellers and nodes that try to take
                                    advantage (`cheats sellers`, `cheats node`,
                                    `cheats slow`: one part)

One maker trades both ways at the price of three mock sources, with two takers
at once, and its Solana key in a signer process. Checks pricing, capacity,
splitting, pausing, reloading, outages, price jumps, two crashes, choosing
among makers, the metrics, an unexplained loss and draining.
With `crashes`, a purchase (part of which pays a third party) and a sale in
which the maker and the taker each die once at every crash point they pass
(crates/swap-solana/src/fault.rs), and are started again: both swaps must end
well, with every coin sent once.
With `failover`, the maker dies with its XMR lock sent and not mined, and a new
data directory takes over as docs/MAKER.md says: from a mirror that is up to
date, from one that is behind, and from one that lacks the swap.
With `liars`, the first Solana RPC of the maker and of the takers shows false
clocks and escrows (scripts/lying-rpc.py): a purchase, a sale and a recovery
from the seed must go as if it did not.
With `cheats` (scripts/cheating-proxy.py): buyers that agree and vanish must not
keep the maker's only output from the next one; one that hands in its lock and
then moves its SOL away must not keep it for more than seconds; sellers that
agree and never hand in the fee, or hand in one whose input they spent, must not
keep the maker's SOL from the next one; and a Monero node that hides a seller's
XMR lock must not get a second one signed. A seller whose wallet answers more
slowly than the maker waits for a quote request, and a buyer whose wallet
answers every call late, must still be served.
E2E_BIN=path tests that binary instead of building the working tree.

It starts its own wallets and mines a block every 2 seconds meanwhile.
"""
import json
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORK = Path(os.environ.get("E2E_DIR", ROOT / ".localstack" / "maker"))
BIN = os.environ.get("E2E_BIN", str(ROOT / "target/debug/xmr-sol-swap"))
SOLANA_BIN = Path(os.environ.get("SOLANA_BIN", Path.home() / ".local/share/solana/install/active_release/bin"))
SOLANA, DAEMON = "http://127.0.0.1:8899", "http://127.0.0.1:18081"
BASE = 21000 + random.randrange(1000) * 10
CHEAT = BASE + 10000
WALLET_PORT = {"maker": BASE + 1, "alice": BASE + 2, "carol": BASE + 3, "joint": BASE + 7}
PEOPLE = ["maker", "alice", "carol"]
FEEDS, METRICS, LISTEN, DESCRIPTOR, RIVAL = BASE + 4, BASE + 5, BASE + 6, BASE + 8, BASE + 9
LIAR = BASE
XMR = 10**12
MODE = sys.argv[1] if len(sys.argv) > 1 else "all"
CRASHES = MODE == "crashes"
CRASHED = 137
processes = []
# Whose wallet is asked through a dishonest node, and on which port.
CHEATED = {}
WALLETS = {}


def say(text):
    print(f"[{time.strftime('%H:%M:%S')}] {text}", flush=True)


def check(condition, what):
    if not condition:
        raise AssertionError(what)
    say(f"ok: {what}")


def wait(what, probe, secs):
    end = time.time() + secs
    while time.time() < end:
        found = probe()
        if found:
            return found
        time.sleep(1)
    raise AssertionError(f"timed out after {secs} s: {what}")


def rpc(url, method, params=None):
    body = json.dumps({"jsonrpc": "2.0", "id": "0", "method": method, "params": params or {}}).encode()
    request = urllib.request.Request(url + "/json_rpc", body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=120) as r:
        answer = json.load(r)
    if "error" in answer:
        raise RuntimeError(f"{method}: {answer['error']}")
    return answer["result"]


def wallet(who, method, params=None):
    return rpc(f"http://127.0.0.1:{WALLET_PORT[who]}", method, params)


def reachable(who):
    try:
        return wallet(who, "get_version")
    except (OSError, RuntimeError):
        return None


def spawn(name, args, log=None, env=None):
    out = open(log or WORK / f"{name}.log", "ab")
    p = subprocess.Popen([str(a) for a in args], stdout=out, stderr=subprocess.STDOUT, env={**os.environ, **(env or {})})
    processes.append(p)
    return p


def stop_all():
    for p in processes:
        if p.poll() is None:
            p.kill()


def solana(*args):
    return subprocess.run([str(SOLANA_BIN / "solana"), "-u", SOLANA, *args], check=True, capture_output=True,
                          text=True).stdout.strip()


def address(who):
    return subprocess.run([str(SOLANA_BIN / "solana-keygen"), "pubkey", str(WORK / f"{who}.json")], check=True,
                          capture_output=True, text=True).stdout.strip()


def lamports(who):
    return int(solana("balance", "--lamports", address(who)).split()[0])


def client(who):
    solana_rpcs = [f"http://127.0.0.1:{LIAR}", SOLANA, SOLANA.replace("127.0.0.1", "localhost")]
    return ["--data-dir", WORK / who, "--keypair", WORK / f"{who}.json",
            "--wallet-rpc", f"http://127.0.0.1:{CHEATED.get(who) or WALLET_PORT[who]}/json_rpc",
            "--poll-secs", "2", "--monero-attest-node", DAEMON,
            *(["--solana-rpc", ",".join(solana_rpcs)] if MODE == "liars" else []),
            *(["--solana-rpc", f"http://127.0.0.1:{LIAR}"] if MODE == "cheats" and who == "maker" else [])]


def ctl(*command, fails=False, who="maker"):
    r = subprocess.run([BIN, "maker-ctl", "--data-dir", str(WORK / who), *command], capture_output=True, text=True)
    if fails:
        assert r.returncode != 0, f"maker-ctl {command} should fail"
        return r.stderr
    assert r.returncode == 0, f"maker-ctl {command}: {r.stderr}"
    return r.stdout


def status():
    return json.loads(ctl("status"))


def feeds(**state):
    path = WORK / "feeds.json"
    path.with_suffix(".tmp").write_text(json.dumps(state))
    path.with_suffix(".tmp").rename(path)


def all_at(rate):
    feeds(sol=50.0, kraken=rate, bitfinex=rate * 1.001, coingecko=rate * 0.999)


def configure(base_bps=50, max_open_xmr=20, extra="", outputs=0):
    (WORK / "maker.toml").write_text(f"""
[quotes]
max_xmr = "4"
[feeds]
refresh_secs = 2
max_age_secs = 6
aggregator_max_age_secs = 6
endpoints = {{ kraken = "http://127.0.0.1:{FEEDS}", bitfinex = "http://127.0.0.1:{FEEDS}", coingecko = "http://127.0.0.1:{FEEDS}" }}
[price]
jump_cooldown_secs = 15
jump_window_secs = 10
[spread]
base_bps = {base_bps}
[risk]
max_open_xmr = "{max_open_xmr}"
max_open_asset = 100_000_000_000
{"max_open_per_address = 20" if CRASHES else ""}
[float]
outputs = {outputs}
output_xmr = "4"
[rebalance]
trigger = 0.79
command = ["/bin/sh", "-c", "echo \\"$0 $1\\" >> '{WORK}/rebalance.txt'"]
{extra}
""")


def start_signer():
    ready = WORK / "signer.sock"
    ready.unlink(missing_ok=True)
    p = spawn("signer", [BIN, "signer", "--keypair", WORK / "maker.json", "--socket", ready, "--max-lock",
                         30 * 10**9, "--max-locked-per-hour", 100 * 10**9])
    wait("the signer starts", ready.exists, 20)
    return p


def maker_command():
    ours = [a for a in client("maker") if a not in ("--keypair", WORK / "maker.json")]
    return [BIN, "maker", *ours, "--signer-socket", WORK / "signer.sock", "--config", WORK / "maker.toml",
            "--listen", f"127.0.0.1:{LISTEN}", "--metrics-listen", f"127.0.0.1:{METRICS}",
            "--descriptor-listen", f"127.0.0.1:{DESCRIPTOR}", "--max-per-peer", "0", "--negotiations-per-minute", "0",
            "--mirror-dir", WORK / "mirror", "--joint-wallet-rpc",
            f"http://127.0.0.1:{WALLET_PORT['joint']}/json_rpc", "--log-format", "json"]


def start_maker(*more):
    log = WORK / "maker.log"
    before = log.read_text().count("maker ready") if log.exists() else 0
    p = spawn("maker", [*maker_command(), *more])
    wait("the maker starts", lambda: log.read_text().count("maker ready") > before or p.poll() is not None, 60)
    assert p.poll() is None, f"the maker stopped: {log.read_text()[-2000:]}"
    return p


def taker(who, direction, xmr, limit, log, makers=None, data=None):
    flag = "--max-pay" if direction == "buy-xmr" else "--min-receive"
    makers = makers or ["--maker", f"127.0.0.1:{LISTEN}", "--maker-id", MAKER_ID]
    ours = [WORK / data if data and a == WORK / who else a for a in client(who)]
    return spawn(who, [BIN, direction, *ours, *makers, "--xmr", xmr, flag, limit], WORK / log)


def refused(who, direction, xmr, limit, why, makers=None):
    log = WORK / "refused.log"
    log.write_text("")
    p = taker(who, direction, xmr, limit, "refused.log", makers)
    assert p.wait(60) != 0, f"{direction} {xmr} should be refused"
    text = log.read_text()
    check(why in text, f"{direction} of {xmr} XMR refused: {why!r}" if why in text else f"unexpected refusal: {text[-600:]}")


def finishes(p, log, secs=400):
    wait(f"{log} ends", lambda: p.poll() is not None, secs)
    text = (WORK / log).read_text()
    assert "outcome: Swapped" in text, f"{log}: {text[-1500:]}"


def maker_log():
    return (WORK / "maker.log").read_text()


def events():
    r = subprocess.run([BIN, "events", "--data-dir", str(WORK / "maker"), "--format", "json"], check=True,
                       capture_output=True, text=True)
    return [json.loads(line) for line in r.stdout.splitlines()]


def http(path, port=None):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port or METRICS}{path}", timeout=10) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def quoting(side="buy_xmr"):
    return status()[side]["quoting"]


def own_wallet(who):
    # The client switches to joint wallets: ours must be open to ask about it.
    wallet(who, "open_wallet", {"filename": "main", "password": ""})
    wallet(who, "refresh")


def frozen(who="maker"):
    own_wallet(who)
    return [t for t in wallet(who, "incoming_transfers", {"transfer_type": "all"}).get("transfers", [])
            if t["frozen"] and not t["spent"]]


def unlocked(who):
    own_wallet(who)
    return wallet(who, "get_balance", {"account_index": 0})["unlocked_balance"]


def start_wallet(who, directory=None):
    monero = os.environ.get("MONERO_BIN") or os.path.dirname(shutil.which("monero-wallet-rpc") or
                                                            "/opt/homebrew/opt/monero/bin/monero-wallet-rpc")
    directory = WORK / (directory or f"w-{who}")
    directory.mkdir()
    p = spawn(f"wallet-{who}", [f"{monero}/monero-wallet-rpc", "--rpc-bind-ip", "127.0.0.1", "--rpc-bind-port",
                                WALLET_PORT[who], "--disable-rpc-login", "--wallet-dir", directory, "--daemon-address",
                                "127.0.0.1:18081", "--trusted-daemon", "--non-interactive", "--log-level", "0",
                                "--allow-mismatched-daemon-version"])
    WALLETS[who] = p
    return p


def setup():
    if not os.environ.get("E2E_BIN"):
        faults = ["--features", "fault-injection"] if CRASHES else []
        subprocess.run(["cargo", "build", "-q", "-p", "swap-cli", "--manifest-path", str(ROOT / "Cargo.toml"), *faults],
                       check=True)
    shutil.rmtree(WORK, ignore_errors=True)
    WORK.mkdir(parents=True)
    for who in WALLET_PORT:
        start_wallet(who)
    addresses = {}
    for who in PEOPLE:
        wait(f"the wallet-rpc of {who}", lambda: reachable(who), 60)
        wallet(who, "create_wallet", {"filename": "main", "password": "", "language": "English"})
        addresses[who] = wallet(who, "get_address", {"account_index": 0})["address"]
        subprocess.run([str(SOLANA_BIN / "solana-keygen"), "new", "--no-bip39-passphrase", "--silent", "-o",
                        str(WORK / f"{who}.json")], check=True, capture_output=True)
        solana("airdrop", "150" if who == "maker" else "60", address(who))
        subprocess.run([BIN, "--data-dir", str(WORK / who), "init", "--wallet-rpc",
                        f"http://127.0.0.1:{WALLET_PORT[who]}/json_rpc"], check=True, capture_output=True)
    # Alice mines, and gives the maker its whole float in one output. One that
    # dies while negotiating needs more: each swap left behind holds one.
    float_outputs = [4 * XMR] * 10 if CRASHES else [24 * XMR]
    rpc(DAEMON, "generateblocks", {"amount_of_blocks": 75, "wallet_address": addresses["alice"]})
    wallet("alice", "refresh")
    destinations = [{"address": addresses["maker"], "amount": a} for a in float_outputs]
    if CRASHES:
        # Two outputs, so that the seller pays the fee from one and locks from
        # the other: the fast path, with its outputs set aside (§8.1).
        destinations += [{"address": addresses["carol"], "amount": a} for a in [6 * XMR // 10, 2 * XMR // 10]]
    wallet("alice", "transfer", {"destinations": destinations, "account_index": 0})
    miner = f"""
import json, time, urllib.request
while True:
    body = json.dumps({{"jsonrpc": "2.0", "id": "0", "method": "generateblocks",
                        "params": {{"amount_of_blocks": 1, "wallet_address": "{addresses['alice']}"}}}}).encode()
    try:
        urllib.request.urlopen(urllib.request.Request("{DAEMON}/json_rpc", body), timeout=30).read()
    except OSError:
        pass
    time.sleep(2)
"""
    mining = spawn("miner", [sys.executable, "-c", miner])
    all_at(6.0)
    spawn("feeds", [sys.executable, ROOT / "scripts/mock-feeds.py", FEEDS, WORK / "feeds.json"])
    configure()
    return mining


def main():
    global MAKER_ID
    setup()
    MAKER_ID = subprocess.run([BIN, "--data-dir", str(WORK / "maker"), "identity"], check=True, capture_output=True,
                              text=True).stdout.strip()

    say("— prices and quotes")
    signer = start_signer()
    maker = start_maker()
    wait("the maker's XMR to unlock", lambda: (status()["inventory"] or {}).get("xmr_spendable_outputs", 0) >= 1, 120)
    s = status()
    check(s["buy_xmr"]["quoting"] and s["sell_xmr"]["quoting"], "quotes both ways")
    check(abs(s["price"]["asset_per_xmr"] - 6.0) < 0.01, "at the median of the sources")
    check(s["inventory"]["xmr_owned"].startswith("24"), "and knows its 24 XMR")
    refused("alice", "buy-xmr", "5", 10**12, "amount outside the maker's limits")
    refused("alice", "buy-xmr", "2", 12 * 10**9, "quote asks")  # at the market price: below the spread

    say("— one output funds one swap")
    sol = lamports("maker")
    first = taker("alice", "buy-xmr", "2", 13 * 10**9, "buy1.log")
    wait("the maker signs its lock", lambda: "outputs set aside" in maker_log(), 60)
    refused("carol", "buy-xmr", "2", 13 * 10**9, "cannot fund this swap now")
    check(quoting("sell_xmr"), "sales go on meanwhile")
    ctl("pause", "sell-xmr")
    refused("carol", "sell-xmr", "1", 1, "not quoting this right now")
    check(not quoting("sell_xmr") and quoting("buy_xmr"), "paused one way only")
    ctl("resume", "sell-xmr")
    finishes(first, "buy1.log")
    wait("the maker is paid", lambda: '"outcome":"Swapped"' in maker_log(), 120)
    paid = lamports("maker") - sol
    # 12 SOL at the market price, plus 50 (base) + 15 (size) + 25 (option) bps.
    check(12.10 * 10**9 < paid < 12.12 * 10**9, f"the buyer paid the spread: {paid / 1e9} SOL for 2 XMR")
    check(not frozen(), "nothing stays set aside")

    say("— reloading")
    configure(base_bps=150, outputs=3)
    ctl("reload")
    refused("carol", "buy-xmr", "2", 12 * 10**9, "quote asks")
    check(status()["buy_xmr"]["last_quote_bps"]["base"] == 150, "the next quote uses the new spread")
    configure(max_open_xmr=1)
    check("never be served" in ctl("reload", fails=True), "an impossible cap is refused")
    configure(extra='[cold]\nsol_address = "11111111111111111111111111111112"\nmax_lamports = 1_000_000_000')
    check("restart" in ctl("reload", fails=True), "where funds go never changes while running")
    (WORK / "screen.txt").write_text(f"# 2026-12-01\n{address('carol')}\n")
    configure(base_bps=150, outputs=3, extra=f'[screen]\nfile = "{WORK}/screen.txt"')
    ctl("reload")
    refused("carol", "buy-xmr", "1", 10**12, "not quoting this right now")
    configure(base_bps=150, outputs=3)
    maker.send_signal(signal.SIGHUP)
    wait("SIGHUP reloads", lambda: "configuration reloaded" in maker_log(), 20)
    check(status()["buy_xmr"]["last_quote_bps"]["base"] == 150, "a refused reload changes nothing")

    say("— several outputs fund several swaps")
    wait("the change unlocks", lambda: status()["inventory"]["xmr_spendable_outputs"] >= 1, 120)
    answer = wait("a split", lambda: (a := ctl("split-outputs")) and ("split off" in a) and a, 120)
    # The change is an output too: two new ones make the three asked for.
    check("split off 2 outputs" in answer, "splits off the outputs missing")
    # Two readings while nothing of it is mined or unlocked: not a loss.
    wait("the new outputs unlock", lambda: status()["inventory"]["xmr_spendable_outputs"] >= 3, 180)
    check("breaker" not in maker_log(), "splitting does not look like a theft")
    both = [(taker("alice", "buy-xmr", "2", 13 * 10**9, "buy2.log"), "buy2.log"),
            (taker("carol", "buy-xmr", "3", 20 * 10**9, "buy3.log"), "buy3.log")]
    for p, log in both:
        finishes(p, log)
    check(True, "two buys at once")

    say("— funds on their way")
    said = wait("the maker says that XMR runs low", lambda: (WORK / "rebalance.txt").exists() and
                (WORK / "rebalance.txt").read_text(), 60)
    check(said.startswith("xmr ") and said.count("\n") == 1, f"the rebalance command ran once: {said.strip()}")
    refused("carol", "buy-xmr", "1", 1, "quote asks")
    dear = status()["buy_xmr"]["last_quote_bps"]["skew"]
    ctl("incoming", "--xmr", "5")
    refused("carol", "buy-xmr", "1", 1, "quote asks")
    check(status()["buy_xmr"]["last_quote_bps"]["skew"] < dear, "XMR on its way lowers the price of XMR")
    ctl("incoming")
    check(status()["incoming"]["piconero"] == 0, "and is forgotten when told so")

    say("— a sale")
    wait("alice's outputs unlock", lambda: unlocked("alice") > 2 * XMR, 60)
    p = taker("alice", "sell-xmr", "1", 1, "sell1.log")
    finishes(p, "sell1.log")

    say("— outages")
    feeds(sol=50.0, kraken=None, bitfinex=None, coingecko=6.0)
    wait("quoting stops without two sources", lambda: not quoting(), 30)
    code, body = http("/readyz")
    check(code == 503 and "usable price sources" in body, "and /readyz says why")
    refused("carol", "buy-xmr", "1", 10**12, "not quoting this right now")
    feeds(sol=50.0, kraken=6.0, bitfinex=None, coingecko=6.0)
    wait("quoting resumes with two", quoting, 30)
    feeds(sol=50.0, kraken=3.0, bitfinex=6.0, coingecko=6.01)
    time.sleep(8)
    s = status()["price"]
    check(abs(s["asset_per_xmr"] - 6.0) < 0.05 and "far" in s["sources"]["kraken"], "a wrong source is left out")
    all_at(6.0)
    time.sleep(6)
    all_at(6.6)
    wait("a 10 % jump stops quoting", lambda: not quoting(), 20)
    wait("until it settles", quoting, 60)

    signer.kill()
    wait("quoting stops without a signer", lambda: not quoting() and not quoting("sell_xmr"), 60)
    signer = start_signer()
    wait("and goes on with it", quoting, 60)

    say("— a crash with a signed lock, and one with the XMR sent")
    marks = maker_log().count("outputs set aside")
    p = taker("carol", "buy-xmr", "1", 10 * 10**9, "buy4.log")
    wait("the maker signs its lock", lambda: maker_log().count("outputs set aside") > marks, 120)
    maker.send_signal(signal.SIGKILL)
    maker.wait()
    maker = start_maker()
    finishes(p, "buy4.log")
    relayed = maker_log().count("XMR lock relayed")
    wait("the buy ends for the maker", lambda: not status()["swaps_open"], 200)
    p = taker("carol", "buy-xmr", "1", 10 * 10**9, "buy5.log")
    wait("the maker sends the XMR", lambda: maker_log().count("XMR lock relayed") > relayed, 120)
    maker.send_signal(signal.SIGKILL)
    maker.wait()
    maker = start_maker()
    finishes(p, "buy5.log")
    wait("the buy ends for the maker", lambda: not status()["swaps_open"], 200)
    check(not frozen(), "nothing stays set aside after the crashes")

    say("— choosing among makers")
    told = json.loads(subprocess.run([BIN, "descriptor", "--maker", f"127.0.0.1:{LISTEN}", "--maker-id", MAKER_ID],
                                     check=True, capture_output=True, text=True).stdout)
    buys, sells = told["offers"]
    dear, cheap = ({p["xmr"]: p["amount"] / 1e9 for p in side["prices"]}[XMR] for side in (buys, sells))
    market = status()["price"]["asset_per_xmr"]
    check(buys["open"] and sells["open"] and 0.95 * market < cheap < market < dear < 1.05 * market,
          f"the descriptor tells prices around the market's: {cheap} < {market} < {dear}")
    over_http = json.loads(http("/v1/descriptor", DESCRIPTOR)[1])
    check(json.loads(over_http["payload"])["maker"] == told["maker"] and http("/metrics", DESCRIPTOR)[0] == 404,
          "the same over HTTP, and nothing else there")
    # Carol makes a market too, at a worse price.
    rival = spawn("rival", [BIN, "maker", *client("carol"), "--price", 5 * 10**9, "--listen", f"127.0.0.1:{RIVAL}",
                            "--upfront-fee", "0"])
    wait("a second maker starts", lambda: "maker ready" in (WORK / "rival.log").read_text(), 60)
    wait("and knows its funds", lambda: json.loads(ctl("status", who="carol"))["inventory"], 60)
    rival_id = subprocess.run([BIN, "--data-dir", str(WORK / "carol"), "identity"], check=True, capture_output=True,
                              text=True).stdout.strip()
    subprocess.run([str(SOLANA_BIN / "solana-keygen"), "new", "--no-bip39-passphrase", "--silent", "-o",
                    str(WORK / "list.json")], check=True, capture_output=True)
    (WORK / "makers.toml").write_text(f'''
[[makers]]
label = "gone"
identity = "{address("alice")}"
addresses = ["127.0.0.1:1"]
[[makers]]
label = "first"
identity = "{MAKER_ID}"
addresses = ["127.0.0.1:1", "127.0.0.1:{LISTEN}"]
[[makers]]
label = "rival"
identity = "{rival_id}"
addresses = ["127.0.0.1:{RIVAL}"]
''')
    signed = subprocess.run([BIN, "maker-list", "--key", str(WORK / "list.json"), "--makers", str(WORK / "makers.toml")],
                            check=True, capture_output=True, text=True).stdout
    (WORK / "makers.list").write_text(signed)
    from_list = lambda key: ["--maker-list", WORK / "makers.list", "--maker-list-key", key]
    refused("alice", "sell-xmr", "1", 1, "signature is invalid", from_list(address("maker")))
    refused("alice", "sell-xmr", "1", 10**12, "no maker gave a quote within your limits", from_list(address("list")))
    text = (WORK / "refused.log").read_text()
    check(all(x in text for x in ["gone", "first", "rival"]), "after asking all of them")
    # The better one turns Alice down at the last moment: the other serves her.
    (WORK / "screen.txt").write_text(f"# 2026-12-01\n{address('alice')}\n")
    configure(extra=f'[screen]\nfile = "{WORK}/screen.txt"')
    ctl("reload")
    wait("alice's outputs unlock", lambda: unlocked("alice") > 2 * XMR, 60)
    p = taker("alice", "sell-xmr", "1", 1, "sell3.log", from_list(address("list")))
    finishes(p, "sell3.log")
    text = (WORK / "sell3.log").read_text()
    check("did not agree" in text and text.index("did not agree") < text.index("taking its quote"),
          "the best maker backs out and the next one serves")
    ctl("drain", "--exit", who="carol")
    wait("the second maker exits", lambda: rival.poll() is not None, 300)
    configure()
    ctl("reload")

    say("— metrics")
    code, page = http("/metrics")
    families = ["quoting", "breaker_tripped", "price", "price_source_used", "quotes_total", "swaps_finished_total",
                "transactions_total", "inventory", "exposure", "exposure_limit", "persist_failures_total", "build_info"]
    missing = [f for f in families if f"# TYPE xss_maker_{f} " not in page]
    check(code == 200 and not missing, f"every family is there (missing: {missing})")
    check(http("/healthz")[0] == 200 and http("/readyz")[0] == 200, "healthy and ready")
    for secret in [address("maker"), address("alice"), str(WORK)]:
        assert secret not in page, "the metrics name nobody"

    say("— an unexplained loss")
    subprocess.run([str(SOLANA_BIN / "solana"), "-u", SOLANA, "transfer", "--from", str(WORK / "maker.json"),
                    "--fee-payer", str(WORK / "maker.json"), "--keypair", str(WORK / "maker.json"),
                    "--allow-unfunded-recipient", address("carol"), "20"], check=True, capture_output=True)
    wait("the balance breaker trips", lambda: "balance breaker" in maker_log(), 150)
    check(not quoting() and not quoting("sell_xmr"), "both directions stop")
    maker.send_signal(signal.SIGTERM)
    maker.wait()
    maker = start_maker()
    time.sleep(5)
    check(not quoting(), "a restart does not clear it")
    ctl("resume")
    wait("the operator does", quoting, 30)

    say("— draining")
    p = taker("alice", "sell-xmr", "1", 1, "sell2.log")
    wait("the sale is agreed", lambda: "terms agreed" in (WORK / "sell2.log").read_text(), 60)
    ctl("drain", "--exit")
    refused("carol", "buy-xmr", "1", 10**12, "not quoting this right now")
    finishes(p, "sell2.log")
    wait("the maker exits by itself", lambda: maker.poll() is not None, 300)
    check(maker.returncode == 0, "once its last swap is finished")
    check("panicked" not in maker_log(), "nothing panicked")
    check(all(json.loads(line) for line in maker_log().splitlines()), "the log is JSON throughout")

    say("— records")
    log = events()
    agreed = {e["swap"] for e in log if e["event"] == "agreed"}
    done = [e for e in log if e["event"] == "finished"]
    check(len(agreed) == 7 and {e["swap"] for e in done} == agreed and len(done) == 7, "seven swaps, each finished once")
    kinds = {e["event"] for e in log}
    check({"quote", "command", "breaker", "transfer", "rebalance", "screened"} <= kinds, f"of every kind: {sorted(kinds)}")
    check(address("carol") not in json.dumps(log), "and no taker's address")
    csv = subprocess.run([BIN, "events", "--data-dir", str(WORK / "maker")], check=True, capture_output=True, text=True).stdout
    rows = [line.split(",") for line in csv.splitlines()]
    edges = [int(r[9]) for r in rows if r[1] == "finished"]
    check(len(edges) == 7 and min(edges) > 0, f"every swap earned something: {edges} lamports")
    states = lambda d: {p.name: p.read_bytes() for p in (d / "swaps").glob("*.state")}
    check(states(WORK / "maker") == states(WORK / "mirror") and len(agreed) == len(states(WORK / "mirror")),
          "the mirror is the same as the original")
    say("MAKER E2E OK")


def listed(who):
    """The outcome of every swap on disk, by id."""
    r = subprocess.run([BIN, "--data-dir", str(WORK / who), "list"], check=True, capture_output=True, text=True)
    found = (re.match(r"(\w+) .* (?:lamports|units of \w+)  (in progress|\w+)", line) for line in r.stdout.splitlines())
    return {m[1]: m[2] for m in found}


class Revived(threading.Thread):
    """Starts `command()` again whenever it ends, until `over` says to stop."""

    def __init__(self, name, crashes, command, over):
        super().__init__(daemon=True)
        self.who, self.crashes, self.command, self.over = name, crashes, command, over
        self.process, self.stopped, self.error, self.starts = None, False, None, 0
        crashes.mkdir()
        self.start()

    def run(self):
        while not self.stopped:
            self.starts += 1
            self.process = spawn(self.who, self.command(), WORK / f"{self.crashes.name}.log",
                                 {"XSS_CRASH_DIR": str(self.crashes)})
            code = self.process.wait()
            try:
                if self.stopped or self.over(code):
                    return
            except Exception as e:
                self.error = e
                return
            time.sleep(1)

    def stop(self):
        self.stopped = True
        self.process.terminate()
        self.join()


def crashes():
    global MAKER_ID
    setup()
    MAKER_ID = subprocess.run([BIN, "--data-dir", str(WORK / "maker"), "identity"], check=True, capture_output=True,
                              text=True).stdout.strip()
    start_signer()
    own_wallet("alice")
    shop = wallet("alice", "create_address", {"account_index": 0, "label": "shop"})
    balance = lambda who: (own_wallet(who), wallet(who, "get_balance", {"account_index": 0})["balance"])[1]
    # What each direction must pass at least; `save`s come on top.
    buyer = ["submit-lock", "submitted-lock", "submit-ready", "submitted-ready", "submit-close"]
    # In the one sale that goes through, the maker dies right after saving the
    # seller's fee, before it sends it, and its driver sends it after the
    # restart. So the seller never gets M7 then, and `fee-sent` (maker) and
    # `fee-relayed` (seller) are not reached; the state is the same as at
    # `saved-alice-e-ft`. Nor is the maker's `submitted-lock`: when it comes
    # back from dying at the broadcast, the lock is on chain.
    seller = ["set-aside", "fee-signed", "handed-in-fee", "lock-relayed", "submit-claim", "submitted-claim"]
    maker_sells = ["set-aside", "lock-accepted", "lock-relayed", "released", "submit-claim", "submitted-claim"]
    maker_buys = ["save-alice-e-ft", "saved-alice-e-ft", "submit-lock", "submit-ready", "submit-close", "swept"]
    halves = [
        ("buy-xmr", "1", 10 * 10**9, maker_sells, [*buyer, "handed-in-lock", "payment-relayed"]),
        ("sell-xmr", "0.5", 1, maker_buys, seller),
    ]
    for direction, xmr, limit, maker_points, taker_points in halves:
        if len(sys.argv) > 2 and not direction.startswith(sys.argv[2]):  # `crashes buy` or `crashes sell` alone
            continue
        say(f"— {direction}, dying everywhere")
        wait("the taker's and the maker's XMR to unlock",
             lambda: unlocked("maker") > 2 * XMR and (direction == "buy-xmr" or unlocked("carol") > 0.6 * XMR), 200)
        before = {who: (balance(who), lamports(who)) for who in ["maker", "carol"]}
        known = set(listed("carol")) | set(listed("maker"))

        def must_not_end(code):
            if code == CRASHED:
                return False
            raise AssertionError(f"the maker ended with {code}: {(WORK / f'maker-{direction}.log').read_text()[-1500:]}")

        mine = lambda: {i: o for i, o in listed("carol").items() if i not in known}

        def command():
            if "in progress" in mine().values():
                return [BIN, "resume", *client("carol")]
            flag = "--max-pay" if direction == "buy-xmr" else "--min-receive"
            pay = ["--pay-to", shop["address"], "--pay-xmr", "0.3"] if direction == "buy-xmr" else []
            return [BIN, direction, *client("carol"), "--maker", f"127.0.0.1:{LISTEN}", "--maker-id", MAKER_ID,
                    "--xmr", xmr, flag, limit, *pay]

        maker = Revived("maker", WORK / f"maker-{direction}", maker_command, must_not_end)
        # A negotiation may fail while the maker is away: ask again. But not
        # when it dies after the end: that would buy once more.
        carol = Revived("carol", WORK / f"carol-{direction}", command, lambda _: "swapped" in mine().values())
        wait("the taker's swap ends", lambda: not carol.is_alive() or maker.error, 5400)
        assert not (carol.error or maker.error), carol.error or maker.error
        swaps = lambda who: [o for i, o in listed(who).items() if i not in known]
        wait("the maker's ends", lambda: maker.error or (swaps("maker") and "in progress" not in swaps("maker")), 400)
        assert not maker.error, maker.error
        maker.stop()
        for who, revived, points in [("maker", maker, maker_points), ("taker", carol, taker_points)]:
            died = sorted(f.name for f in revived.crashes.iterdir())
            check(not [p for p in points if p not in died], f"the {who} died {len(died)} times: {' '.join(died)}")
        done = list(mine().values())
        check(done.count("swapped") == 1, f"one swap went through (the taker's: {done})")
        time.sleep(5)
        after = {who: (balance(who), lamports(who)) for who in ["maker", "carol"]}
        moved = {who: [(a - b) / 10**u for a, b, u in zip(after[who], before[who], [12, 9])] for who in after}
        amount = float(xmr) * (1 if direction == "buy-xmr" else -1)
        paid = 0.3 if direction == "buy-xmr" else 0
        check(abs(moved["carol"][0] - amount + paid) < 0.01 and abs(moved["maker"][0] + amount) < 0.01,
              f"the XMR moved once: {moved}")
        if paid:
            own_wallet("alice")
            got = wallet("alice", "incoming_transfers", {"transfer_type": "all", "account_index": 0,
                                                         "subaddr_indices": [shop["address_index"]]})["transfers"]
            check([t["amount"] for t in got] == [3 * XMR // 10], "and the third party was paid once, to the piconero")
        check(abs(moved["carol"][1] + 6 * amount) < 0.2 and abs(moved["maker"][1] - 6 * amount) < 0.2, "and so did the SOL")
        check(not frozen() and not frozen("carol"), "nothing stays set aside")
    say("MAKER CRASHES OK")


def failover():
    global MAKER_ID
    mining = setup()
    MAKER_ID = subprocess.run([BIN, "--data-dir", str(WORK / "maker"), "identity"], check=True, capture_output=True,
                              text=True).stdout.strip()
    start_signer()
    maker = start_maker()

    def sent():
        own_wallet("maker")
        out = wallet("maker", "get_transfers", {"out": True, "pending": True, "pool": True})
        return {t["txid"] for kind in ("out", "pending", "pool") for t in out.get(kind, []) if t["type"] != "in"}

    for n, copy in enumerate(["up to date", "behind", "without the swap"]):
        say(f"— failover from a mirror that is {copy}")
        wait("the maker's XMR to unlock", lambda: (status()["inventory"] or {}).get("xmr_spendable_outputs", 0) >= 1, 200)
        known, before = set(listed("maker")), sent()
        agreed, relayed = maker_log().count("terms agreed"), maker_log().count("XMR lock relayed")
        p = taker("carol", "buy-xmr", "1", 10 * 10**9, f"buy{n}.log")
        wait("the terms are agreed", lambda: maker_log().count("terms agreed") > agreed, 60)
        mining.send_signal(signal.SIGSTOP)
        standby = WORK / f"standby{n}"
        if copy == "behind":
            shutil.copytree(WORK / "mirror/swaps", standby)
        wait("the maker sends the XMR", lambda: maker_log().count("XMR lock relayed") > relayed, 120)
        maker.send_signal(signal.SIGKILL)
        maker.wait()
        if copy != "behind":
            shutil.copytree(WORK / "mirror/swaps", standby)
        [this] = {f.stem for f in standby.glob("*.state")} - known
        if copy == "without the swap":
            (standby / f"{this}.state").unlink()

        # The old machine is gone. A new one, with the same wallet and key:
        (WORK / "maker").rename(WORK / f"dead{n}")
        (WORK / "mirror").rename(WORK / f"dead-mirror{n}")
        WALLETS["joint"].kill()
        WALLETS["joint"].wait()
        start_wallet("joint", f"w-joint{n}")
        wait("its wallet-rpc for joint wallets", lambda: reachable("joint"), 60)
        subprocess.run([BIN, "--data-dir", str(WORK / "maker"), "init", "--wallet-rpc",
                        f"http://127.0.0.1:{WALLET_PORT['maker']}/json_rpc"], check=True, capture_output=True)
        for f in standby.iterdir():
            shutil.copy2(f, WORK / "maker/swaps" / f.name)
        log = f"recover{n}.log"
        r = spawn("recover", [BIN, "recover", *client("maker")], WORK / log)
        wait("recover says what it found", lambda: "recovered" in (WORK / log).read_text(), 120)
        found = int(re.search(r"recovered (\d+) swap", (WORK / log).read_text())[1])
        check(found == (copy == "without the swap"), f"recover finds {found} swaps that the copy lacks")
        time.sleep(5)
        r.terminate()
        r.wait()
        maker = start_maker("--start-paused")
        check(not quoting() and not quoting("sell_xmr"), "the new maker starts paused")
        time.sleep(10)
        mining.send_signal(signal.SIGCONT)
        finishes(p, f"buy{n}.log")
        wait("the buy ends for the maker", lambda: not status()["swaps_open"], 200)
        check(listed("maker")[this] == "swapped", "the new maker finishes the swap")
        check(len(sent() - before) == 1, "and the XMR was sent once")
        check(not frozen(), "nothing stays set aside")
        ctl("resume")
        wait("it quotes again", lambda: quoting("sell_xmr"), 60)
    say("MAKER FAILOVER OK")


def liars():
    global MAKER_ID
    setup()
    spawn("liar", [sys.executable, ROOT / "scripts/lying-rpc.py", LIAR, SOLANA])
    MAKER_ID = subprocess.run([BIN, "--data-dir", str(WORK / "maker"), "identity"], check=True, capture_output=True,
                              text=True).stdout.strip()
    start_signer()
    start_maker()
    funded = lambda: (status()["inventory"] or {}).get("xmr_spendable_outputs", 0) >= 1
    wait("the maker's XMR to unlock", funded, 200)
    lies = lambda: (WORK / "liar.log").read_text().split()

    say("— one purchase and one sale")
    buy = taker("carol", "buy-xmr", "1", 10 * 10**9, "buy.log")
    sell = taker("alice", "sell-xmr", "0.5", 1, "sell.log")
    finishes(buy, "buy.log")
    finishes(sell, "sell.log")
    check(True, "both end well")

    say("— a recovery from the seed")
    wait("the maker's XMR to unlock", funded, 200)
    known = set(listed("carol"))
    p = taker("carol", "buy-xmr", "1", 10 * 10**9, "lost.log")
    wait("the SOL is locked", lambda: "lock finalized" in (WORK / "lost.log").read_text(), 120)
    p.kill()
    p.wait()
    [lost] = set(listed("carol")) - known
    (WORK / f"carol/swaps/{lost}.state").unlink()
    r = spawn("recover", [BIN, "recover", *client("carol")], WORK / "recover.log")
    finishes(r, "recover.log")
    check("recovered 1 swap(s)" in (WORK / "recover.log").read_text(), "recover finds the swap that one RPC disfigures")
    check(listed("carol")[lost] == "swapped", "and finishes it")
    wait("the swaps end for the maker", lambda: not status()["swaps_open"], 200)
    check(set(listed("maker").values()) == {"swapped"}, "every swap ends well for the maker")
    told = lies()
    check(told.count("clock") > 20 and told.count("escrow") > 20,
          f"after {told.count('clock')} false clocks and {told.count('escrow')} false escrows")
    say("MAKER LIARS OK")


def cheats():
    global MAKER_ID
    mining = setup()
    proxy = [sys.executable, ROOT / "scripts/cheating-proxy.py"]
    spawn("cheat-solana", [*proxy, "solana", LIAR, SOLANA, WORK])
    MAKER_ID = subprocess.run([BIN, "--data-dir", str(WORK / "maker"), "identity"], check=True, capture_output=True,
                              text=True).stdout.strip()
    start_signer()
    start_maker()
    text = lambda log: (WORK / log).read_text() if (WORK / log).exists() else ""
    outputs = lambda: (status()["inventory"] or {}).get("xmr_spendable_outputs", 0)
    CHEATED["alice"] = CHEAT
    spawn("cheat-monero", [*proxy, "monero", CHEAT, f"http://127.0.0.1:{WALLET_PORT['alice']}", WORK])
    wait("the proxy", lambda: subprocess.run(["nc", "-z", "127.0.0.1", str(CHEAT)]).returncode == 0, 20)

    def stops_at(p, log, line, secs=90):
        end = time.time() + secs
        while line not in text(log):
            assert p.poll() is None and time.time() < end, f"{log}: {text(log)[-1500:]}"
            time.sleep(0.02)
        p.send_signal(signal.SIGSTOP)

    if len(sys.argv) > 2:  # one of the later parts alone
        return {"sellers": lambda: false_sellers(text, stops_at), "node": lambda: hiding_node(text),
                "slow": lambda: (slow_wallet(text), slow_buyer(text, mining))}[sys.argv[2]]()

    say("— three buyers agree and vanish, and the maker has one output")
    wait("the maker's XMR to unlock", lambda: outputs() == 1, 200)
    ghosts = []
    for i in range(3):
        shutil.copytree(WORK / "carol", WORK / f"ghost{i}")
        ghosts.append(taker("carol", "buy-xmr", "1", 10 * 10**9, f"ghost{i}.log", data=f"ghost{i}"))
        stops_at(ghosts[i], f"ghost{i}.log", "terms agreed with maker")
    check(not frozen() and not listed("maker"), "they cost the maker nothing")
    buy = taker("alice", "buy-xmr", "1", 10 * 10**9, "buy.log")
    finishes(buy, "buy.log")
    check(True, "and the next buyer is served at once")
    for p in ghosts:
        p.kill()

    say("— a buyer hands in its lock and moves its SOL away")
    wait("the maker's XMR to unlock", lambda: outputs() == 1, 200)
    (WORK / "hold").touch()
    simulated = text("cheat-solana.log").count("simulated")
    thief = taker("carol", "buy-xmr", "1", 10 * 10**9, "thief.log")
    wait("the maker checks the lock", lambda: text("cheat-solana.log").count("simulated") > simulated, 60)
    thief.send_signal(signal.SIGSTOP)
    subprocess.run([str(SOLANA_BIN / "solana"), "-u", SOLANA, "transfer", "--keypair", str(WORK / "carol.json"),
                    address("alice"), "ALL"], check=True, capture_output=True)
    wait("the XMR is set aside", frozen, 30)
    gone = time.time()
    (WORK / "hold").unlink()
    wait("the XMR is free again", lambda: not frozen(), 60)
    check(time.time() - gone < 15, f"its XMR is free again after {time.time() - gone:.0f} s")
    buy = taker("alice", "buy-xmr", "1", 10 * 10**9, "buy2.log")
    finishes(buy, "buy2.log")
    check(True, "and the next buyer is served")
    thief.send_signal(signal.SIGCONT)
    wait("the other one's purchase ends", lambda: thief.poll() is not None, 240)
    check("outcome: Aborted" in text("thief.log"), "the other one's purchase ends with nothing sent")
    wait("the swaps end for the maker", lambda: not status()["swaps_open"], 200)

    false_sellers(text, stops_at)
    hiding_node(text)
    slow_wallet(text)
    slow_buyer(text, mining)
    say("MAKER CHEATS OK")


def false_sellers(text, stops_at):
    say("— three sellers agree and never hand in the fee, and the maker has room for one swap")
    configure(max_open_xmr=4)
    ctl("reload")
    ghosts = []
    for i in range(3):
        shutil.copytree(WORK / "alice", WORK / f"seller{i}")
        ghosts.append(taker("alice", "sell-xmr", "4", 1, f"seller{i}.log", data=f"seller{i}"))
        stops_at(ghosts[i], f"seller{i}.log", "outputs set aside")
    known = set(listed("maker"))
    sell = taker("alice", "sell-xmr", "4", 1, "sell4.log")
    finishes(sell, "sell4.log")
    check(len(set(listed("maker")) - known) == 1, "they cost the maker nothing, and the next seller is served at once")
    wait("the sale ends for the maker", lambda: not status()["swaps_open"], 300)
    for p in ghosts:
        p.kill()

    say("— a seller spends the fee's input elsewhere and hands the fee in")
    (WORK / "rival").touch()
    known = set(listed("maker"))
    refused("alice", "sell-xmr", "4", 1, "refused the upfront fee")
    check("double-spent" in text("cheat-monero.log"), "a node saw that the fee was spent twice")
    check(set(listed("maker")) == known and not status()["swaps_open"], "and nothing is left of it")
    (WORK / "rival").unlink()
    sell = taker("alice", "sell-xmr", "4", 1, "sell5.log")
    finishes(sell, "sell5.log")
    check(True, "the next seller is served")
    wait("the sale ends for the maker", lambda: not status()["swaps_open"], 300)


def hiding_node(text):
    say("— a seller whose Monero node hides the XMR lock")
    (WORK / "hide").touch()
    known = set(listed("alice"))
    # Before it, the client asks the wallet what it could pay, by having it
    # sign transactions that nobody sees.
    signed_later = lambda: text("cheat-monero.log").partition("held")[2].count("signed ")
    sell = taker("alice", "sell-xmr", "0.5", 1, "sell.log")
    wait("the node keeps the lock", lambda: "held" in text("cheat-monero.log"), 200)
    time.sleep(40)
    check(not signed_later(), f"told that its inputs were spent, the seller signs no other one ({signed_later()})")
    (WORK / "release").touch()
    finishes(sell, "sell.log")
    check(not signed_later(), "and the swap ends well with the first")
    [this] = set(listed("alice")) - known
    wait("the sale ends for the maker", lambda: listed("maker").get(this) == "swapped", 300)


def slow_wallet(text):
    say("— a seller whose wallet takes 20 s to answer, with a maker that waits 15 s for the quote request")
    wait("the seller's XMR to unlock", lambda: unlocked("alice") >= 10**12, 200)
    (WORK / "slow").touch()
    sell = taker("alice", "sell-xmr", "0.5", 1, "sell6.log")
    finishes(sell, "sell6.log")
    check("slow" in text("cheat-monero.log"), "it asks its wallet before it connects, and the sale ends well")
    wait("the sale ends for the maker", lambda: not status()["swaps_open"], 300)


def slow_buyer(text, mining):
    say("— a buyer whose wallet answers every call 45 s late, with a maker that waits 120 s for its lock")
    wait("the maker's XMR to unlock", lambda: (status()["inventory"] or {}).get("xmr_spendable_outputs", 0) >= 1, 300)
    # Monero finds a block every 2 minutes, not every 2 seconds: with blocks
    # this fast, a height 45 s old would be 20 blocks behind the maker's.
    mining.send_signal(signal.SIGSTOP)
    try:
        (WORK / "sluggish").touch()
        buy = taker("alice", "buy-xmr", "1", 10 * 10**9, "buy3.log")
        wait("the buyer hands in its lock, or gives up", lambda: "the maker set its XMR aside" in text("buy3.log")
             or buy.poll() is not None, 900)
    finally:
        (WORK / "sluggish").unlink(missing_ok=True)
        mining.send_signal(signal.SIGCONT)
    finishes(buy, "buy3.log")
    check("sluggish" in text("cheat-monero.log"), "it does not wait for its node to hand in its lock, and the purchase "
          "ends well")
    wait("the purchase ends for the maker", lambda: not status()["swaps_open"], 300)


try:
    {"all": main, "crashes": crashes, "failover": failover, "liars": liars, "cheats": cheats}[MODE]()
except BaseException as e:
    say(f"FAILED: {e}")
    if (WORK / "maker.log").exists():
        print(maker_log()[-4000:])
    raise
finally:
    stop_all()
