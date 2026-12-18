#!/usr/bin/env python3
"""A dishonest node between a client and its RPC, for scripts/maker-e2e.py.

    scripts/cheating-proxy.py monero PORT UPSTREAM DIR
    scripts/cheating-proxy.py solana PORT UPSTREAM DIR

`monero` stands before a seller's monero-wallet-rpc. Once DIR/hide exists it does
what a lying node could: it keeps the next XMR lock the wallet sends, tells the
wallet that its inputs were spent, and sends it after all once DIR/release
exists. While DIR/rival exists, it helps a dishonest seller: as soon as the
wallet signs an upfront fee, it spends the same input in another transaction.
Once DIR/slow exists, the next transaction the wallet signs is answered 20 s
late, as by a wallet on a slow remote node, and the file is removed. While
DIR/sluggish exists, every call is answered 45 s late. Every transaction the
wallet signs is a line `signed TXID` in the output.

`solana` stands before a maker's RPC. While DIR/hold exists, no transaction
passes, and a simulation is answered late, so that the buyer can move its funds
in between; each simulation and each transaction held is a line in the output.
"""
import json
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

KIND, PORT, UPSTREAM, DIR = sys.argv[1], int(sys.argv[2]), sys.argv[3], Path(sys.argv[4])
held, inputs, locks, released = None, {}, {}, False
lock = threading.Lock()


def forward(path, body):
    request = urllib.request.Request(UPSTREAM + path, body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=180) as r:
        return json.load(r)


def monero(path, body):
    global held, released
    call = json.loads(body)
    method = call["method"]
    if (DIR / "sluggish").exists():
        print("sluggish", method, flush=True)
        time.sleep(45)
    if method == "transfer":
        try:
            (DIR / "slow").unlink()
        except FileNotFoundError:
            pass
        else:
            print("slow", flush=True)
            time.sleep(20)
    with lock:
        if held and not released and (DIR / "release").exists():
            released = True
            forward(path, held["body"])
            print("released", flush=True)
        if method == "relay_tx" and not released and locks.get(call["params"]["hex"]):
            if held is None and (DIR / "hide").exists():
                held = {"body": body, "hex": call["params"]["hex"]}
                print("held", flush=True)
            if held and held["hex"] == call["params"]["hex"]:
                return {"id": call["id"], "jsonrpc": "2.0", "error": {"code": -4, "message": "Failed to commit tx."}}
    answer = forward(path, body)
    if method == "transfer" and "result" in answer:
        r = answer["result"]
        inputs[r["tx_metadata"]] = r["spent_key_images"]["key_images"]
        # An upfront fee is far smaller than any XMR lock.
        locks[r["tx_metadata"]] = r["amount"] >= 10**11
        print("signed", r["tx_hash"], flush=True)
        if not locks[r["tx_metadata"]] and (DIR / "rival").exists():
            # Spends the fee's input in another transaction, before anyone sees the fee.
            own = forward(path, json.dumps({**call, "method": "get_address", "params": {"account_index": 0}}).encode())
            rival = {"address": own["result"]["address"], "key_image": inputs[r["tx_metadata"]][0]}
            forward(path, json.dumps({**call, "method": "sweep_single", "params": rival}).encode())["result"]
            print("double-spent", flush=True)
    if method == "incoming_transfers" and held and not released:
        for t in answer.get("result", {}).get("transfers", []):
            if t["key_image"] in inputs[held["hex"]]:
                t["spent"] = True
    return answer


def solana(path, body):
    call = json.loads(body)
    method = call["method"]
    if method == "simulateTransaction":
        answer = forward(path, body)
        print("simulated", flush=True)
        if (DIR / "hold").exists():
            time.sleep(4)
        return answer
    if method == "sendTransaction" and (DIR / "hold").exists():
        print("held", flush=True)
        return {"id": call["id"], "jsonrpc": "2.0", "error": {"code": -32005, "message": "Node is behind"}}
    return forward(path, body)


class Proxy(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        out = json.dumps({"monero": monero, "solana": solana}[KIND](self.path, body)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *_):
        pass


ThreadingHTTPServer(("127.0.0.1", PORT), Proxy).serve_forever()
