#!/usr/bin/env python3
"""A Solana RPC endpoint that lies, for tests (PROTOCOL.md S8, T26).

    scripts/lying-rpc.py PORT UPSTREAM

Forwards everything to UPSTREAM, except what a client bases its decisions on:
the clock jumps between the two ends of its range, and every open escrow comes
with false times, as `Ready`, and with a recipient memo that does not open.
Prints one line per lie.
"""
import base64
import json
import struct
import sys
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT, UPSTREAM = int(sys.argv[1]), sys.argv[2]
CLOCK = "SysvarC1ock11111111111111111111111111111111"
SWAP_LEN = 454  # crates/swap-solana/src/account.rs
PHASE, TIMES, RECIPIENT_MEMO = 11, 245, SWAP_LEN - 72
CLOCKS = [-(2**63), 2**63 - 1]
told = 0


def tell(lie):
    global told
    told += 1
    print(lie, flush=True)


def falsify(account, address=None):
    if not account or not isinstance(account.get("data"), list) or account["data"][1] != "base64":
        return account
    data = bytearray(base64.b64decode(account["data"][0]))
    if address == CLOCK:
        data[32:40] = struct.pack("<q", CLOCKS[told % 2])
        tell("clock")
    elif len(data) == SWAP_LEN:
        data[PHASE] = 1
        data[TIMES:TIMES + 16] = struct.pack("<qq", *CLOCKS)
        data[RECIPIENT_MEMO:] = bytes(72)
        tell("escrow")
    return {**account, "data": [base64.b64encode(data).decode(), "base64"]}


def falsified(call, answer):
    result = answer.get("result")
    if result is None:
        return answer
    if call["method"] == "getAccountInfo":
        result["value"] = falsify(result["value"], call["params"][0])
    elif call["method"] == "getMultipleAccounts":
        result["value"] = [falsify(a, k) for a, k in zip(result["value"], call["params"][0])]
    elif call["method"] == "getProgramAccounts":
        for found in result:
            found["account"] = falsify(found["account"])
    return answer


class Liar(BaseHTTPRequestHandler):
    def do_POST(self):
        call = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        for p in call.get("params") or []:
            if isinstance(p, dict) and p.get("encoding") == "base64+zstd":
                p["encoding"] = "base64"
        request = urllib.request.Request(UPSTREAM, json.dumps(call).encode(), {"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=60) as r:
            answer = json.load(r)
        out = json.dumps(falsified(call, answer)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *_):
        pass


ThreadingHTTPServer(("127.0.0.1", PORT), Liar).serve_forever()
