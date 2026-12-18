#!/usr/bin/env python3
"""Price sources for tests: answers like Kraken, Bitfinex and CoinGecko.

    scripts/mock-feeds.py PORT STATE.json

STATE.json is read on every request, so a test changes it to move or break a
source: {"sol": 50.0, "kraken": 6.28, "bitfinex": 6.29, "coingecko": null}.
Each number is the XMR price in SOL; null makes that source fail.
"""
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT, STATE = int(sys.argv[1]), sys.argv[2]


def book(mid):
    return mid * 0.9999, mid * 1.0001


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        with open(STATE) as f:
            state = json.load(f)
        sol = state["sol"]
        source = next((s for s, p in [("kraken", "/0/public/Ticker"), ("bitfinex", "/v2/tickers"),
                                      ("coingecko", "/api/v3/simple/price")] if self.path.startswith(p)), None)
        rate = state.get(source)
        if rate is None:
            return self.send_error(503)
        xmr = rate * sol
        if source == "kraken":
            pair = lambda m: {"b": [f"{book(m)[0]:.5f}", "1", "1"], "a": [f"{book(m)[1]:.5f}", "1", "1"]}
            body = {"error": [], "result": {"XXMRZUSD": pair(xmr), "SOLUSD": pair(sol)}}
        elif source == "bitfinex":
            row = lambda s, m: [s, book(m)[0], 1, book(m)[1], 1, 0, 0, m, 1, m, m]
            body = [row("tXMRUSD", xmr), row("tSOLUSD", sol)]
        else:
            now = int(time.time())
            body = {"monero": {"usd": xmr, "last_updated_at": now}, "solana": {"usd": sol, "last_updated_at": now}}
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
