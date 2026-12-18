#!/usr/bin/env python3
"""Independent check of docs/test-vectors.json.

A second implementation of every primitive in the vectors, written from
docs/PROTOCOL.md with the Python standard library only (no shared code with
the Rust crates): HKDF-SHA256, the scalar derivation, ed25519 point
arithmetic, the canonical terms encoding, Keccak-256 and Monero base58,
ChaCha20-Poly1305, the spend-key proof and RFC 8032 signatures.

    python3 scripts/verify-vectors.py [docs/test-vectors.json]
"""
import hashlib
import hmac
import json
import struct
import sys
from pathlib import Path

# ---------------------------------------------------------------- ed25519
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
I = pow(2, (P - 1) // 4, P)


def inv(x):
    return pow(x, P - 2, P)


def recover_x(y, sign):
    xx = (y * y - 1) * inv(D * y * y + 1) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P:
        x = x * I % P
    if (x * x - xx) % P:
        raise ValueError("not a point")
    if x & 1 != sign:
        x = P - x
    return x


GY = 4 * inv(5) % P
G = (recover_x(GY, 0), GY, 1, recover_x(GY, 0) * GY % P)
ZERO = (0, 1, 1, 0)


def add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % P
    b = (p[1] + p[0]) * (q[1] + q[0]) % P
    c = 2 * p[3] * q[3] * D % P
    d = 2 * p[2] * q[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def mul(s, p):
    q = ZERO
    while s:
        if s & 1:
            q = add(q, p)
        p = add(p, p)
        s >>= 1
    return q


def neg(p):
    return (P - p[0], p[1], p[2], P - p[3])


def enc(p):
    zi = inv(p[2])
    x, y = p[0] * zi % P, p[1] * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def dec(b):
    y = int.from_bytes(b, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    if y >= P:
        raise ValueError("non-canonical point")
    x = recover_x(y, sign)
    if x == 0 and sign:
        raise ValueError("negative zero")  # RFC 8032 §5.1.3
    return (x, y, 1, x * y % P)


def valid_point(b):
    """Rules V1-V4 (§3.1): canonical, on the curve, not the identity, torsion-free."""
    try:
        p = dec(b)
    except ValueError:
        return False
    return enc(p) != enc(ZERO) and enc(mul(L, p)) == enc(ZERO)


def valid_scalar(b):
    """Rule V5 (§3.1): canonical and non-zero."""
    n = int.from_bytes(b, "little")
    return 0 < n < L


def key_proof_verifies(digest, role, pub, proof):
    """§3.4: z·G − c·P = R, with z canonical and P valid."""
    big_r, z = bytes.fromhex(proof["commitment"]), int.from_bytes(bytes.fromhex(proof["response"]), "little")
    if z >= L or not valid_point(pub):
        return False
    try:
        r = dec(big_r)
    except ValueError:
        return False
    dom = SPEC_TAGS["key_proof"]
    c = sc(hashlib.sha512(le(len(dom), 8) + dom + digest + bytes([role]) + pub + big_r).digest())
    return enc(add(mul(z, G), neg(mul(c, dec(pub))))) == enc(r) == big_r


def sc(b):
    return int.from_bytes(b, "little") % L


def le(n, width):
    return n.to_bytes(width, "little")


# ---------------------------------------------------------------- hashes
def hkdf_sha256(ikm, info, length=32, salt=b""):
    prk = hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out, i = out + t, i + 1
    return out[:length]


def keccak256(data):
    """Original Keccak (pad 0x01), as Monero uses; not SHA3-256."""
    rc = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
          0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
          0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
          0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
          0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
          0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
    rot = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
    mask = (1 << 64) - 1

    def rol(v, n):
        return ((v << n) | (v >> (64 - n))) & mask if n else v

    rate = 136
    msg = bytearray(data) + b"\x01"
    msg += bytes((-len(msg)) % rate)
    msg[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(msg[off + 8 * i: off + 8 * i + 8], "little")
        for r in range(24):
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
            a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    b[y][(2 * x + 3 * y) % 5] = rol(a[x][y], rot[x][y])
            a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            a[0][0] ^= rc[r]
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode(s):
    n = 0
    for ch in s:
        n = n * 58 + B58.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return bytes(len(s) - len(s.lstrip("1"))) + raw


def monero_b58(data):
    sizes = [0, 2, 3, 5, 6, 7, 9, 10, 11]
    out = ""
    for i in range(0, len(data), 8):
        block = data[i:i + 8]
        n, s = int.from_bytes(block, "big"), ""
        for _ in range(sizes[len(block)]):
            n, r = divmod(n, 58)
            s = B58[r] + s
        out += s
    return out


def monero_b58decode(s):
    sizes = [0, 2, 3, 5, 6, 7, 9, 10, 11]
    out = b""
    for i in range(0, len(s), 11):
        chunk = s[i:i + 11]
        n = 0
        for ch in chunk:
            n = n * 58 + B58.index(ch)
        out += n.to_bytes(sizes.index(len(chunk)), "big")
    return out


def read_varint(b):
    n, shift, i = 0, 0, 0
    while True:
        n |= (b[i] & 0x7F) << shift
        shift, i = shift + 7, i + 1
        if not b[i - 1] & 0x80:
            return n, i


def encode_fee_address(addr):
    """65 bytes: kind (0 none, 1 standard, 2 subaddress), spend key, view key."""
    if addr is None:
        return bytes(65)
    raw = monero_b58decode(addr)
    body, checksum = raw[:-4], raw[-4:]
    if keccak256(body)[:4] != checksum:
        raise ValueError("bad checksum")
    prefix, used = read_varint(body)
    kind = {18: 1, 24: 1, 53: 1, 42: 2, 36: 2, 63: 2}[prefix]
    return bytes([kind]) + body[used:used + 64]


def varint(n):
    out = b""
    while True:
        b, n = n & 0x7F, n >> 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def address(prefix, spend, view):
    body = varint(prefix) + spend + view
    return monero_b58(body + keccak256(body)[:4])


# ---------------------------------------------------------------- ChaCha20-Poly1305 (RFC 8439)
def chacha20_block(key, counter, nonce):
    def qr(s, a, b, c, d):
        for x, y, z, r in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            s[x] = (s[x] + s[y]) & 0xFFFFFFFF
            s[z] ^= s[x]
            s[z] = ((s[z] << r) | (s[z] >> (32 - r))) & 0xFFFFFFFF
    st = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574, *struct.unpack("<8I", key), counter, *struct.unpack("<3I", nonce)]
    w = st[:]
    for _ in range(10):
        qr(w, 0, 4, 8, 12); qr(w, 1, 5, 9, 13); qr(w, 2, 6, 10, 14); qr(w, 3, 7, 11, 15)
        qr(w, 0, 5, 10, 15); qr(w, 1, 6, 11, 12); qr(w, 2, 7, 8, 13); qr(w, 3, 4, 9, 14)
    return struct.pack("<16I", *((a + b) & 0xFFFFFFFF for a, b in zip(w, st)))


def poly1305(key, msg):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s, acc, p = int.from_bytes(key[16:], "little"), 0, 2**130 - 5
    for i in range(0, len(msg), 16):
        acc = (acc + int.from_bytes(msg[i:i + 16] + b"\x01", "little")) * r % p
    return le((acc + s) % 2**128, 16)


def chacha20poly1305_seal(key, nonce, plaintext, aad):
    otk = chacha20_block(key, 0, nonce)[:32]
    stream = b"".join(chacha20_block(key, i + 1, nonce) for i in range((len(plaintext) + 63) // 64))
    ct = bytes(a ^ b for a, b in zip(plaintext, stream))
    pad = lambda b: b + bytes((-len(b)) % 16)
    tag = poly1305(otk, pad(aad) + pad(ct) + le(len(aad), 8) + le(len(ct), 8))
    return ct + tag


# ---------------------------------------------------------------- protocol
def derive_scalar(tag, master, digest, role):
    # ScalarDerive (§3.3): HMAC-SHA512 keyed by M over len(tag) ‖ tag ‖ D ‖ role ‖ counter.
    for counter in range(256):
        msg = bytes([len(tag)]) + tag + digest + bytes([role, counter])
        s = sc(hmac.new(master, msg, hashlib.sha512).digest())
        if s:
            return s
    raise AssertionError("256 zero scalars in a row")


def encode_terms(t):
    asset = t["asset"]
    mint = b58decode(asset["mint"]) if asset["kind"] == "token" else bytes(32)
    token_program = b58decode(asset["token_program"]) if asset["kind"] == "token" else bytes(32)
    network = {"mainnet": 0, "stagenet": 1, "testnet": 2}[t["monero_network"].lower()]
    return b"".join([
        le(t["version"], 2), bytes([{"solana": 1}[t.get("chain", "solana")]]), bytes.fromhex(t["solana_genesis"]) if isinstance(t["solana_genesis"], str) else bytes(t["solana_genesis"]),
        b58decode(t["program_id"]), bytes([network]), b58decode(t["alice_sol"]), b58decode(t["bob_sol"]),
        mint, token_program, le(t["sol_amount"], 8), le(t["xmr_amount"], 8), le(t["xmr_confirmations"], 2),
        le(t["lock_window"], 4), le(t["t0_delay"], 4), le(t["t1_delay"], 4),
        bytes([{False: 0, True: 1}[t["ready_required"]]]), le(t["xmr_restore_height"], 8),
        t["expires_at"].to_bytes(8, "little", signed=True), le(t.get("gas_top_up", 0), 4),
        le(t.get("upfront_fee_xmr", 0), 8), le(t["upfront_fee_confirmations"], 2), encode_fee_address(t.get("upfront_fee_address")),
        bytes.fromhex(t["alice_entropy"]), bytes.fromhex(t["bob_entropy"]),
    ])


def x25519(k, u=9):
    """RFC 7748 X25519, Montgomery ladder."""
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k = int.from_bytes(k, "little")
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in reversed(range(255)):
        bit = (k >> t) & 1
        swap ^= bit
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = x2 + z2, x2 - z2
        aa, bb = a * a % P, b * b % P
        e = aa - bb
        c, d = x3 + z3, x3 - z3
        da, cb = d * a % P, c * b % P
        x3, z3 = (da + cb) ** 2 % P, x1 * (da - cb) ** 2 % P
        x2, z2 = aa * bb % P, e * (aa + 121665 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * inv(z2) % P).to_bytes(32, "little")


def ed25519_sign(secret, msg):
    h = hashlib.sha512(secret).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pub = enc(mul(a, G))
    r = sc(hashlib.sha512(h[32:] + msg).digest())
    big_r = enc(mul(r, G))
    k = sc(hashlib.sha512(big_r + pub + msg).digest())
    return pub, big_r + le((r + k * a) % L, 32)


# Domain tags exactly as docs/PROTOCOL.md specifies them, kept here rather than
# read from the vectors file so that the two are checked against each other.
SPEC_TAGS = {
    "terms": b"xmr-sol-swap/v1/terms",
    "spend": b"xmr-sol-swap/v1/spend",
    "view": b"xmr-sol-swap/v1/view",
    "master_hkdf_info": b"xmr-sol-swap/v1/master",
    "memo_key_info_prefix": b"xmr-sol-swap/v1/memo-key",
    "memo_aad_tag": b"xmr-sol-swap/v1/memo-aad",
    "key_proof": b"xmr-sol-swap/v1/spend-key-proof",
    "key_proof_nonce": b"xmr-sol-swap/v1/spend-key-proof-nonce",
    "lock_commitment": b"xmr-sol-swap/v1/lock-commitment\0",
    "setup_ack": b"xmr-sol-swap/v1/setup-ack\0",
    "quote_envelope": b"xmr-sol-swap/v1/quote\0",
    "terms_accept_envelope": b"xmr-sol-swap/v1/terms-accept\0",
    "descriptor_envelope": b"xmr-sol-swap/v1/descriptor\0",
    "maker_list_envelope": b"xmr-sol-swap/v1/maker-list\0",
    "identity_hkdf_info": b"xmr-sol-swap/v1/identity",
    "noise_static_hkdf_info": b"xmr-sol-swap/v1/noise-static",
    "noise_static_signature": b"xmr-sol-swap/v1/noise-static\0",
    "noise_prologue": b"xmr-sol-swap/v1/noise",
}


def main(path):
    v = json.loads(Path(path).read_text())
    x = bytes.fromhex
    checks = 0

    def check(name, got, want):
        nonlocal checks
        if got != want:
            sys.exit(f"MISMATCH {name}\n  got  {got}\n  want {want}")
        checks += 1

    committed = {k: s.encode().replace(b"\\0", b"\0") for k, s in v["domain_tags"].items()}
    check("domain_tags", sorted(committed.items()), sorted(SPEC_TAGS.items()))
    tags = SPEC_TAGS

    for m in v["master_secret"]:
        # §14.1: M comes from the Monero private spend key, a canonical scalar.
        check("master input is a Monero spend key", valid_scalar(x(m["monero_spend_key"])), True)
        check("master", hkdf_sha256(x(m["monero_spend_key"]), tags["master_hkdf_info"]).hex(), m["master"])

    # Both values of the rule on `ready` (§6.3) are covered.
    check("ready_required values", sorted(t["json"]["ready_required"] for t in v["terms"]), [False, True])
    for t in v["terms"]:
        e = encode_terms(t["json"])
        check(f"terms[{t['asset']}].encoding", e.hex(), t["encoding"])
        check(f"terms[{t['asset']}].digest", hashlib.sha256(tags["terms"] + e).hexdigest(), t["digest"])

    k = v["keys"]
    d = x(k["digest"])
    check("keys.digest", k["digest"], v["terms"][0]["digest"])
    shares = {}
    for who in ("alice", "bob"):
        e = k[who]
        s = derive_scalar(tags["spend"], x(e["master"]), d, e["role_byte"])
        w = derive_scalar(tags["view"], x(e["master"]), d, e["role_byte"])
        check(f"{who}.spend_secret", le(s, 32).hex(), e["derived"]["spend_secret"])
        check(f"{who}.view_secret", le(w, 32).hex(), e["derived"]["view_secret"])
        check(f"{who}.spend_public", enc(mul(s, G)).hex(), e["derived"]["spend_public"])
        check(f"{who}.view_public", enc(mul(w, G)).hex(), e["derived"]["view_public"])
        shares[who] = (s, w)
    check("role separation", le(derive_scalar(tags["spend"], x(k["alice"]["master"]), d, 2), 32).hex(),
          k["alice_master_with_bob_role_spend_secret"])

    j = v["joint"]
    joint_spend = enc(add(mul(shares["alice"][0], G), mul(shares["bob"][0], G)))
    joint_view = (shares["alice"][1] + shares["bob"][1]) % L
    check("joint.spend_public", joint_spend.hex(), j["spend_public"])
    check("joint.view_secret", le(joint_view, 32).hex(), j["view_secret"])
    check("joint.view_public", enc(mul(joint_view, G)).hex(), j["view_public"])
    for net, prefix in (("mainnet", 18), ("stagenet", 24), ("testnet", 53)):
        check(f"joint.address.{net}", address(prefix, joint_spend, enc(mul(joint_view, G))), j["address"][net])

    for m in v["recovery_memo"]:
        c = m["context"]
        role, swap = bytes([c["role_byte"]]), x(c["swap_id"])
        # The memo must belong to this swap (the native terms) and the sealer's role.
        check(f"memo[{m['sealer']}].swap_id", c["swap_id"], next(t["digest"] for t in v["terms"] if t["asset"] == "native"))
        check(f"memo[{m['sealer']}].role", c["role_byte"], {"alice": 1, "bob": 2}[m["sealer"]])
        key = hkdf_sha256(x(m["master"]), tags["memo_key_info_prefix"] + role + swap)
        aad = (tags["memo_aad_tag"] + role + swap + x(c["program_id"]) + x(c["depositor"]) + x(c["recipient"])
               + x(c["mint"]) + x(c["token_program"]) + le(c["amount"], 8) + x(c["refund_point"]) + x(c["claim_point"])
               + bytes([{False: 0, True: 1}[c["ready_required"]]]))
        pt = (x(m["counterparty_view"]) + le(m["xmr_amount"], 8) + le(m["xmr_restore_height"], 8)
              + le(m["xmr_confirmations"], 2) + bytes([m["monero_network_byte"]]) + bytes(5))
        check(f"memo[{m['sealer']}]", chacha20poly1305_seal(key, bytes(12), pt, aad).hex(), m["sealed"])

    kp = v["key_proof"]
    pub, big_r, z = x(kp["spend_public"]), x(kp["proof"]["commitment"]), int.from_bytes(x(kp["proof"]["response"]), "little")
    if z >= L:
        sys.exit("key proof response is not canonical")
    dom = tags["key_proof"]
    c = sc(hashlib.sha512(le(len(dom), 8) + dom + x(kp["digest"]) + bytes([kp["role_byte"]]) + pub + big_r).digest())
    check("key_proof verifies", enc(add(mul(z, G), neg(mul(c, dec(pub))))).hex(), big_r.hex())

    lc = v["lock_commitment"]
    msg = tags["lock_commitment"] + d + x(k["bob"]["derived"]["spend_public"]) + joint_spend + enc(mul(joint_view, G))
    check("lock_commitment.message", msg.hex(), lc["message"])
    pub, sig = ed25519_sign(x(lc["maker_secret"]), msg)
    check("lock_commitment.maker_public", pub.hex(), lc["maker_public"])
    check("lock_commitment.signature", sig.hex(), lc["signature"])

    mk = v["maker_keys"]
    check("maker_keys.master", mk["master"], v["master_secret"][0]["master"])
    seed = hkdf_sha256(x(mk["master"]), tags["identity_hkdf_info"])
    check("maker_keys.identity_seed", seed.hex(), mk["identity_seed"])
    noise = hkdf_sha256(x(mk["master"]), tags["noise_static_hkdf_info"])
    check("maker_keys.noise_static_secret", noise.hex(), mk["noise_static_secret"])
    check("maker_keys.noise_static_public", x25519(noise).hex(), mk["noise_static_public"])
    pub, sig = ed25519_sign(seed, tags["noise_static_signature"] + x25519(noise))
    check("maker_keys.identity_public", pub.hex(), mk["identity_public"])
    check("maker_keys.noise_static_signature", sig.hex(), mk["noise_static_signature"])

    sa = v["setup_ack"]
    msg = tags["setup_ack"] + d
    check("setup_ack.message", msg.hex(), sa["message"])
    check("setup_ack.signature", ed25519_sign(x(lc["maker_secret"]), msg)[1].hex(), sa["signature"])

    # Negative vectors: each must be refused, for the stated reason's rule.
    check("valid key proof", key_proof_verifies(x(kp["digest"]), kp["role_byte"], x(kp["spend_public"]), kp["proof"]), True)
    neg_v = v["negative"]
    for p in neg_v["points"]:
        check(f"refuses point: {p['reason']}", valid_point(x(p["encoding"])), False)
    for s in neg_v["scalars"]:
        check(f"refuses scalar: {s['reason']}", valid_scalar(x(s["encoding"])), False)
    for p in neg_v["key_proofs"]:
        got = key_proof_verifies(x(p["digest"]), p["role_byte"], x(p["spend_public"]), p["proof"])
        check(f"refuses key proof: {p['reason']}", got, False)

    print(f"all {checks} checks reproduce {path}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else str(Path(__file__).resolve().parent.parent / "docs/test-vectors.json"))
