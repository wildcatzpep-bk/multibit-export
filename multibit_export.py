#!/usr/bin/env python3
"""Offline MultiBit Classic key exporter. Standard library only, no network.

  python3 -I multibit_export.py PATH            list addresses (no password, no secrets)
  python3 -I multibit_export.py PATH --check    ask password, prove it unlocks each key
  python3 -I multibit_export.py PATH --show     same, then print the private keys (WIF)

PATH is a wallet file or a folder of them (subfolders are searched too).
Reads .wallet, .wallet.cipher and .key files from MultiBit Classic, not MultiBit HD. Never writes or changes any file.
Every private key is checked against its stored public key before it is shown.
"""
import argparse, base64, getpass, hashlib, pathlib, sys

# ---------- AES-256-CBC decrypt (FIPS-197) ----------
def _xt(a): return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1
def _mul(a, b):
    r = 0
    while b:
        if b & 1: r ^= a
        a, b = _xt(a), b >> 1
    return r
def _sbox():
    s = [0] * 256
    for x in range(256):
        i = next((y for y in range(256) if _mul(x, y) == 1), 0)
        r = i
        for k in range(1, 5): r ^= ((i << k) | (i >> (8 - k))) & 0xFF
        s[x] = r ^ 0x63
    return s
SB = _sbox(); IS = [SB.index(i) for i in range(256)]
M = {k: [_mul(x, k) for x in range(256)] for k in (9, 11, 13, 14)}

def _expand(key):
    w = [list(key[i:i + 4]) for i in range(0, 32, 4)]; rc = 1
    for i in range(8, 60):
        t = list(w[-1])
        if i % 8 == 0:
            t = [SB[b] for b in t[1:] + t[:1]]; t[0] ^= rc; rc = _xt(rc)
        elif i % 8 == 4: t = [SB[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - 8], t)])
    return [sum(w[i:i + 4], []) for i in range(0, 60, 4)]

def _block(rk, c):
    s = [a ^ b for a, b in zip(c, rk[14])]
    for r in range(13, -1, -1):
        s = [IS[s[(i - 4 * (i % 4)) % 16]] ^ rk[r][i] for i in range(16)]
        if r:
            o = []
            for j in range(0, 16, 4):
                q = s[j:j + 4]
                for k in range(4):
                    o.append(M[14][q[k]] ^ M[11][q[(k + 1) % 4]] ^ M[13][q[(k + 2) % 4]] ^ M[9][q[(k + 3) % 4]])
            s = o
    return bytes(s)

def aes_cbc(key, iv, ct, unpad=True):
    if not ct or len(ct) % 16: raise ValueError("bad ciphertext length")
    rk, out = _expand(key), b""
    for i in range(0, len(ct), 16):
        c = ct[i:i + 16]; out += bytes(a ^ b for a, b in zip(_block(rk, c), iv)); iv = c
    if not unpad: return out
    n = out[-1]
    if not 1 <= n <= 16 or out[-n:] != bytes([n]) * n: raise BadPassword()
    return out[:-n]

class BadPassword(Exception): pass

# ---------- password to key ----------
def scrypt_key(pw, salt, n=16384, r=8, p=1):       # bitcoinj KeyCrypterScrypt
    if not hashlib.__dict__.get("scrypt"):
        sys.exit("This Python has no scrypt support (true of the one built into macOS).\n"
                 "Install Python from python.org or Homebrew and run this again with it.")
    return hashlib.scrypt(pw.encode("utf-16-be", "surrogatepass"), salt=salt, n=n, r=r, p=p,
                          maxmem=256 * n * r, dklen=32)
def openssl_key(pw, salt):                         # EVP_BytesToKey, MD5, one round
    b, d = bytes(ord(c) & 0xFF for c in pw), b""
    out = b""
    while len(out) < 48: d = hashlib.md5(d + b + salt).digest(); out += d
    return out[:32], out[32:48]

# ---------- secp256k1 / addresses ----------
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
def _add(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0: return None
        m = 3 * a[0] * a[0] * pow(2 * a[1], -1, P)
    else: m = (b[1] - a[1]) * pow(b[0] - a[0], -1, P)
    x = (m * m - a[0] - b[0]) % P
    return x, (m * (a[0] - x) - a[1]) % P
def pubkey(priv, compressed):
    k = int.from_bytes(priv, "big")
    if len(priv) != 32 or not 0 < k < N: raise BadPassword()
    q, g = None, G
    while k:
        if k & 1: q = _add(q, g)
        g, k = _add(g, g), k >> 1
    x, y = (v.to_bytes(32, "big") for v in q)
    return bytes([2 + (y[-1] & 1)]) + x if compressed else b"\4" + x + y

A58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
def _sha2(b): return hashlib.sha256(hashlib.sha256(b).digest()).digest()
def b58c(b):
    b += _sha2(b)[:4]; n, s = int.from_bytes(b, "big"), ""
    while n: n, r = divmod(n, 58); s = A58[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + s
def unb58c(s):
    n = 0
    for c in s: n = n * 58 + A58.index(c)
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if _sha2(b[:-4])[:4] != b[-4:]: raise ValueError("bad WIF checksum")
    return b[:-4]
def _ripemd160_py(m):                              # fallback: some OpenSSL builds omit RIPEMD-160
    RL = [*range(16), 7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8, 3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,
          1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2, 4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13]
    RR = [5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12, 6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,
          15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13, 8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,
          12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11]
    SL = [11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8, 7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,
          11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5, 11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,
          9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6]
    SR = [8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6, 9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,
          9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5, 15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,
          8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11]
    KL = (0, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
    KR = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0)
    F = (lambda x, y, z: x ^ y ^ z, lambda x, y, z: (x & y) | (~x & z), lambda x, y, z: (x | ~y) ^ z,
         lambda x, y, z: (x & z) | (y & ~z), lambda x, y, z: x ^ (y | ~z))
    K32 = 0xFFFFFFFF
    rol = lambda v, n: ((v << n) | (v >> (32 - n))) & K32
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    m = m + b"\x80" + b"\0" * ((55 - len(m)) % 64) + (8 * len(m)).to_bytes(8, "little")
    for off in range(0, len(m), 64):
        x = [int.from_bytes(m[off + 4 * i:off + 4 * i + 4], "little") for i in range(16)]
        lanes = []
        for R, S, K, order in ((RL, SL, KL, 1), (RR, SR, KR, -1)):
            a, b, c, d, e = h
            for j in range(80):
                f = F[::order][j // 16]
                t = (rol((a + f(b, c, d) + x[R[j]] + K[j // 16]) & K32, S[j]) + e) & K32
                a, e, d, c, b = e, d, rol(c, 10), b, t
            lanes.append((a, b, c, d, e))
        l, q = lanes
        h = [(h[(i + 1) % 5] + l[(i + 2) % 5] + q[(i + 3) % 5]) & K32 for i in range(5)]
    return b"".join(v.to_bytes(4, "little") for v in h)
def _ripemd160(b):
    try: return hashlib.new("ripemd160", b).digest()
    except ValueError: return _ripemd160_py(b)
def address(pub): return b58c(b"\0" + _ripemd160(hashlib.sha256(pub).digest()))
def wif(priv, compressed): return b58c(b"\x80" + priv + (b"\1" if compressed else b""))

# ---------- bitcoinj wallet protobuf ----------
def fields(b):
    i, out = 0, []
    def varint():
        nonlocal i
        r = s = 0
        while True:
            c = b[i]; i += 1; r |= (c & 127) << s; s += 7
            if c < 128: return r
    def take(n):
        nonlocal i
        if i + n > len(b): raise ValueError("truncated wallet")
        i += n; return b[i - n:i]
    while i < len(b):
        t = varint(); w = t & 7
        if w == 0: v = varint()
        elif w == 2: v = take(varint())
        elif w in (1, 5): v = take(8 if w == 1 else 4)
        else: raise ValueError("not a MultiBit protobuf wallet")
        out.append((t >> 3, v))
    return out

def parse_wallet(b):
    w = fields(b); d = dict(w)
    if d.get(1) != b"org.bitcoin.production": raise ValueError("not a mainnet MultiBit wallet")
    keys = []
    for n, v in w:
        if n == 3:
            k = dict(fields(v)); e = dict(fields(k[6])) if 6 in k else {}
            keys.append({"pub": k.get(3), "priv": k.get(2), "iv": e.get(1), "ct": e.get(2)})
    s = dict(fields(d[6])) if 6 in d else {}
    kdf = (s[1], s.get(2, 16384), s.get(3, 8), s.get(4, 1)) if 1 in s else None
    pubs = {k["pub"] for k in keys if k["pub"]}
    mine = {b"\x76\xa9\x14" + unb58c0(address(p)) + b"\x88\xac" for p in pubs}
    sats = 0
    for n, v in w:
        if n == 4:
            t = fields(v)
            if dict(t).get(3) in (2, 10): continue     # inactive / dead
            for a, o in t:
                if a == 7:
                    o = dict(fields(o))
                    if o[2] in mine and 3 not in o: sats += o[1]
    return keys, kdf, sats
def unb58c0(a):                                        # address to hash160
    n = 0
    for c in a: n = n * 58 + A58.index(c)
    return n.to_bytes(25, "big")[1:21]

def unlock(keys, kdf, pw):
    """Return [(priv, compressed)], each proven against its public key."""
    out, dk = [], None
    for k in keys:
        priv = k["priv"]
        if priv is None:
            if not k["ct"]: continue                   # watch-only
            dk = dk or scrypt_key(pw, *kdf)
            priv = aes_cbc(dk, k["iv"], k["ct"])
        priv = priv[-32:].rjust(32, b"\0")
        comp = k["pub"] is None or len(k["pub"]) == 33
        if k["pub"] and pubkey(priv, comp) != k["pub"]: raise BadPassword()
        out.append((priv, comp))
    return out

def parse_key_text(t):
    out = []
    for line in t.splitlines():
        if line.strip() and not line.startswith("#"):
            b = unb58c(line.split()[0])
            if b[0] != 0x80 or len(b) not in (33, 34): raise ValueError("not a mainnet WIF key")
            out.append((b[1:33], len(b) == 34))
    return out

def decrypt_cipher(b, pw):                             # 'mendoza' + version 0 + salt8 + iv16
    if b[7] != 0: raise ValueError("unknown backup version")
    return aes_cbc(scrypt_key(pw, b[8:16]), b[16:32], b[32:])

MALFORMED = (ValueError, KeyError, IndexError, TypeError)

def needs_password(b, name):
    if b.startswith(b"mendoza"): return True
    if name.endswith(".key"): return b.startswith(b"U2FsdGVkX1")
    return any(k["priv"] is None and k["ct"] for k in parse_wallet(b)[0])

def open_file(b, name, pw=""):
    if b.startswith(b"mendoza"):
        plain = decrypt_cipher(b, pw)
        try: keys, kdf, _ = parse_wallet(plain)
        except MALFORMED: raise BadPassword()          # padding can pass by chance (1 in 256)
        return unlock(keys, kdf, pw)
    if name.endswith(".key"):
        if not b.startswith(b"U2FsdGVkX1"): return parse_key_text(b.decode("ascii"))
        raw = base64.b64decode(b); k, iv = openssl_key(pw, raw[8:16])
        plain = aes_cbc(k, iv, raw[16:])
        try: return parse_key_text(plain.decode("ascii"))
        except MALFORMED: raise BadPassword()
    keys, kdf, _ = parse_wallet(b); return unlock(keys, kdf, pw)

# ---------- CLI ----------
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path", help="wallet file, or folder to search")
    ap.add_argument("--check", action="store_true", help="test the password; prints no keys")
    ap.add_argument("--show", action="store_true", help="test the password, then print the private keys")
    a = ap.parse_args()
    root = pathlib.Path(a.path).expanduser()
    if not root.exists(): sys.exit(f"Not found: {root}")
    files = [root] if root.is_file() else sorted(
        f for f in root.rglob("*") if f.is_file() and f.name.endswith((".wallet", ".wallet.cipher", ".key")))
    if not files: sys.exit(f"No .wallet, .wallet.cipher or .key files in {root}")
    secret = a.check or a.show
    if secret and not (sys.stdin.isatty() and sys.stdout.isatty()):
        sys.exit("Refusing: run --check/--show directly in a terminal, not piped or redirected.")
    pws, found = [], {}
    for f in files:
        print(f"\n{f if root.is_file() else f.relative_to(root)}")
        try:
            b = f.read_bytes(); locked = needs_password(b, f.name)
            if f.name.endswith(".wallet"):
                keys, _, sats = parse_wallet(b)
                for k in keys:
                    if k["pub"]: print("  address ", address(k["pub"]))
                print(f"  balance when last saved: {sats / 1e8:.8f} BTC (old, not the live balance)")
            elif not secret:
                print("  encrypted, use --check to see its addresses" if locked else "  NOT encrypted: anyone can read these keys")
            if not secret: continue
            got = None
            for pw in pws if locked else [""]:         # reuse passwords that already worked
                try: got = open_file(b, f.name, pw); break
                except BadPassword: pass
            for _ in range(3 if locked and got is None else 0):
                pw = getpass.getpass("  password for this file (Enter = skip): ")
                if not pw: break
                try: got = open_file(b, f.name, pw); pws.append(pw); break
                except BadPassword: print("  wrong password")
        except (OSError, *MALFORMED) as e: print("  cannot read:", e); continue
        if got is None: print("  skipped" if locked else "  key does not match its address, skipped"); continue
        for priv, comp in got:
            ad = address(pubkey(priv, comp)); found[ad] = wif(priv, comp); print("  UNLOCKED", ad)
    if secret: print(f"\n{len(found)} unique key(s) unlocked.")
    if a.show and found:
        print("\nAnyone who sees these keys can take the coins. Do not paste them into a chat,\n"
              "email or website. Close this window when finished.")
        if input("Type SHOW to print them: ") == "SHOW":
            for ad, w in found.items(): print(f"\naddress  {ad}\nWIF key  {w}")

if __name__ == "__main__":
    try: main()
    except (KeyboardInterrupt, EOFError): sys.exit("\nStopped.")
