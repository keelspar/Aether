#!/usr/bin/env python3
"""
Sentinel AV release signer — pure-Python Ed25519 (RFC 8032), no dependencies.

This is the maintainer-side tool for the "free signature" self-update scheme:
the *private* key lives only here (never in the antivirus binary), releases
published on GitHub are signed with it, and the AV verifies the signature
with the embedded public key before installing any update.

Usage:
  python3 sign_release.py keygen <secret_key_file.hex>
      Generate a new keypair. Writes the 32-byte secret key (hex) to the file
      (mode 0600) and prints the public key hex — embed that in
      src/self_update.rs as EMBEDDED_PUBKEY_HEX.

  python3 sign_release.py sign <secret_key_file.hex> <message_file>
      Print the Ed25519 signature (hex) of the message file's exact bytes.

  python3 sign_release.py selftest
      Verify this implementation against the RFC 8032 TEST 1 vector.
"""
import hashlib
import os
import sys

q = 2**255 - 19
l = 2**252 + 27742317777372353535851937790883648493  # group order


def H(m):
    return hashlib.sha512(m).digest()


def inv(x):
    return pow(x, q - 2, q)


d = -121665 * inv(121666) % q
I = pow(2, (q - 1) // 4, q)


def xrecover(y):
    xx = (y * y - 1) * inv(d * y * y + 1) % q
    x = pow(xx, (q + 3) // 8, q)
    if (x * x - xx) % q != 0:
        x = (x * I) % q
    if x % 2 != 0:
        x = q - x
    return x


By = 4 * inv(5) % q
Bx = xrecover(By)
B = [Bx % q, By % q]


def edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    t = d * x1 * x2 * y1 * y2 % q
    x3 = (x1 * y2 + x2 * y1) * inv(1 + t) % q
    y3 = (y1 * y2 + x1 * x2) * inv(1 - t) % q
    return [x3, y3]


def scalarmult(P, e):
    if e == 0:
        return [0, 1]
    Q = scalarmult(P, e // 2)
    Q = edwards(Q, Q)
    if e & 1:
        Q = edwards(Q, P)
    return Q


def encodeint(y):
    return y.to_bytes(32, "little")


def encodepoint(P):
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def bit(h, i):
    return (h[i // 8] >> (i % 8)) & 1


def clamp(h):
    """Secret scalar from the first half of SHA-512(sk), per RFC 8032."""
    return 2**254 + sum(2**i * bit(h, i) for i in range(3, 254))


def publickey(sk32):
    h = H(sk32)
    a = clamp(h)
    A = scalarmult(B, a)
    return encodepoint(A)


def signature(m, sk32, pk):
    h = H(sk32)
    a = clamp(h)
    r = int.from_bytes(H(h[32:64] + m), "little")
    R = scalarmult(B, r)
    encR = encodepoint(R)
    S = (r + int.from_bytes(H(encR + pk + m), "little") * a) % l
    return encR + encodeint(S)


def cmd_keygen(path):
    sk = os.urandom(32)
    pk = publickey(sk)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(sk.hex() + "\n")
    print(pk.hex())
    print(f"# secret key written to {path} (mode 0600) — keep it SAFE and OFFLINE", file=sys.stderr)


def cmd_sign(keyfile, msgfile):
    sk = bytes.fromhex(open(keyfile).read().strip())
    pk = publickey(sk)
    m = open(msgfile, "rb").read()
    print(signature(m, sk, pk).hex())


def cmd_selftest():
    # RFC 8032 TEST 1 (empty message).
    sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pk_expected = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    sig_expected = (
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    pk = publickey(sk)
    assert pk.hex() == pk_expected, f"pubkey mismatch: {pk.hex()}"
    sig = signature(b"", sk, pk)
    assert sig.hex() == sig_expected, f"signature mismatch: {sig.hex()}"
    print("selftest OK: RFC 8032 TEST 1 reproduced (pubkey + signature match)")


if __name__ == "__main__":
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        sys.exit(2)
    if args[0] == "keygen":
        cmd_keygen(args[1])
    elif args[0] == "sign":
        cmd_sign(args[1], args[2])
    elif args[0] == "selftest":
        cmd_selftest()
    else:
        print(f"unknown command: {args[0]}", file=sys.stderr)
        sys.exit(2)
