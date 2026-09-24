#!/usr/bin/env python3
# Copyright 2026 Stellar Quanta Labs
# Licensed under the Apache License, Version 2.0. See LICENSE and NOTICE.
"""
ML-DSA signature VERIFICATION, written from NIST FIPS 204 (Module-Lattice-Based
Digital Signature Standard, August 2024).

Parameter sets ML-DSA-65 and ML-DSA-87. Verification only: this module cannot
sign, and holds no code path that touches a secret key.

DEPENDENCIES: none. Python's standard library provides SHAKE128 and SHAKE256
through hashlib, which is everything ML-DSA needs. There is no pip install, no
vendored third-party source, and nothing to diff against a package registry.
That is the point of this file. A reader who wants to know what verifies a
Ghoststamp signature can read it here, in about three hundred lines, instead of
auditing a bundled implementation.

Algorithm numbers in comments refer to FIPS 204.

CORRESPONDENCE
  Ghoststamp signs the composite frame hash as raw bytes (the 64-byte SHA-512
  digest, not its hex text) using pure ML-DSA with an empty context string.
  That is FIPS 204 Algorithm 3 with ctx = b"", which prefixes the message with
  the two bytes 0x00 0x00 before calling Algorithm 8. See verify() below.
"""

import hashlib

# ---------------------------------------------------------------- field
Q = 8380417
N = 256
D = 13
ZETA = 1753


def _brv8(i):
    return int(format(i, "08b")[::-1], 2)


ZETAS = [pow(ZETA, _brv8(i), Q) for i in range(256)]
INV256 = pow(256, Q - 2, Q)


# ---------------------------------------------------------------- parameters
class ParamSet:
    """FIPS 204 Table 1. beta = tau * eta; the byte lengths are derived, not
    quoted, so a transcription error in a constant cannot pass unnoticed."""

    def __init__(self, name, tau, lam, gamma1, gamma2, k, ell, eta, omega):
        self.name = name
        self.tau = tau
        self.lam = lam
        self.gamma1 = gamma1
        self.gamma2 = gamma2
        self.k = k
        self.ell = ell
        self.eta = eta
        self.omega = omega
        self.beta = tau * eta
        self.c_tilde_bytes = lam // 4
        # Algorithm 22: 32 seed bytes + k polynomials of 256 coefficients at
        # (bitlen(q-1) - d) bits each.
        self.pk_bytes = 32 + 32 * k * ((Q - 1).bit_length() - D)
        # Algorithm 26: c_tilde + ell packed z polynomials + the hint.
        self.z_poly_bytes = 32 * (2 * gamma1 - 1).bit_length()
        self.sig_bytes = self.c_tilde_bytes + ell * self.z_poly_bytes + omega + k
        # Algorithm 28: w1 coefficients live in [0, (q-1)/(2*gamma2) - 1].
        self.w1_bitlen = ((Q - 1) // (2 * gamma2) - 1).bit_length()


ML_DSA_65 = ParamSet("ML-DSA-65", tau=49, lam=192, gamma1=1 << 19,
                     gamma2=(Q - 1) // 32, k=6, ell=5, eta=4, omega=55)
ML_DSA_87 = ParamSet("ML-DSA-87", tau=60, lam=256, gamma1=1 << 19,
                     gamma2=(Q - 1) // 32, k=8, ell=7, eta=2, omega=75)

PARAM_SETS = {p.name: p for p in (ML_DSA_65, ML_DSA_87)}


def param_set_for_sizes(sig_len, pk_len):
    """Legacy receipts do not name a signature algorithm. The byte lengths are
    unambiguous across the parameter sets this module implements."""
    for p in PARAM_SETS.values():
        if p.sig_bytes == sig_len and p.pk_bytes == pk_len:
            return p
    return None


# ---------------------------------------------------------------- XOF
class _Shake:
    """Incremental squeeze. hashlib has no streaming squeeze, so the digest is
    re-taken at a larger length and the already-consumed prefix skipped. SHAKE
    output is a prefix-stable stream, so this yields the same bytes."""

    def __init__(self, bits, data):
        self.bits = bits
        self.data = data
        self.pos = 0
        self.buf = b""

    def read(self, n):
        if len(self.buf) - self.pos < n:
            want = max(len(self.buf) * 2, self.pos + n, 512)
            h = hashlib.shake_128() if self.bits == 128 else hashlib.shake_256()
            h.update(self.data)
            self.buf = h.digest(want)
        out = self.buf[self.pos:self.pos + n]
        self.pos += n
        return out


def _h(data, outlen):
    x = hashlib.shake_256()
    x.update(data)
    return x.digest(outlen)


# ---------------------------------------------------------------- arithmetic
def _ntt(w):
    a = list(w)
    k = 0
    length = 128
    while length >= 1:
        start = 0
        while start < N:
            k += 1
            z = ZETAS[k]
            for j in range(start, start + length):
                t = (z * a[j + length]) % Q
                a[j + length] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
            start += 2 * length
        length //= 2
    return a


def _intt(w):
    a = list(w)
    k = 256
    length = 1
    while length < N:
        start = 0
        while start < N:
            k -= 1
            z = (-ZETAS[k]) % Q
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % Q
                a[j + length] = (z * ((t - a[j + length]) % Q)) % Q
            start += 2 * length
        length *= 2
    return [(INV256 * x) % Q for x in a]


def _centered(x):
    x %= Q
    return x - Q if x > Q // 2 else x


def _inf_norm(polys):
    return max(abs(_centered(c)) for p in polys for c in p)


# ---------------------------------------------------------------- packing
def _simple_bit_unpack(data, bitlen):
    """Algorithm 19."""
    total = int.from_bytes(data, "little")
    mask = (1 << bitlen) - 1
    return [(total >> (bitlen * i)) & mask for i in range(N)]


def _bit_unpack(data, a, b):
    """Algorithm 20. Coefficients in [-a, b], stored as b - coeff."""
    bitlen = (a + b).bit_length()
    total = int.from_bytes(data, "little")
    mask = (1 << bitlen) - 1
    return [(b - ((total >> (bitlen * i)) & mask)) % Q for i in range(N)]


def _simple_bit_pack(coeffs, bitlen):
    """Algorithm 16."""
    total = 0
    for i, c in enumerate(coeffs):
        total |= (c & ((1 << bitlen) - 1)) << (bitlen * i)
    return total.to_bytes(32 * bitlen, "little")


# ---------------------------------------------------------------- decode
def _pk_decode(p, pk):
    """Algorithm 22."""
    if len(pk) != p.pk_bytes:
        raise ValueError(f"{p.name} public key is {p.pk_bytes} bytes, got {len(pk)}")
    rho = pk[:32]
    t1 = []
    off = 32
    step = 32 * ((Q - 1).bit_length() - D)
    for _ in range(p.k):
        t1.append(_simple_bit_unpack(pk[off:off + step], (Q - 1).bit_length() - D))
        off += step
    return rho, t1


def _hint_bit_unpack(p, y):
    """Algorithm 21. Returns k polynomials of 0/1, or None if malformed.

    A malformed hint is a real rejection condition, not a parse inconvenience:
    it is how a signature with a tampered hint section is caught."""
    h = [[0] * N for _ in range(p.k)]
    index = 0
    for i in range(p.k):
        end = y[p.omega + i]
        if end < index or end > p.omega:
            return None
        first = index
        while index < end:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    for j in range(index, p.omega):
        if y[j] != 0:
            return None
    return h


def _sig_decode(p, sig):
    """Algorithm 26."""
    if len(sig) != p.sig_bytes:
        raise ValueError(f"{p.name} signature is {p.sig_bytes} bytes, got {len(sig)}")
    c_tilde = sig[:p.c_tilde_bytes]
    z = []
    off = p.c_tilde_bytes
    for _ in range(p.ell):
        z.append(_bit_unpack(sig[off:off + p.z_poly_bytes], p.gamma1 - 1, p.gamma1))
        off += p.z_poly_bytes
    return c_tilde, z, _hint_bit_unpack(p, sig[off:])


# ---------------------------------------------------------------- sampling
def _sample_in_ball(p, c_tilde):
    """Algorithm 29. Eight sign bytes are squeezed regardless of tau; the first
    tau bits of them are used."""
    c = [0] * N
    s = _Shake(256, c_tilde)
    signs = int.from_bytes(s.read(8), "little")
    bit = 0
    for i in range(N - p.tau, N):
        while True:
            j = s.read(1)[0]
            if j <= i:
                break
        c[i] = c[j]
        c[j] = 1 - 2 * ((signs >> bit) & 1)
        bit += 1
    return c


def _rej_ntt_poly(seed):
    """Algorithm 30. Returns a polynomial already in the NTT domain."""
    s = _Shake(128, seed)
    a = []
    while len(a) < N:
        b = s.read(3)
        z = ((b[2] & 0x7F) << 16) | (b[1] << 8) | b[0]
        if z < Q:
            a.append(z)
    return a


def _expand_a(p, rho):
    """Algorithm 32."""
    return [[_rej_ntt_poly(rho + bytes([s, r])) for s in range(p.ell)]
            for r in range(p.k)]


# ---------------------------------------------------------------- rounding
def _decompose(p, r):
    """Algorithm 36."""
    r %= Q
    r0 = r % (2 * p.gamma2)
    if r0 > p.gamma2:
        r0 -= 2 * p.gamma2
    if r - r0 == Q - 1:
        return 0, r0 - 1
    return (r - r0) // (2 * p.gamma2), r0


def _use_hint(p, hbit, r):
    """Algorithm 40."""
    m = (Q - 1) // (2 * p.gamma2)
    r1, r0 = _decompose(p, r)
    if hbit == 1:
        return (r1 + 1) % m if r0 > 0 else (r1 - 1) % m
    return r1


def _w1_encode(p, w1):
    """Algorithm 28."""
    return b"".join(_simple_bit_pack(poly, p.w1_bitlen) for poly in w1)


# ---------------------------------------------------------------- verify
def verify_internal(p, pk, message, sig):
    """Algorithm 8, ML-DSA.Verify_internal.

    Returns (ok, reason). A false with a reason is a rejection this code
    performed, never a step it skipped."""
    rho, t1 = _pk_decode(p, pk)
    c_tilde, z, h = _sig_decode(p, sig)
    if h is None:
        return False, "malformed hint section"

    norm = _inf_norm(z)
    if norm >= p.gamma1 - p.beta:
        return False, f"z infinity norm {norm} is not below gamma1-beta {p.gamma1 - p.beta}"

    a_hat = _expand_a(p, rho)
    tr = _h(pk, 64)
    mu = _h(tr + message, 64)
    c_hat = _ntt(_sample_in_ball(p, c_tilde))

    z_hat = [_ntt(poly) for poly in z]
    t1_scaled_hat = [_ntt([(x << D) % Q for x in poly]) for poly in t1]

    w_approx = []
    for i in range(p.k):
        acc = [0] * N
        for j in range(p.ell):
            prod = [(x * y) % Q for x, y in zip(a_hat[i][j], z_hat[j])]
            acc = [(x + y) % Q for x, y in zip(acc, prod)]
        ct = [(x * y) % Q for x, y in zip(c_hat, t1_scaled_hat[i])]
        w_approx.append(_intt([(x - y) % Q for x, y in zip(acc, ct)]))

    w1 = [[_use_hint(p, h[i][j], w_approx[i][j]) for j in range(N)]
          for i in range(p.k)]
    c_tilde_prime = _h(mu + _w1_encode(p, w1), p.c_tilde_bytes)

    if c_tilde_prime != c_tilde:
        return False, "challenge does not reproduce"
    return True, "ok"


def verify(p, pk, message, sig, ctx=b""):
    """Algorithm 3, ML-DSA.Verify. Pure ML-DSA with a context string, which for
    Ghoststamp is always empty."""
    if len(ctx) > 255:
        return False, "context string longer than 255 bytes"
    return verify_internal(p, pk, bytes([0, len(ctx)]) + ctx + message, sig)


if __name__ == "__main__":
    for p in PARAM_SETS.values():
        print(f"{p.name}: public key {p.pk_bytes} bytes, signature {p.sig_bytes} bytes, "
              f"tau {p.tau}, (k,l) ({p.k},{p.ell}), eta {p.eta}, omega {p.omega}, "
              f"beta {p.beta}, w1 {p.w1_bitlen} bits")
