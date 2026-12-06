"""Hash-based one-time signatures: exact analysis and a reference implementation.

This is the axglow.golf model (WOTS with target-sum or checksum encodings over a counted
SHA-256 oracle), generalized to hash outputs of 16 to 32 bytes. Nothing is sampled: sizes,
worst-case verification work and grinding probabilities are exact.

Oracle: SHA-256 over an input zero-padded to a multiple of 64 bytes; each 64-byte block is one
compression. Input layouts (byte lengths):
  secret start  H(0x01 | seed 32 | kid 16 | i u16)            1 compression
  chain step    H(0x02 | kid 16 | i u16 | j u16 | x n)        1 compression for n <= 43
  digest        H(0x03 | kid 16 | nonce nb | message 32)      ceil((49 + nb) / 64)
  public key    H(0x04 | kid 16 | y_1 .. y_v)[:n]             ceil((17 + v n) / 64)
  nonce start   H(0x0a | seed 32 | kid 16 | message 32)       2 compressions, secret
kid is the public 16-byte identity of one one-time key.

Two security figures are reported. securityBits is the work to forge without choosing what is
signed: invert a chain step or hit the signed codeword with a fresh digest. chosenMessageBits
is the work when the adversary chooses the message before it is signed, as a leader chooses the
block every validator votes on: it then needs only two messages with the same codeword. The
signer therefore starts its nonce search at a secret pseudorandom point. With N valid codewords
and r nonce bits left unpredictable after the search, the generic attack costs
2^((log2 N + r) / 2), the usual bound for randomized hashing; r = 0 for a counter from zero.
"""
from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from fractions import Fraction

import contract as K

BLOCK = 64
KEY_ID_BYTES = 16
MESSAGE_BYTES = 32
TAG_SECRET, TAG_CHAIN, TAG_DIGEST, TAG_PUBLIC, TAG_NONCE = 0x01, 0x02, 0x03, 0x04, 0x0A
MIN_HASH_BYTES, MAX_HASH_BYTES = 16, 32
MAX_CHAINS, MIN_RADIX, MAX_RADIX, MAX_NONCE_BYTES = 128, 2, 256, 32


class ParamError(ValueError):
    pass


@dataclass(frozen=True)
class Params:
    family: str                 # "target-sum" or "checksum"
    hash_bytes: int             # n: bytes per chain value and per one-time public key
    radices: tuple[int, ...]    # message digit radices
    target_sum: int | None      # T (target-sum only)
    nonce_bytes: int            # grinding counter carried in the signature
    checksum_radix: int | None = None


def blocks(nbytes: int) -> int:
    return -(-nbytes // BLOCK)


def parse(raw: dict) -> Params:
    if not isinstance(raw, dict):
        raise ParamError("a one-time signature definition must be an object")
    unknown = set(raw) - {"family", "hash_bytes", "radices", "target_sum", "nonce_bytes", "note"}
    if unknown:
        raise ParamError(f"unknown fields: {sorted(unknown)}")
    if "note" in raw and not isinstance(raw["note"], str):
        raise ParamError("note must be a string")
    family = raw.get("family")
    if family not in ("target-sum", "checksum"):
        raise ParamError("family must be 'target-sum' or 'checksum'")
    n, nb, radices = raw.get("hash_bytes"), raw.get("nonce_bytes", 0), raw.get("radices")
    for name, value in (("hash_bytes", n), ("nonce_bytes", nb)):
        if type(value) is not int:
            raise ParamError(f"{name} must be an integer")
    if not (MIN_HASH_BYTES <= n <= MAX_HASH_BYTES):
        raise ParamError(f"hash_bytes must be in [{MIN_HASH_BYTES}, {MAX_HASH_BYTES}]")
    if not (0 <= nb <= MAX_NONCE_BYTES):
        raise ParamError(f"nonce_bytes must be in [0, {MAX_NONCE_BYTES}]")
    if isinstance(radices, dict):
        expanded, total = [], 0
        for key in radices:
            if not (isinstance(key, str) and key.isascii() and key.isdigit() and len(key) <= 3):
                raise ParamError("radix map keys must be plain decimal integers")
        for key, count in sorted(radices.items(), key=lambda kv: int(kv[0])):
            if type(count) is not int or not (0 <= count <= MAX_CHAINS):
                raise ParamError(f"radix counts must be integers in [0, {MAX_CHAINS}]")
            total += count
            if total > MAX_CHAINS:
                raise ParamError(f"at most {MAX_CHAINS} message chains")
            expanded += [int(key)] * count
        radices = expanded
    if not isinstance(radices, list) or not radices or any(type(r) is not int for r in radices):
        raise ParamError("radices must be a nonempty list of integers or a {radix: count} map")
    if len(radices) > MAX_CHAINS:
        raise ParamError(f"at most {MAX_CHAINS} message chains")
    if any(not (MIN_RADIX <= r <= MAX_RADIX) for r in radices):
        raise ParamError(f"every radix must be in [{MIN_RADIX}, {MAX_RADIX}]")
    if sum(math.log2(r) for r in radices) > K.MAX_CODEWORD_SPACE_BITS + 1e-9:
        raise ParamError(f"codeword space exceeds 2^{K.MAX_CODEWORD_SPACE_BITS}")
    T = raw.get("target_sum")
    if family == "target-sum":
        if type(T) is not int or not (0 <= T <= sum(r - 1 for r in radices)):
            raise ParamError("target_sum must be an integer in [0, sum(radix - 1)]")
        return Params(family, n, tuple(radices), T, nb)
    if T is not None:
        raise ParamError("checksum family takes no target_sum")
    if len(set(radices)) != 1:
        raise ParamError("checksum family uses one radix for every message digit")
    return Params(family, n, tuple(radices), None, nb, radices[0])


def checksum_digits(p: Params) -> int:
    w, l1 = p.checksum_radix, len(p.radices)
    cmax, l2 = l1 * (w - 1), 1
    while w ** l2 <= cmax:
        l2 += 1
    return l2


def chain_radices(p: Params) -> tuple[int, ...]:
    if p.family == "target-sum":
        return p.radices
    return p.radices + (p.checksum_radix,) * checksum_digits(p)


def codeword_space(p: Params) -> int:
    return math.prod(p.radices)


def sum_distribution(radices: tuple[int, ...]) -> list[int]:
    """counts[s] = number of digit vectors with these radices whose digits sum to s."""
    counts = [1]
    for r in radices:
        prefix = [0]
        for c in counts:
            prefix.append(prefix[-1] + c)
        size = len(counts)
        counts = [prefix[min(s, size - 1) + 1] - prefix[max(0, s - r + 1)] for s in range(size + r - 1)]
    return counts


def analyse(p: Params) -> dict:
    """Every metric of one parameter set, and its contract violations (empty = admissible)."""
    radices = chain_radices(p)
    v, n = len(radices), p.hash_bytes
    space = codeword_space(p)
    space_bits = math.log2(space)
    sig_bytes = p.nonce_bytes + v * n
    step_c = blocks(1 + KEY_ID_BYTES + 2 + 2 + n)
    dig_c = blocks(1 + KEY_ID_BYTES + p.nonce_bytes + MESSAGE_BYTES)
    pk_c = blocks(1 + KEY_ID_BYTES + v * n)
    secret_c = blocks(1 + 32 + KEY_ID_BYTES + 2)
    max_steps = sum(r - 1 for r in radices)

    if p.family == "target-sum":
        counts = sum_distribution(p.radices)
        valid = counts[p.target_sum]
        hit = Fraction(valid, space)
        verify_steps = max_steps - p.target_sum
        sign_steps = p.target_sum
    else:
        hit, valid = Fraction(1), space
        w, l1, l2 = p.checksum_radix, len(p.radices), checksum_digits(p)
        worst = 0
        for c in range(l1 * (w - 1) + 1):
            x, digit_sum = c, 0
            for _ in range(l2):
                digit_sum += w - 1 - x % w
                x //= w
            worst = max(worst, c + digit_sum)
        verify_steps = worst
        counts = sum_distribution(p.radices)
        total = 0
        for s, cnt in enumerate(counts):
            if cnt:
                x, csum = l1 * (w - 1) - s, 0
                for _ in range(l2):
                    csum += x % w
                    x //= w
                total += cnt * (s + csum)
        sign_steps = total / space
    violations = []
    if hit == 0:
        violations.append("no digest can reach the target sum")
        attempts = math.inf
    else:
        attempts = float(1 / hit)
    max_codeword_prob = Fraction((2 ** 256) // space + 1, 2 ** 256)
    enc_bits = -math.log2(max_codeword_prob)
    security_bits = min(enc_bits, 8 * n)

    # Chosen-message security: half of (valid codeword bits + unpredictable nonce bits), and
    # never more than a second preimage on the codeword.
    if valid > 0 and attempts != math.inf:
        valid_bits = math.log2(valid)
        nonce_bits = max(0.0, 8 * p.nonce_bytes - math.log2(attempts))
        chosen_bits = min(valid_bits, (valid_bits + nonce_bits) / 2, 8 * n)
    else:
        chosen_bits = 0.0

    nonce_c = blocks(1 + 32 + KEY_ID_BYTES + MESSAGE_BYTES)
    verify_c = dig_c + verify_steps * step_c + pk_c
    sign_c = nonce_c + attempts * dig_c + v * secret_c + sign_steps * step_c
    keygen_c = v * secret_c + max_steps * step_c + pk_c

    if hit == 1:
        fail_log2 = -math.inf
    elif hit == 0:
        fail_log2 = 0.0
    else:
        fail_log2 = (256 ** p.nonce_bytes) * math.log2(1 - float(hit))
    if space_bits > K.MAX_CODEWORD_SPACE_BITS:
        violations.append(f"codeword space 2^{space_bits:.2f} exceeds 2^{K.MAX_CODEWORD_SPACE_BITS}")
    if fail_log2 > -K.OTS_COMPLETENESS_BITS:
        violations.append(f"honest signing fails with probability 2^{fail_log2:.1f} "
                          f"(> 2^-{K.OTS_COMPLETENESS_BITS}); add nonce bytes")
    if sign_c > K.BUDGET_OTS_SIGN_EXPECTED:
        violations.append(f"expected signing {sign_c:.0f} compressions exceeds {K.BUDGET_OTS_SIGN_EXPECTED}")
    if keygen_c > K.BUDGET_OTS_KEYGEN:
        violations.append(f"keygen {keygen_c} compressions per key exceeds {K.BUDGET_OTS_KEYGEN}")
    if step_c != 1:
        violations.append("a chain step must fit one compression")
    return {
        "family": p.family, "hashBytes": n, "chains": v, "targetSum": p.target_sum,
        "nonceBytes": p.nonce_bytes, "signatureBytes": sig_bytes,
        "verifyCompressions": verify_c, "verifyChainSteps": verify_steps,
        "signExpectedAttemptsLog2": math.log2(attempts) if attempts not in (0, math.inf) else None,
        "signExpectedCompressions": round(sign_c, 3) if sign_c != math.inf else None,
        "keygenCompressions": keygen_c,
        "securityBits": round(security_bits, 4),
        "chosenMessageBits": round(chosen_bits, 4),
        "violations": violations,
    }


class Oracle:
    """Counted SHA-256: one compression per 64-byte block of zero-padded input."""

    def __init__(self) -> None:
        self.compressions = 0

    def __call__(self, data: bytes) -> bytes:
        pad = (-len(data)) % BLOCK
        if pad or not data:
            data = data + b"\x00" * (pad or BLOCK)
        self.compressions += len(data) // BLOCK
        return hashlib.sha256(data).digest()


def _u16(x: int) -> bytes:
    return x.to_bytes(2, "little")


class Scheme:
    """Reference keygen, sign and verify for one parameter set."""

    def __init__(self, p: Params) -> None:
        self.p = p
        self.radices = chain_radices(p)
        self.space = codeword_space(p)
        self.signature_bytes = p.nonce_bytes + len(self.radices) * p.hash_bytes

    def _start(self, H: Oracle, seed: bytes, kid: bytes, i: int) -> bytes:
        return H(bytes([TAG_SECRET]) + seed + kid + _u16(i))[: self.p.hash_bytes]

    def _walk(self, H: Oracle, kid: bytes, i: int, start: int, stop: int, x: bytes) -> bytes:
        for j in range(start, stop):
            x = H(bytes([TAG_CHAIN]) + kid + _u16(i) + _u16(j) + x)[: self.p.hash_bytes]
        return x

    def _public(self, H: Oracle, kid: bytes, ends: list[bytes]) -> bytes:
        return H(bytes([TAG_PUBLIC]) + kid + b"".join(ends))[: self.p.hash_bytes]

    def _codeword(self, H: Oracle, kid: bytes, nonce: bytes, message: bytes) -> list[int] | None:
        p = self.p
        x = int.from_bytes(H(bytes([TAG_DIGEST]) + kid + nonce + message), "little") % self.space
        digits = []
        for r in p.radices:
            digits.append(x % r)
            x //= r
        if p.family == "target-sum":
            return digits if sum(digits) == p.target_sum else None
        w = p.checksum_radix
        c = sum(w - 1 - d for d in digits)
        for _ in range(checksum_digits(p)):
            digits.append(c % w)
            c //= w
        return digits

    def keygen(self, H: Oracle, seed: bytes, kid: bytes) -> bytes:
        ends = [self._walk(H, kid, i, 0, r - 1, self._start(H, seed, kid, i))
                for i, r in enumerate(self.radices)]
        return self._public(H, kid, ends)

    def sign(self, H: Oracle, seed: bytes, kid: bytes, message: bytes) -> bytes:
        p = self.p
        modulus = 256 ** p.nonce_bytes
        # The search starts at a point only the signer can compute, so nobody who chooses the
        # message can tell in advance which nonce the signature will carry.
        start = int.from_bytes(H(bytes([TAG_NONCE]) + seed + kid + message), "little") % modulus
        for attempt in range(modulus):
            nonce = ((start + attempt) % modulus).to_bytes(p.nonce_bytes, "little")
            digits = self._codeword(H, kid, nonce, message)
            if digits is not None:
                break
        else:
            raise RuntimeError("nonce space exhausted")
        return nonce + b"".join(self._walk(H, kid, i, 0, d, self._start(H, seed, kid, i))
                                for i, d in enumerate(digits))

    def recover(self, H: Oracle, kid: bytes, message: bytes, sig: bytes) -> bytes | None:
        """The one-time public key this signature verifies under, or None if malformed."""
        p = self.p
        if len(sig) != self.signature_bytes:
            return None
        nonce, body = sig[: p.nonce_bytes], sig[p.nonce_bytes:]
        digits = self._codeword(H, kid, nonce, message)
        if digits is None:
            return None
        n = p.hash_bytes
        ends = [self._walk(H, kid, i, d, r - 1, body[i * n:(i + 1) * n])
                for i, (d, r) in enumerate(zip(digits, self.radices))]
        return self._public(H, kid, ends)
