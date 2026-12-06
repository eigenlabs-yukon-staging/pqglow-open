"""Registry of cryptographic primitives a design may name.

A design cannot declare its own sizes. Hash-based one-time signatures are computed and executed
by ots.py and execute.py; everything else is looked up here. Sizes are from FIPS 203, 204 and
205 and the Falcon specification. "pq": False entries exist only so the verifier can price
classical Alpenglow as the par line; a submission that names one is rejected.

verify_us is the time to verify one signature on one core, used only for the CPU budgets.
Like the paper's 7.5 us for Ax, each is the fastest published figure for an optimized
implementation. Falcon-512: ePrint 2026/1539 (AVX-512, AMD Zen 5). Falcon-1024:
falcon-sign.info (Intel i5-8259U); no faster figure is published. ML-DSA: pq-crystals.org AVX2
cycle counts (Intel i7-6600U). SLH-DSA: SPHINCS+ round 3.1 specification, Table 6, AVX2
"simple" variants (Haswell). Cycle counts are converted at contract.NOMINAL_GHZ; the ML-DSA and
SLH-DSA counts were measured on the round-3 submissions that the standards derive from.
"""
import contract as K


def _us(cycles: int) -> float:
    return round(cycles / (K.NOMINAL_GHZ * 1000), 1)


SIGNATURES = {
    # sig and pk in bytes, NIST category, hardness family, standardized?, post-quantum?
    "ed25519": dict(sig=64, pk=32, category=0, family="ecc", standard=True, pq=False, verify_us=None),
    "bls12-381": dict(sig=96, pk=48, category=0, family="ecc", standard=True, pq=False, verify_us=None),
    # 3,580 ns in ePrint 2026/1539, Table 1 (falcon-sign.info's portable figure is 35.8 us).
    "falcon-512": dict(sig=666, pk=897, category=1, family="lattice", standard=True, pq=True, verify_us=3.6),
    # 13,650 verifications per second.
    "falcon-1024": dict(sig=1280, pk=1793, category=5, family="lattice", standard=True, pq=True, verify_us=73.3),
    "ml-dsa-44": dict(sig=2420, pk=1312, category=2, family="lattice", standard=True, pq=True,
                      verify_us=_us(118_412)),
    "ml-dsa-65": dict(sig=3309, pk=1952, category=3, family="lattice", standard=True, pq=True,
                      verify_us=_us(179_424)),
    "ml-dsa-87": dict(sig=4627, pk=2592, category=5, family="lattice", standard=True, pq=True,
                      verify_us=_us(279_936)),
    "slh-dsa-sha2-128s": dict(sig=7856, pk=32, category=1, family="hash", standard=True, pq=True,
                              verify_us=_us(861_478)),
    "slh-dsa-sha2-128f": dict(sig=17088, pk=32, category=1, family="hash", standard=True, pq=True,
                              verify_us=_us(2_150_290)),
    "slh-dsa-sha2-192s": dict(sig=16224, pk=48, category=3, family="hash", standard=True, pq=True,
                              verify_us=_us(1_444_030)),
    "slh-dsa-sha2-192f": dict(sig=35664, pk=48, category=3, family="hash", standard=True, pq=True,
                              verify_us=_us(3_492_210)),
    "slh-dsa-sha2-256s": dict(sig=29792, pk=64, category=5, family="hash", standard=True, pq=True,
                              verify_us=_us(1_986_974)),
}

KEMS = {
    # encapsulation key and ciphertext in bytes (FIPS 203, Table 3); WP 5.7 names ML-KEM-768
    "ml-kem-512": dict(pk=800, ct=768, category=1, family="lattice", standard=True),
    "ml-kem-768": dict(pk=1184, ct=1088, category=3, family="lattice", standard=True),
    "ml-kem-1024": dict(pk=1568, ct=1568, category=5, family="lattice", standard=True),
}

# Aggregate signatures. "over" is the single-signer scheme whose signatures are combined; a
# vote must use exactly that scheme for the aggregate to apply (None: the scheme aggregates only
# its own signature format, which no vote in this registry uses). Each entry is one published
# measurement at about a thousand signers and is used as it stands for any quorum of this
# deployment (900 to 1,200 signers). None is standardized. "naive" (concatenation) is not listed:
# it is priced from the vote evidence itself.
AGGREGATES = {
    "bls": dict(over="bls12-381", bytes=96, aggregate_ms=1.0, verify_ms=0.5, family="ecc",
                standard=True, pq=False, category=0),                # WP Tables 12 and 22
    # ePrint 2024/1846, Table 2: 1,024 Falcon-512 signatures, 73.5 KB, 0.6 s to prove.
    # Verification time is the WP Table 12 figure.
    "falcon512-lazer": dict(over="falcon-512", bytes=73_500, aggregate_ms=600.0, verify_ms=250.0,
                            family="lattice", standard=False, pq=True, category=1),
    # ePrint 2026/1161: 2^10 signers, 185.5 KB, 1.16 s to aggregate, 15 ms to verify.
    "lemur": dict(over=None, bytes=185_500, aggregate_ms=1160.0, verify_ms=15.0, family="lattice",
                  standard=False, pq=True, category=1),
    # leanEthereum/leanVM README, read 2026-12-06: 1,300 signatures, 204.4 KiB, 0.382 s, 5.2 ms.
    # (WP Table 12 lists an earlier version at about 400 KB and 2 to 3 s.)
    "leanmultisig": dict(over=None, bytes=209_306, aggregate_ms=382.0, verify_ms=5.2, family="hash",
                         standard=False, pq=True, category=1),
}

# Hash-based constructions: security in bits is 8 x hash bytes (WP 5.2: 24 bytes = 192 bits =
# category 3).
HASH_CATEGORY_BYTES = {1: 16, 3: 24, 5: 32}


def hash_category(hash_bytes: int) -> int:
    """NIST category of an n-byte hash output used for preimage-type security."""
    best = 0
    for cat, nbytes in HASH_CATEGORY_BYTES.items():
        if hash_bytes >= nbytes:
            best = max(best, cat)
    return best
