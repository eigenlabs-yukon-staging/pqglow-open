"""Two reference designs in the sheet language.

QUANTUMGLOW is the baseline: Quantumglow as published in WP Section 5. CLASSICAL is Alpenglow
with BLS and Ed25519 (WP Sections 2 and 6.4); it is not post-quantum and is priced only as the
par line a post-quantum design is compared with.
"""

AX = {"family": "target-sum", "hash_bytes": 24, "radices": {"32": 39}, "target_sum": 781, "nonce_bytes": 16}

_FULL = {"evidence": {"kind": "ots", "ots": "ax", "group": "epoch"}}
_ZERO = {"evidence": {"kind": "reveal", "group": "epoch"}}

QUANTUMGLOW = {
    "name": "Quantumglow as published",
    "hash_based": {
        # WP 5.2: WOTS-TS with w = 32, T = 781; every one-time key is cached by every validator.
        "ots": {"ax": AX},
        "groups": {"epoch": {"hash_bytes": 24, "path_levels": 0}},
    },
    "votes": {
        "NotarVote": _FULL, "NotarFallbackVote": _FULL,
        "SkipVote": _ZERO, "SkipFallbackVote": _ZERO, "FinalVote": _ZERO,
    },
    "certificates": {
        "mode": "approvals",
        "approvals": {"NotarApproval": _FULL, "NotarFallbackApproval": _FULL, "SkipApproval": _ZERO},
        "bundles": [],
    },
    # WP 5.3: shreds carry no signature; the leader's notar vote is the block commitment.
    "blocks": {"granularity": "block", "evidence": "notar-vote"},
    # WP 5.7 allows ML-DSA-44 or Falcon-512; Anza's prototype uses Falcon-512. The paper does not
    # say where the public key travels; the baseline puts it in the transaction.
    "transactions": {"scheme": "falcon-512", "public_key": "inline"},
    # WP 5.7: ML-KEM-768. The paper names no handshake signature; SLH-DSA keeps consensus hash-only.
    "channels": {"kem": "ml-kem-768", "auth": "slh-dsa-sha2-192s"},
    "finality_proof": {"mode": "bundle"},
}

_BLS = {"evidence": {"kind": "sig", "scheme": "bls12-381"}}

CLASSICAL = {
    "name": "Alpenglow (BLS and Ed25519)",
    "votes": {name: _BLS for name in
              ("NotarVote", "NotarFallbackVote", "SkipVote", "SkipFallbackVote", "FinalVote")},
    "certificates": {"mode": "broadcast", "aggregate": "bls"},
    "blocks": {"granularity": "shred", "evidence": {"kind": "sig", "scheme": "ed25519"}},
    "transactions": {"scheme": "ed25519", "public_key": "registry"},
    "channels": {"kem": None, "auth": None},
    "finality_proof": {"mode": "aggregate", "aggregate": "bls"},
}
