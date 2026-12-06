"""Contract constants for pqglow: post-quantum Alpenglow, whole protocol.

Every number a design is judged against lives here, with its source. "WP" is the Solana
Alpenglow White Paper v1.2 (29 July 2026); Section 5 is Quantumglow. Constants marked ORGANIZER
are choices of this benchmark, not of the paper, and are the settings to confirm before import
(metric names and score formulas freeze at import).
"""

CONTRACT_VERSION = "pqglow-design-v1"

# --- Reference deployment ---------------------------------------------------------------------

VALIDATORS = 1500            # WP 6.3: "Throughout this paper we used n ~ 1,500"
SLOT_MS = 200                # WP Table 21: block time 200 ms
EPOCH_SLOTS = 18000          # WP Table 21: epoch length L = 18,000 slots
BYZANTINE_PCT = 20           # WP abstract: adversary controls less than 20% of stake
CRASH_PCT = 20               # WP abstract: a further 20% may be offline

# --- Packets ----------------------------------------------------------------------------------

PAYLOAD_MAX = 1160           # WP 5.1: QUIC datagram payload
WIRE_OVERHEAD = 44           # WP Tables 22 and 24: MAC 16 B + headers 28 B on every message
SLOT_FIELD = 8               # WP Tables 22 and 24: slot number
HASH_FIELD = 32              # WP Tables 22 and 24: block hash
BITMAP_BYTES = (VALIDATORS + 7) // 8   # 188 B at n = 1,500 (WP Table 22)

# --- Rotor (block dissemination) ------------------------------------------------------------

DATA_SHREDS = 32             # WP Table 21: gamma
TOTAL_SHREDS = 64            # WP Table 21: Gamma (expansion kappa = 2)
SHRED_PATH_BYTES = 192       # WP 5.3: Merkle path left in a shred once the 64 B signature is gone
SHRED_INDEX_BYTES = 16       # ORGANIZER: slot, slice index, shred index, flag
SLICE_INDEX_FIELD = 4        # ORGANIZER: slice index in a per-slice commitment
MIN_SHRED_DATA = 64          # ORGANIZER: a shred must still carry at least 64 B of block data

# --- Votor thresholds (percent of stake) ------------------------------------------------------

FAST_FINAL_PCT = 80          # WP Table 6
QUORUM_PCT = 60              # WP Table 6
WEAK_APPROVAL_PCT = 20       # WP Definition 61: approvals that create a weak cert
STRONG_APPROVAL_PCT = 60     # WP Definition 63: approvals that create a strong cert

# --- Requirement profiles (ORGANIZER; each line is a decision) ------------------------------

# A profile says which guarantees a design must keep and which primitives it may use. A track
# names one profile, so two tracks can score the same sheet language under different rules.
PROFILES = {
    # The paper's own choices: hash-only consensus at 192 bits, standardized schemes elsewhere.
    "paper": {
        # Lowest NIST security category per component. WP 5.2 fixes 192 bits (category 3) for
        # Ax, WP 5.7 names ML-KEM-768 (3) for channels and allows Falcon-512 (1) for transactions.
        "min_category": {"consensus": 3, "transactions": 1, "channels": 3},
        # Hardness families per component. The paper's consensus uses hashes only.
        "allowed_families": {"consensus": ("hash",), "transactions": ("hash", "lattice"),
                             "channels": ("lattice",)},
        "allow_research": False,            # schemes that are not NIST standards (LaZer, Lemur, ...)
        "attributable_votes": True,         # WP Lemma 67, Corollary 56: a vote proves who cast it
        "transferable_certs": True,         # WP Lemma 73: a cert can be proven to another node
        "finality_proof": True,             # WP 5.7: third parties can check finality
        "max_finality_proof_bytes": None,   # no cap; the size is a reported metric
        "authenticated_execution": False,   # WP 5.3 executes shreds before the block commitment
        "certs_may_fragment": True,         # a certificate message may span several datagrams
    },
    # The same guarantees with every listed primitive admitted: lattice schemes, 128-bit
    # security, and schemes that are not yet standards.
    "open": {
        "min_category": {"consensus": 1, "transactions": 1, "channels": 1},
        "allowed_families": {"consensus": ("hash", "lattice"), "transactions": ("hash", "lattice"),
                             "channels": ("lattice",)},
        "allow_research": True,
        "attributable_votes": True,
        "transferable_certs": True,
        "finality_proof": True,
        "max_finality_proof_bytes": None,
        "authenticated_execution": False,
        "certs_may_fragment": True,
    },
}

# A leader chooses the block every validator signs, so a vote signature must also resist an
# adversary who picks the message before it is signed. The floor is the collision resistance of
# the 256-bit block hash the protocol already relies on (WP 5.2 uses the same yardstick): below
# it the block hash, not the signature, is the weaker link.
CHOSEN_MESSAGE_FLOOR_BITS = 128

# --- Budgets (ORGANIZER) ----------------------------------------------------------------------

# Work a node may do between a trigger and the message it sends (signing, aggregating).
HOT_PATH_COMPUTE_MS = 20               # a tenth of a slot
# Verification work per validator in one good slot, in milliseconds of one reference core.
# Consensus (votes, approvals, certificates, shreds, block commitment): about twice the
# baseline's 23 ms. A score in bytes alone would favour signatures that are slow to verify; this
# budget is what holds that back.
CONSENSUS_VERIFY_BUDGET_MS = 50
# The same in the worst slot (every message of WP Table 14): one core for the whole slot, so
# fallback traffic cannot outrun verification. The baseline needs 102 ms.
CONSENSUS_VERIFY_WORST_BUDGET_MS = 200
# Transaction signatures at the reference load: two cores for the whole slot.
TX_VERIFY_BUDGET_MS = 400
# One-time signatures: the axglow.golf budgets, in SHA-256 compressions.
BUDGET_OTS_SIGN_EXPECTED = 2 ** 16     # Ax needs 33,622 in this model
BUDGET_OTS_KEYGEN = 4096               # per one-time key; Ax needs 1,263
BUDGET_KEYGEN_PER_SLOT = 2 ** 16       # all of a validator's keys for one slot; Ax needs 11,403
OTS_COMPLETENESS_BITS = 128            # honest signing fails with probability <= 2^-128
MAX_CODEWORD_SPACE_BITS = 224          # keeps the digest reduction bias below 2^-32

# --- Reference prices -------------------------------------------------------------------------

# WP Table 13: Ax verifies in 7.5 us on an Apple M4 Max; this model counts 445 compressions.
COMPRESSION_NS = 17

# --- Scoring (ORGANIZER) ----------------------------------------------------------------------

# Share of slots per scenario, per mille. good: the leader's block is fast-finalized.
# skip: the leader is offline and the slot is skipped (mainnet: between 0.12% and 0.27% of slots
# in the epochs read from the public RPC on 2026-12-06). worst: every per-slot
# message maximum of WP Table 14 is sent at once, an upper bound on a contested slot; its 1%
# share is a margin, not a measurement.
SCENARIO_PERMILLE = {"good": 988, "skip": 2, "worst": 10}

# Reference load. Anza, 2026-12-03: "mainnet handled about 1,600 transactions per second".
REF_TPS = 1600
# Reference transaction: a legacy one-signer SOL transfer is 215 B on mainnet today, a 150 B
# message plus a 65 B signature section (count byte and one 64 B Ed25519 signature).
TX_BASE_BYTES = 151
TX_CLASSICAL_AUTH_BYTES = 64
TX_MAX_BYTES = 4096          # transaction v1 limit (SIMD-0385)

# Published cycle counts are converted to time at this clock.
NOMINAL_GHZ = 3.0

# A track is a scope and a profile. Scope "consensus" prices Votor, validator keys, channels and
# block authentication on a fixed reference block. Scope "stack" adds this design's transaction
# authorization at the reference load; it is reported for every design (stackBitsPerSec) but is
# not a track, because the transaction choice does not interact with anything else.
TRACKS = {
    "consensus": {"submission": "submission/consensus", "scope": "consensus", "profile": "paper"},
    "open": {"submission": "submission/open", "scope": "consensus", "profile": "open"},
}

# Shape limits, checked before anything is computed.
MAX_NAMED_ITEMS = 8          # one-time signature definitions, and key groups
MAX_PATH_LEVELS = 40         # deeper than any key tree of this deployment
