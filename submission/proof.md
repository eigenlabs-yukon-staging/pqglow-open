# Positive-skewness multi-radix 16B OTS with 6 semantic key groups

## The design

This design sheet targets the `open` profile of `rules.md` (`pqglow-design-v1`). It keeps consensus-message authentication (votes, approvals, and block commitments) entirely hash-based (16-byte hashes, NIST category 1), while using lattice primitives (`ml-kem-512` and `falcon-512`) for channel handshakes and transactions, and changing the one-time signatures, approval variants, datagram bundling, key-group layout, transaction public-key placement, and channel handshake primitives relative to the starting submission (Quantumglow as published, `rules.md` Section 9).

Component by component:

- **One-time signatures (`hash_based.ots`, `family: "target-sum"`, `hash_bytes: 16`):**
  - `nv` (used for `NotarVote` and the block commitment): 18 chains with positive-skewness mixed radices `{"220": 2, "221": 14, "223": 1, "228": 1}` (sum of `radix - 1` is `M = 3,967`), `target_sum: 2253`, `nonce_bytes: 17`. Signature size is `17 + 18 * 16 = 305` B; verification is `1,721` SHA-256 compressions (`1,714` chain steps + `2` digest + `5` public-key); key generation is `3,990` compressions per key; expected signing is `4,488.718` compressions (`log2(attempts) = 10.113559`); `securityBits = 128`, `chosenMessageBits = 128` (`valid_bits = 130.113586`, `r = 125.886441`, `(valid_bits + r) / 2 = 128.000014`, capped at `8 * 16 = 128`).
  - `fb` (used for `NotarFallbackVote`, the `any` variant of `NotarApproval`, and `NotarFallbackApproval`): 21 chains with positive-skewness mixed radices `{"104": 1, "106": 15, "107": 2, "110": 1, "111": 2}` (`M = 2,219`), `target_sum: 1480`, `nonce_bytes: 18`. Signature size is `18 + 21 * 16 = 354` B; verification is `747` compressions (`739` chain steps + `2` digest + `6` public-key); key generation is `2,246` compressions per key; expected signing is `24,233.969` compressions (`log2(attempts) = 13.472372`); `securityBits = 128`, `chosenMessageBits = 128` (`valid_bits = 128.00000038`, `r = 130.527628`, `(valid_bits + r) / 2 = 129.263814`, capped at `8 * 16 = 128`).

- **Votes (`votes`):**
  - `NotarVote`: one-time signature `nv` in key group `hot_nv` (`305` B evidence, `345` B payload with 8 B slot and 32 B block hash).
  - `NotarFallbackVote` (up to 3 per slot): one-time signature `fb` in key group `cold_ots` (`354 + 96 = 450` B evidence including 6-level Merkle path, `490` B payload).
  - `SkipVote`: 16-byte hash reveal in key group `cold_skip` (`16 + 96 = 112` B evidence including 6-level path, `120` B payload).
  - `SkipFallbackVote`: 16-byte hash reveal in key group `cold_sfv` (`16 + 96 = 112` B evidence including 6-level path, `120` B payload).
  - `FinalVote`: 16-byte hash reveal in key group `hot_fv` (`16` B evidence, `24` B payload when sent alone).

- **Certificates (`certificates`):**
  - `mode: "approvals"` (unchanged from the starting submission).
  - `NotarApproval`: two variants. When `own-notar-vote` holds (the sender cast a `NotarVote` for that block in that slot), it uses a 16-byte hash reveal under its own reserved key in `hot_na` (omitting the 32-byte block hash and bound by reference to the sender's `NotarVote`). For `any` other case, it carries a full `fb` signature in `cold_ots` (`490` B payload).
  - `NotarFallbackApproval` (up to 4 per slot): unconditional full `fb` signature in `cold_ots` (`490` B payload); no by-reference variants are provisioned.
  - `SkipApproval`: 16-byte hash reveal in `cold_skip` (`16 + 96 = 112` B evidence including 6-level path, `120` B payload).
  - `bundles`: `[["NotarApproval", "FinalVote"]]`. In a good slot, both are triggered by `notar-cert` and share one 40-byte payload datagram (`8` B slot + `16` B `NotarApproval` reveal + `16` B `FinalVote` reveal; `84` B on the wire with 44 B MAC and headers).

- **Validator keys (`hash_based.groups`, all `hash_bytes: 16`):**
  The 14 one-time keys provisioned per slot (9 full-signature keys and 5 reveal keys) are partitioned into six semantic key groups. Every group's per-slot key count is a power of two (`1, 1, 1, 8, 2, 1`), so there are no padded leaf positions within any per-slot subtree; across the 18,000 active slots of an epoch, each group's Merkle tree adds 15 epoch levels (`2^15 = 32,768` slot positions):

  | Group | Members | Keys / slot | Active epoch keys | `slot_levels` | Tree depth | `path_levels` | Cached nodes / epoch |
  | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
  | `hot_nv` | `NotarVote` | 1 | 18,000 | 0 | 15 | 0 | 18,000 |
  | `hot_na` | `NotarApproval` (`own-notar-vote`) | 1 | 18,000 | 0 | 15 | 0 | 18,000 |
  | `hot_fv` | `FinalVote` | 1 | 18,000 | 0 | 15 | 0 | 18,000 |
  | `cold_ots` | `NotarFallbackVote` (3), `NotarApproval` (`any`, 1), `NotarFallbackApproval` (4) | 8 | 144,000 | 3 | 18 | 6 | 2,250 |
  | `cold_skip` | `SkipVote` (1), `SkipApproval` (1) | 2 | 36,000 | 1 | 16 | 6 | 563 |
  | `cold_sfv` | `SkipFallbackVote` (1) | 1 | 18,000 | 0 | 15 | 6 | 282 |
  | **Total** | | **14** | **252,000** | | | | **57,095** |

  Each validator's epoch key list consists of `57,095` 16-byte cached nodes (`key_list_bytes_per_epoch = 913,520` B), which it sends to each of `1,499` peers (`1,369,366,480` B total upload per epoch, `3,043,037` bit/s amortized over 18,000 slots).

- **Blocks (`blocks`):** Unchanged in structure from the starting submission (`granularity: "block"`, `evidence: "notar-vote"`): unsigned shreds (952 B data per shred) and one block commitment equal to the leader's `NotarVote` (`nv`, 305 B signature, 345 B payload) forwarded through 64 relays.
- **Transactions (`transactions`):** `scheme: "falcon-512"`, `public_key: "registry"` (changed from `inline` in the starting submission). Reference transaction authorization is `666` B (`817` B total transaction size).
- **Channels (`channels`):** `kem: "ml-kem-512"`, `auth: "falcon-512"` (changed from `ml-kem-768` and `slh-dsa-sha2-192s` in the starting submission; `4,830` bit/s amortized over the epoch).
- **Finality proof (`finality_proof`):** `mode: "bundle"` (unchanged from the starting submission).

## Changes from the starting submission and why rules R1 to R13 hold

1. **16-byte hash primitives and positive-skewness mixed-radix target-sum OTS (`nv`, `fb`) in place of 24-byte `ax` (touches R1, R2, R3, R5, R8, R9, R11, R12, budgets):**
   - **R1–R3, R8:** Every vote, approval, and block commitment is a one-time signature or hash reveal bound to a unique leaf key opening to the validator's on-chain epoch root, preserving authenticity, attributability, and transferability.
   - **R9:** Largest message payload is `490` B (`8` B slot + `32` B block hash + `354` B `fb` + `96` B 6-level path), well within the `1,160` B datagram limit. Block commitment payload is `345` B.
   - **R11:** The `open` profile sets the consensus floor at NIST category 1 (128-bit) and admits hash-based primitives; 16-byte hashes and `securityBits = 128` for both `nv` and `fb` meet this floor.
   - **R12:** Both `nv` and `fb` satisfy `chosenMessageBits = min(valid_bits, (valid_bits + r) / 2, 8 * hash_bytes) = 128` without relying on rounding (`nv`: `valid_bits = 130.113586`, `(valid_bits + r) / 2 = 128.000014`; `fb`: `valid_bits = 128.00000038`, `(valid_bits + r) / 2 = 129.263814`).
   - **Budgets:** Per-key keygen is `3,990` (`nv`) and `2,246` (`fb`), both `<= 4,096`; total slot keygen is `21,991 <= 65,536`; expected signing is `4,488.718` (`nv`) and `24,233.969` (`fb`), both `<= 65,536`; honest signing failure probability is far below `2^-128`; consensus verification is `45.976` ms (`<= 50` ms) in a good slot and `199.995` ms (`<= 200` ms) in the worst slot.

2. **By-reference `NotarApproval` (`own-notar-vote`) and `["NotarApproval", "FinalVote"]` bundling (touches R1, R3, R4, R5, R6, R7, R9, R10):**
   - **R4:** Reveals for block-naming messages appear only in the admitted `NotarApproval` (`own-notar-vote`) case, referencing the sender's signed `NotarVote` in the same slot under its own dedicated one-time key in `hot_na`. `NotarApproval` (`any`) and `NotarFallbackApproval` always carry full `fb` signatures. Reveals for `SkipVote`, `SkipFallbackVote`, `FinalVote`, and `SkipApproval` sign 0-bit (slot-only) messages.
   - **R1, R3:** The by-reference approval inherits authenticity and transferability from both its own reveal key (`hot_na`) and the referenced signed `NotarVote` (`hot_nv`).
   - **R5:** Adding the dedicated `hot_na` key provisions 14 keys per slot (the 13 keys of WP Table 14 plus 1 key for the by-reference `NotarApproval` variant); no one-time key is ever reused.
   - **R6, R7:** Approvals mode keeps the fixed 20% weak and 60% strong thresholds with no certificate aggregation. Bundling combines only `NotarApproval` and `FinalVote`, which share the `notar-cert` trigger; the bundled payload is `40` B (`<= 1,160` B).

3. **Six semantic key groups with `path_levels` 0 (hot) and 6 (cold) (touches R1–R3, R9, R10, budgets):**
   - Placing `NotarVote`, `NotarApproval` (`own-notar-vote`), and `FinalVote` in separate single-leaf groups gives `depth = 15` (`slot_levels = 0`, a `240` B leaf-to-root path in the finality proof), while `path_levels = 0` avoids carrying Merkle paths on the wire in good slots.
   - **R10:** A third party holding only on-chain roots can verify finality via `20% notar approvals + 60% final votes`: `300` by-reference `NotarApproval` entries (each `16` B reveal + `240` B 15-level opening + referenced `NotarVote` of `305` B + `240` B 15-level opening = `801` B) and `900` `FinalVote` entries (each `16` B reveal + `240` B 15-level opening = `256` B), plus headers (`228 + 196 = 424` B), totaling `471,124` B.

4. **Registry public keys for transactions and NIST category-1 channel handshakes (touches R11, R13, budgets):**
   - **R11, R13:** `falcon-512` with `public_key: "registry"` is a stateless many-time NIST category-1 lattice signature giving an `817` B reference transaction (`<= 4,096` B) and `1.152` ms transaction verification per slot (`<= 400` ms).
   - **R11:** `ml-kem-512` and `falcon-512` both satisfy the `open` profile's category-1 channel and consensus floors.

## Checker output

All numbers below are returned directly by the protected checker (`pqglow_gate`, `open` profile; `design_sha256`: `d33beab3602bc9e338c5ffb0409291bf30782824e8555ef2548597b7890fe64e`):

| Metric | Starting submission | This submission |
| --- | ---: | ---: |
| `passed` / `stage` | `true` / `verified` | `true` / `verified` |
| **`consensus_bits_per_sec` (score)** | **155,905,959** | **36,686,335** |
| `stack_bits_per_sec` | 205,976,347 | 57,773,112 |
| `classical_consensus_bits_per_sec` (par) | 67,469,408 | 67,469,408 |
| `votor_good_bits_per_sec` | 128,794,080 | 28,361,080 |
| `votor_skip_bits_per_sec` | 9,113,920 | 19,666,880 |
| `votor_worst_bits_per_sec` | 577,294,880 | 313,051,160 |
| `key_list_bytes_per_epoch` | 5,616,000 | 913,520 |
| `key_distribution_bits_per_sec` | 18,707,520 | 3,043,037 |
| `one_time_keys_per_slot` | 13 | 14 |
| `max_message_payload_bytes` | 992 | 490 |
| `finality_proof_bytes` | 854,824 | 471,124 |
| `transaction_auth_bytes` | 1,563 | 666 |
| `consensus_verify_core_ms` (good slot, budget 50 ms) | 23.601 | 45.976 |
| `consensus_verify_worst_core_ms` (worst slot, budget 200 ms) | 103.057 | 199.995 |
| `executed_variants` / `modelled_variants` | 8 / 0 | 9 / 0 |
| `rejection_tests` | 513 | 456 |

## Scope and limits

All figures and rule checks apply strictly to the rules, budgets, cost model, and reference deployment of `rules.md` (`pqglow-design-v1`, `open` profile). This document makes no claim that the design is secure on a real network, that it is optimal, or that any idea in it is new.
