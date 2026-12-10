# Open profile: 16B target-sum OTS, 6 semantic key groups

## The design

This design modifies the starting submission (Quantumglow as published, `rules.md` Section 9) for the `open` profile while keeping Alpenglow's consensus logic, thresholds, and hash-based consensus authentication.

- **One-time signatures (`hash_based.ots`).** Both encodings use `family: "target-sum"` with `hash_bytes: 16` (128-bit NIST category 1, admitted by the open profile):
  - `nv`: 18 chains with radices `{"226": 11, "227": 7}`, `target_sum: 2351`, `nonce_bytes: 17`. Signature length is 305 B; verification takes 1,713 SHA-256 compressions; key generation takes 4,080 compressions (budget 4,096); expected signing takes 5,080.108 compressions (budget 65,536); security is 128 bits and chosen-message security is 128 bits.
  - `fb`: 21 chains with radices `{"111": 10, "112": 11}`, `target_sum: 1593`, `nonce_bytes: 18`. Signature length is 354 B; verification takes 736 SHA-256 compressions; key generation takes 2,348 compressions (budget 4,096); expected signing takes 59,664.462 compressions (budget 65,536); security is 128 bits and chosen-message security is 128 bits.
- **Validator key groups (`hash_based.groups`).** Six Merkle key groups, all with `hash_bytes: 16`, totaling 14 one-time keys per slot and 57,095 cached nodes (913,520 B per epoch per validator):
  - `hot_nv` (`path_levels: 0`): 1 leaf/slot (`NotarVote`), depth 15, 18,000 cached nodes.
  - `hot_na` (`path_levels: 0`): 1 leaf/slot (`NotarApproval` `own-notar-vote`), depth 15, 18,000 cached nodes.
  - `hot_fv` (`path_levels: 0`): 1 leaf/slot (`FinalVote`), depth 15, 18,000 cached nodes.
  - `cold_ots` (`path_levels: 6`): 8 leaves/slot (3 `NotarFallbackVote`, 4 `NotarFallbackApproval`, 1 `NotarApproval` `any`), depth 18, 2,250 cached nodes.
  - `cold_rev2` (`path_levels: 6`): 2 leaves/slot (`SkipFallbackVote`, `SkipApproval`), depth 16, 563 cached nodes.
  - `cold_rev1` (`path_levels: 6`): 1 leaf/slot (`SkipVote`), depth 15, 282 cached nodes.
- **Votes (`votes`).** `NotarVote` uses `nv` in `hot_nv` (345 B payload). `NotarFallbackVote` uses `fb` in `cold_ots` (490 B payload, including 6 path hashes). `SkipVote` (`cold_rev1`, 120 B payload), `SkipFallbackVote` (`cold_rev2`, 120 B payload), and `FinalVote` (`hot_fv`, 24 B unbundled payload) are 16-byte hash reveals.
- **Certificates (`certificates`).** `mode: "approvals"` with `bundles: [["NotarApproval", "FinalVote"]]`:
  - `NotarApproval`: `when: "own-notar-vote"` is a 16-byte reveal in `hot_na` (bundled with `FinalVote` into a single 40 B payload datagram in the good slot); `when: "any"` is a full `fb` signature in `cold_ots` (490 B payload).
  - `NotarFallbackApproval`: always a full `fb` signature in `cold_ots` (490 B payload), with no by-reference variants.
  - `SkipApproval`: a 16-byte reveal in `cold_rev2` (120 B payload).
- **Blocks (`blocks`).** Unchanged from the starting submission: `granularity: "block"` and `evidence: "notar-vote"`, so shreds carry no signature (952 B data per shred) and the leader's `NotarVote` (345 B payload) is the block commitment sent through the 64 relays.
- **Transactions (`transactions`).** `scheme: "falcon-512"` with `public_key: "registry"` (666 B auth bytes, 817 B reference transaction), changed from `inline` in the starting submission.
- **Channels (`channels`).** `kem: "ml-kem-512"` and `auth: "falcon-512"`, changed from `ml-kem-768` and `slh-dsa-sha2-192s` in the starting submission.
- **Finality proof (`finality_proof`).** Unchanged (`mode: "bundle"`).

## Changes from the starting submission and why each rule holds

1. **16-byte hashes and two target-sum encodings (`nv`, `fb`)** (touches R1, R2, R3, R5, R9, R11, R12):
   - R1, R2, R3: Every `nv` and `fb` signature and every 16-byte reveal is bound to a unique one-time leaf key that opens to the sender's on-chain epoch root, preserving authenticity, attributability, and transferability.
   - R5: The checker provisions 14 distinct one-time keys per slot (the 13 keys of WP Table 14 plus 1 dedicated key for the by-reference `NotarApproval` variant); key generation takes 22,897 compressions per slot (budget 65,536).
   - R9: The largest message payload is 490 B (`NotarFallbackVote`, `NotarApproval` `any`, `NotarFallbackApproval`), within the 1,160 B datagram limit.
   - R11: 16-byte hashes meet the open profile's NIST category 1 (128-bit) floor for consensus, and both `nv` and `fb` have 128 security bits.
   - R12: Both `nv` and `fb` have 128 bits of chosen-message security under secret pseudorandom nonce search starts.
2. **By-reference `NotarApproval` and bundling with `FinalVote`** (touches R1, R3, R4, R5, R6, R7, R9):
   - R4: The `own-notar-vote` variant of `NotarApproval` is one of the three admitted by-reference cases (`rules.md` Section 2). It uses its own reserved key in `hot_na`, carries no block hash, and is counted by a receiver only together with the sender's signed `NotarVote` for the same slot; otherwise the sender uses the full `fb` `any` variant. `SkipVote`, `SkipFallbackVote`, `FinalVote`, and `SkipApproval` name no block, so reveals satisfy R4.
   - R1, R3: Because `NotarVote` is authentic, attributable, and transferable, the by-reference `NotarApproval` inherits those properties.
   - R6, R7: Approvals mode keeps the fixed 20% weak and 60% strong thresholds with no aggregation. `NotarApproval` and `FinalVote` share the `notar-cert` trigger and fit in one 40 B payload datagram when bundled.
3. **Six semantic key groups with `path_levels` 0 (hot) and 6 (cold)** (touches R5, R9, R10):
   - Separating the 3 hot leaves into single-leaf `path_levels: 0` trees keeps good-slot payloads minimal and reduces each hot leaf's tree depth to 15, yielding a 471,124 B finality proof (300 by-reference notar approvals with their referenced notar votes plus 900 final votes, R10).
   - Partitioning the 11 cold leaves into full power-of-two trees of sizes 8, 2, and 1 at `path_levels: 6` avoids padded leaf slots while keeping worst-slot verification at 197.54 ms of one core (budget 200 ms) and good-slot verification at 45.763 ms (budget 50 ms).
4. **Blocks, transactions, and channels** (touches R8, R9, R11, R13):
   - R8, R9: The block commitment is the leader's `NotarVote` (345 B payload), which is attributable, transferable, and fits one datagram.
   - R11, R13: Transactions use stateless `falcon-512` (category 1, lattice) with `registry` public keys, giving an 817 B reference transaction (limit 4,096 B) and 1.152 ms verification per slot (budget 400 ms). Channels use `ml-kem-512` (meeting the open profile's category 1 `lattice` floor for channels) and `falcon-512` (meeting the open profile's category 1 `hash` or `lattice` floor for consensus).

## Checker output (`pqglow_gate`)

| Metric | Value |
| --- | ---: |
| `passed` / `stage` | `true` / `verified` |
| `profile` | `open` |
| `design_sha256` | `a5c61cf83d98e1f0ad3c6f2c6130dac4aad80d973a7dd2c2661dd0e0f6b16a2b` |
| **Score: `consensus_bits_per_sec`** | **36,686,335 bit/s** |
| `stack_bits_per_sec` | 57,773,112 bit/s |
| `classical_consensus_bits_per_sec` (par) | 67,469,408 bit/s |
| `votor_good_bits_per_sec` | 28,361,080 bit/s |
| `votor_skip_bits_per_sec` | 19,666,880 bit/s |
| `votor_worst_bits_per_sec` | 313,051,160 bit/s |
| `key_list_bytes_per_epoch` | 913,520 B |
| `key_distribution_bits_per_sec` | 3,043,037 bit/s |
| `one_time_keys_per_slot` | 14 |
| `max_message_payload_bytes` | 490 B |
| `finality_proof_bytes` | 471,124 B |
| `transaction_auth_bytes` | 666 B |
| `consensus_verify_core_ms` | 45.763 ms (limit 50 ms) |
| `consensus_verify_worst_core_ms` | 197.54 ms (limit 200 ms) |
| `executed_variants` / `modelled_variants` / `rejection_tests` | 9 / 0 / 456 |

## Scope and limits

All figures and statements above apply strictly to the rules, cost model, budgets, and reference deployment of `rules.md` under the `open` profile. This submission makes no claim of security on a real network, optimality, or novelty.
