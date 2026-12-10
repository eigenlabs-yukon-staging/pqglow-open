# Open profile: low-keygen unbalanced OTS and 6 semantic key groups

## 1. The design, component by component

This design sheet operates under the `open` profile of `rules.md` (NIST category 1 floor, hash or lattice primitives admitted for consensus and transactions, ML-KEM for channels, research aggregates admitted). Every consensus vote and approval remains hash-based (`consensusFamilies: "hash"`).

- **One-time signatures (`hash_based.ots`, both `family: "target-sum"`, `hash_bytes: 16`):**
  - `nv` (used for `NotarVote`): 18 chains with radices `{"221": 11, "222": 7}` (total chain steps `M = 3,967`), `target_sum: 2253`, `nonce_bytes: 17`. Signature length is `17 + 18 * 16 = 305` bytes; worst-case verification is `1,721` SHA-256 compressions (`1,714` chain steps + `2` digest + `5` public key); key generation is `3,990` compressions (budget `4,096`); expected signing is `4,488.719` compressions (`log2(attempts) = 10.113559`, budget `65,536`); `securityBits = 128`, `chosenMessageBits = 128` (`valid_bits = 130.114280`, unpredictable nonce bits `r = 8 * nonce_bytes - log2(attempts) = 125.886441`, `(valid_bits + r)/2 = 128.000360`, capped at `8 * hash_bytes = 128` in `ots.py`).
  - `fb` (used for `NotarFallbackVote`, `NotarApproval` `any`, and `NotarFallbackApproval`): 21 chains with unbalanced radices `{"100": 1, "107": 20}` (total chain steps `M = 2,219`), `target_sum: 1480`, `nonce_bytes: 18`. Signature length is `18 + 21 * 16 = 354` bytes; worst-case verification is `747` SHA-256 compressions (`739` chain steps + `2` digest + `6` public key); key generation is `2,246` compressions (budget `4,096`); expected signing is `24,238.446` compressions (`log2(attempts) = 13.472656`, budget `65,536`); `securityBits = 128`, `chosenMessageBits = 128` (`valid_bits = 128.000540`, `r = 130.527344`, `(valid_bits + r)/2 = 129.263942`, capped at `8 * hash_bytes = 128` in `ots.py`). Using an asymmetric pair of radices (`100` and `107`) increases the digit-sum variance at the same `(M, T)`, lowering expected signing attempts compared with balanced `{"106": 7, "107": 14}` (`24,250.378` compressions) while keeping `valid_bits > 128.0`.
- **Key groups (`hash_based.groups`, all `hash_bytes: 16`; 6 semantic key groups, each one Merkle tree per validator over the 18,000-slot epoch, totaling 14 one-time keys per slot = 252,000 keys per epoch and 57,095 cached nodes = 913,520 bytes per epoch):**
  - `hot_nv` (`path_levels: 0`, `1` key per slot [`NotarVote`], `18,000` keys per epoch, `slot_levels = 0`, tree depth `15`, `18,000` cached nodes).
  - `hot_na` (`path_levels: 0`, `1` key per slot [`NotarApproval` `own-notar-vote`], `18,000` keys per epoch, `slot_levels = 0`, tree depth `15`, `18,000` cached nodes).
  - `hot_fv` (`path_levels: 0`, `1` key per slot [`FinalVote`], `18,000` keys per epoch, `slot_levels = 0`, tree depth `15`, `18,000` cached nodes).
  - `cold_ots` (`path_levels: 6`, `8` keys per slot [3 `NotarFallbackVote`, 1 `NotarApproval` `any`, 4 `NotarFallbackApproval`], `144,000` keys per epoch, `slot_levels = 3`, tree depth `18`, `2,250` cached nodes).
  - `cold_rev2` (`path_levels: 6`, `2` keys per slot [`SkipFallbackVote`, `SkipApproval`], `36,000` keys per epoch, `slot_levels = 1`, tree depth `16`, `563` cached nodes).
  - `cold_rev1` (`path_levels: 6`, `1` key per slot [`SkipVote`], `18,000` keys per epoch, `slot_levels = 0`, tree depth `15`, `282` cached nodes).
- **Votes (`votes`):**
  - `NotarVote`: `ots` (`nv`, group `hot_nv`), 305 B evidence, 345 B datagram payload (`8 + 32 + 305`).
  - `NotarFallbackVote`: `ots` (`fb`, group `cold_ots`), `354 + 6 * 16 = 450` B evidence, 490 B datagram payload (`8 + 32 + 450`).
  - `SkipVote`: `reveal` (group `cold_rev1`), `16 + 6 * 16 = 112` B evidence, 120 B datagram payload (`8 + 112`).
  - `SkipFallbackVote`: `reveal` (group `cold_rev2`), `16 + 6 * 16 = 112` B evidence, 120 B datagram payload (`8 + 112`).
  - `FinalVote`: `reveal` (group `hot_fv`), 16 B evidence, 24 B standalone payload (`8 + 16`), bundled with `NotarApproval` in the good slot.
- **Certificates (`certificates`):**
  - `mode: "approvals"` with `bundles: [["NotarApproval", "FinalVote"]]`.
  - `NotarApproval`: two variants — `when: "own-notar-vote"` uses a 16 B `reveal` in `hot_na` (referencing the sender's `NotarVote` for that slot and omitting the block hash; bundled with `FinalVote` into one 40 B payload `8 + 16 + 16`); `when: "any"` uses `fb` in `cold_ots` (490 B payload).
  - `NotarFallbackApproval`: unconditional `fb` in `cold_ots` (490 B payload); no by-reference variants.
  - `SkipApproval`: `reveal` in `cold_rev2` (120 B payload).
- **Blocks (`blocks`):** unchanged from the starting submission — `granularity: "block"`, `evidence: "notar-vote"` (unsigned shreds with 952 B data capacity; block commitment is the leader's 345 B `NotarVote` payload sent through the 64 relays).
- **Transactions (`transactions`):** `scheme: "falcon-512"`, `public_key: "registry"` (666 B transaction authorization, 817 B reference transaction, `1.152` ms/slot verification on one core).
- **Channels (`channels`):** `kem: "ml-kem-512"`, `auth: "falcon-512"`.
- **Finality proof (`finality_proof`):** unchanged from the starting submission — `mode: "bundle"`. The smallest bundle is 20% `NotarApproval` (`own-notar-vote`, each carrying its reveal, referenced `NotarVote`, and both 15-level openings) plus 60% `FinalVote` (each with its 15-level opening): `471,124` bytes.

## 2. Changes from the starting submission and rules touched

Compared with the starting submission (Quantumglow as published in `rules.md` Section 9, `155,905,959` bit/s):

1. **16-byte hash-based primitives and split target-sum OTS (`nv` and `fb`) replacing 24-byte `ax`** (touches R1–R5, R8, R9, R11, R12, and the Section 4 budgets):
   - Shrinks `NotarVote` evidence from 952 B to 305 B and cold full-signature evidence from 952 B to 354 B (+ 96 B path), while reducing the revealed hash itself from 24 B to 16 B (+ 96 B path for cold reveals in `cold_rev1` and `cold_rev2`).
   - Splitting `nv` (18 chains, 305 B, `1,721` verify compressions) from `fb` (21 chains, 354 B, `747` verify compressions) keeps good-slot upload small while keeping both good-slot (`45.976` ms / 50 ms) and worst-slot (`199.995` ms / 200 ms) verification within budget and keeping key generation (`3,990` and `2,246` vs `4,096` per key; `21,991` vs `65,536` per slot) and expected signing (`4,488.719` and `24,238.446` vs `65,536`) well inside budget.
2. **By-reference `NotarApproval` (`own-notar-vote`) and `["NotarApproval", "FinalVote"]` bundling** (touches R1–R5, R9):
   - In the good scenario, a validator that already signed a `NotarVote` for the block sends a 16 B reveal under its dedicated `hot_na` key, bundled with its 16 B `FinalVote` into one 40 B datagram payload. Both messages share the `notar-cert` trigger.
   - `NotarFallbackApproval` uses full `fb` signatures unconditionally, avoiding extra cached keys for unpriced by-reference fallback variants.
3. **Six semantic key groups (`hot_nv`, `hot_na`, `hot_fv` at `path_levels: 0`; `cold_ots`, `cold_rev2`, `cold_rev1` at `path_levels: 6`)** (touches R1–R5, R9, R10):
   - Each group is one Merkle tree over 18,000 slots times its per-slot key count. Every group's per-slot key count (`1, 1, 1, 8, 2, 1`) is a power of two, avoiding unused padding within each slot's subtree (while the 18,000-slot epoch occupies 18,000 of the `2^15 = 32,768` slot positions across the 15 epoch levels). Hot groups cache every key at level 0 (`54,000` cached nodes); cold groups carry 6 path hashes (`3,095` cached nodes at level 6), cutting the per-validator epoch key list (`key_list_bytes_per_epoch`) from `5,616,000` B to `913,520` B (`key_distribution_bits_per_sec` from `18,707,520` to `3,043,037` bit/s) and contributing to shrinking `finality_proof_bytes` from `854,824` B to `471,124` B (depth 15 on each hot tree vs depth 19 in the starting submission).
4. **Transactions public key changed from `inline` to `registry`** (touches R11, R13, and consensus shred verification count):
   - Keeps `falcon-512` and reduces the reference transaction from `1,714` B to `817` B (`<= 4,096` B), lowering `stack_bits_per_sec` (`57,773,112` bit/s) and shred count in `verify_core_ms`.
5. **Channel handshake switched from `ml-kem-768` + `slh-dsa-sha2-192s` to `ml-kem-512` + `falcon-512`** (touches R11):
   - Both meet the `open` profile's NIST category 1 floor (`ml-kem-512` is lattice KEM category 1; `falcon-512` is lattice signature category 1) and cut channel overhead to `4,830` bit/s.
6. **Blocks and finality proof mode**: unchanged (`granularity: "block"`, `evidence: "notar-vote"`; `finality_proof.mode: "bundle"`).

## 3. Why every rule R1 to R13 holds

- **R1 (authentic):** Every vote and approval carries a one-time signature or hash reveal under a secret key held only by its sender, opening to that sender's epoch Merkle root.
- **R2 (attributable):** Every vote uses `ots` or `reveal` (never `mac`), so any two conflicting votes prove misbehavior to any third party holding on-chain roots.
- **R3 (transferable):** Every approval uses `ots` or `reveal` (and the by-reference `NotarApproval` inherits transferability from both its own reveal and the referenced `NotarVote` `ots`), so certificates are transferable.
- **R4 (hash reveals):** Standalone reveals are used only on 0-bit messages (`SkipVote`, `SkipFallbackVote`, `FinalVote`, `SkipApproval`). The only reveal on a block-naming message is `NotarApproval` with `when: "own-notar-vote"`, one of the three admitted by-reference cases; receivers count it only with the sender's matching `NotarVote` for the same slot.
- **R5 (one-time key provisioning):** The checker provisions 14 distinct one-time keys per slot (252,000 keys across the 18,000-slot epoch) across the six groups (one per possible message instance in WP Table 14 plus the dedicated `hot_na` key per slot), so no one-time key is ever reused.
- **R6, R7 (thresholds and aggregation):** Uses `approvals` mode with the fixed 20%/60% thresholds and no hot-path aggregation.
- **R8 (block commitment):** The leader's `NotarVote` (`nv` OTS) is both attributable and transferable.
- **R9 (1,160 B datagram limit):** Largest datagram payload is `490` B (`NotarFallbackVote`, `NotarApproval` `any`, `NotarFallbackApproval`); `NotarVote` and the block commitment are `345` B; bundled `NotarApproval` + `FinalVote` is `40` B; skip messages are `120` B. All fit well below `1,160` B.
- **R10 (finality proof):** Bundle mode produces a `471,124` B third-party proof from 20% by-reference `NotarApproval`s (each paired with its referenced `NotarVote`) and 60% `FinalVote`s with their full 15-level Merkle openings to on-chain roots.
- **R11 (security floor and families, `open` profile):** 16-byte SHA-256 hashes (category 1, hash), `falcon-512` (category 1, lattice), and `ml-kem-512` (category 1, lattice) all satisfy the `open` profile's category-1 floors and allowed hardness families.
- **R12 (chosen-message security >= 128 bits):** Both `nv` (`valid_bits = 130.114280`, `(valid_bits + r)/2 = 128.000360`) and `fb` (`valid_bits = 128.000540`, `(valid_bits + r)/2 = 129.263942`) report `chosenMessageBits = min(valid_bits, (valid_bits + r)/2, 8 * hash_bytes) = 128` (`>= 128`) and honest signing failure `<= 2^-128`.
- **R13 (transactions):** `falcon-512` is a stateless many-time scheme; a reference transaction with registry key is `817` B (`<= 4,096` B) and verifies in `1.152` ms/slot (`<= 400` ms).

## 4. Checker results (`pqglow_gate`, `open` profile)

| Metric | Starting submission | This submission |
| --- | ---: | ---: |
| `consensus_bits_per_sec` (score) | 155,905,959 | **36,686,335** |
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
| `consensus_verify_core_ms` (budget 50) | 23.601 | 45.976 |
| `consensus_verify_worst_core_ms` (budget 200) | 103.057 | 199.995 |
| `executed_variants` / `modelled_variants` | 8 / 0 | 9 / 0 |
| `rejection_tests` | 513 | 456 |
| `design_sha256` | `0394c850...` | `e9c0e708080eaccabb7cfaf5e46bd93c4d71ccc0438c5e08bbff6a2df9526118` |

## 5. Scope and limits

Every metric in Section 4 above is produced directly by the protected checker `pqglow_gate`, and intermediate quantities in Sections 1–3 follow the checker's `ots.py`, `model.py`, and `verify.py` definitions under the rules, budgets, cost model, and reference deployment of `rules.md`. This submission makes no claim of security on a real network, optimality, or novelty.
