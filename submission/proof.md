# Open profile: heterogeneous cold OTS (1726/742/741 vc), six power-of-two key groups

## 1. The design, component by component

This design targets the `open` profile of `rules.md` (NIST category 1 floor, hash or lattice consensus, research schemes admitted) while keeping all Votor votes and approvals hash-based (16-byte SHA-256 outputs).

### One-time signatures (`hash_based.ots`)

Three 16-byte target-sum WOTS encodings are declared, allocating the 200 ms worst-slot verification budget (while retaining `1.019 ms` of worst-slot verification headroom) across the hot `NotarVote` (`1` key/slot) and the two cold full-signature classes (`3` `NotarFallbackVote` keys/slot and `5` cold approval keys/slot: `1` `NotarApproval` `any` + `4` `NotarFallbackApproval`):

| Name | Family | `hash_bytes` | Chains (`v`) | Radices (`{radix: count}`) | `target_sum` (`T`) | `nonce_bytes` | Sig size (`v*16 + nb`) | Verify comp (`vc`) | Keygen comp | Expected sign comp | `securityBits` / `chosenMessageBits` |
| --- | --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `nv` | `target-sum` | 16 | 18 | `{"219": 9, "220": 9}` | 2,214 | 17 | 305 B | 1,726 | 3,956 | 4,285.347 | 128 / 128 |
| `fb_nfv` | `target-sum` | 16 | 21 | `{"106": 1, "107": 1, "108": 8, "109": 7, "110": 3, "112": 1}` | 1,527 | 18 | 354 B | 742 | 2,288 | 35,174.177 | 128 / 128 |
| `fb_app` | `target-sum` | 16 | 21 | `{"107": 1, "108": 1, "109": 14, "110": 5}` | 1,537 | 18 | 354 B | 741 | 2,297 | 38,113.258 | 128 / 128 |

For every encoding, `securityBits` and `chosenMessageBits` are capped at `8 * hash_bytes = 128` bits; unrounded `log2(valid)` and `(log2(valid) + r) / 2` (where `r = max(0, 8 * nonce_bytes - log2(attempts))` is the remaining unpredictable nonce entropy) both exceed `128.0` bits (`nv`: `130.0030` and `128.0003`; `fb_nfv`: `128.00000046` and `128.9814`; `fb_app`: `128.000021` and `128.9212`).

### Validator key groups (`hash_based.groups`)

Six Merkle key groups, all with `hash_bytes = 16`, hold `14` one-time keys per slot (`9` for full one-time signatures and `5` for hash reveals). Each group's per-slot key count `m` is a power of two (`1, 1, 1, 8, 2, 1`), so there are zero padded leaf positions inside each slot's subtree (`slot_levels = ceil(log2(m))`). Across an 18,000-slot epoch, each group's tree adds `15` epoch levels (`depth = slot_levels + 15`, spanning `2^15 = 32,768` slot positions with `18,000` active slots and `18,000 * m` active leaves):

| Group | Assigned message instances | Keys/slot (`m`) | `slot_levels` | Tree `depth` | `path_levels` (`p`) | Carried path (`p*16`) | Cached nodes/epoch | Cached bytes/epoch (`nodes*16`) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `g_nv` | `NotarVote` (1) | 1 | 0 | 15 | 0 | 0 B | 18,000 | 288,000 B |
| `g_nar` | `NotarApproval` (`own-notar-vote`, 1) | 1 | 0 | 15 | 0 | 0 B | 18,000 | 288,000 B |
| `g_fv` | `FinalVote` (1) | 1 | 0 | 15 | 0 | 0 B | 18,000 | 288,000 B |
| `g_fall` | `NotarFallbackVote` (3), `NotarFallbackApproval` (4), `SkipApproval` (1) | 8 | 3 | 18 | 6 | 96 B | 2,250 | 36,000 B |
| `g_sf` | `SkipFallbackVote` (1), `NotarApproval` (`any`, 1) | 2 | 1 | 16 | 6 | 96 B | 563 | 9,008 B |
| `g_sk` | `SkipVote` (1) | 1 | 0 | 15 | 6 | 96 B | 282 | 4,512 B |
| **Total** | **14 keys/slot (`9` OTS, `5` reveals)** | **14** | — | — | — | — | **57,095** | **913,520 B** |

### Votes (`votes`)

- `NotarVote`: one-time signature `nv` (305 B) in `g_nv` (`p = 0`, 0 B path). Wire payload: `8 (slot) + 32 (block hash) + 305 = 345 B`.
- `NotarFallbackVote` (up to 3/slot): one-time signature `fb_nfv` (354 B) in `g_fall` (`p = 6`, 96 B path). Wire payload: `8 + 32 + 354 + 96 = 490 B`.
- `SkipVote`: 16-byte hash reveal in `g_sk` (`p = 6`, 96 B path). Wire payload: `8 + 16 + 96 = 120 B`.
- `SkipFallbackVote`: 16-byte hash reveal in `g_sf` (`p = 6`, 96 B path). Wire payload: `8 + 16 + 96 = 120 B`.
- `FinalVote`: 16-byte hash reveal in `g_fv` (`p = 0`, 0 B path). Standalone wire payload: `8 + 16 = 24 B`.

### Certificates (`certificates`)

- Mode: `approvals` (no broadcast certificate messages).
- `bundles`: `[["NotarApproval", "FinalVote"]]`. In a good slot, when a node sends both `NotarApproval` (`own-notar-vote`) and `FinalVote` on the same `notar-cert` trigger, they share one 40-byte payload datagram (`8 (slot) + 16 (NotarApproval reveal) + 16 (FinalVote reveal) = 40 B`).
- `NotarApproval`: two variants:
  1. `when: "own-notar-vote"`: 16-byte hash reveal in `g_nar` (`p = 0`, 0 B path), referencing the sender's own `NotarVote` in that slot (no block hash carried).
  2. `when: "any"`: one-time signature `fb_app` (354 B) in `g_sf` (`p = 6`, 96 B path). Wire payload: `8 + 32 + 354 + 96 = 490 B`.
- `NotarFallbackApproval` (up to 4/slot): always a full one-time signature `fb_app` (354 B) in `g_fall` (`p = 6`, 96 B path), with no by-reference variants. Wire payload: `8 + 32 + 354 + 96 = 490 B`.
- `SkipApproval`: 16-byte hash reveal in `g_fall` (`p = 6`, 96 B path). Wire payload: `8 + 16 + 96 = 120 B`.

### Blocks, transactions, channels, and finality proof

- **Blocks (`blocks`)**: unchanged from the starting submission in structure — `granularity: "block"`, `evidence: "notar-vote"`. Shreds carry no signature (`952 B` data/shred), and the leader's 345-byte `NotarVote` payload serves as the block commitment sent via the 64 relays.
- **Transactions (`transactions`)**: `scheme: "falcon-512"`, `public_key: "registry"` (666 B signature auth; `151 + 666 = 817 B` reference transaction, changed from `inline` in the starting submission).
- **Channels (`channels`)**: `kem: "ml-kem-512"`, `auth: "falcon-512"` (changed from `ml-kem-768` and `slh-dsa-sha2-192s` in the starting submission).
- **Finality proof (`finality_proof`)**: unchanged mode (`bundle`). Because `g_nv`, `g_nar`, and `g_fv` each have `depth = 15` and `path_levels = 0`, opening any one-time key leaf to its on-chain epoch root adds `15 * 16 = 240 B`. In a bundled finality proof, the slot number (`8 B`), block hash (`32 B`, for block-naming sections), and signer bitmap (`188 B`) are carried once in the section header (`8 + 32 + 188 = 228 B` for the notar-approval section; `8 + 188 = 196 B` for the final-vote section), while each signer contributes only its evidence bytes plus its 240 B Merkle opening (not the per-message slot/hash wire header): `305 B (nv signature) + 240 B (opening) = 545 B` for the referenced `NotarVote`, `16 B (reveal) + 240 B (opening) = 256 B` for the by-reference `NotarApproval` (`545 + 256 = 801 B` combined per signer), and `16 B (reveal) + 240 B (opening) = 256 B` for each `FinalVote`. The checker-reported smallest bundle (`20%` = 300 notar approvals + `60%` = 900 final votes) therefore totals `(228 + 300 * 801) + (196 + 900 * 256) = 240,528 + 230,596 = 471,124 B`.

## 2. Changes from the starting submission and why rules R1–R13 hold

Relative to Quantumglow as published (155,905,959 bit/s):

1. **16-byte hashes and three compact target-sum OTS encodings (`nv`, `fb_nfv`, `fb_app`)** in place of 24-byte `Ax` (952 B). Touches R1, R2, R3, R9, R11, R12, and the signing/keygen/verification budgets.
2. **By-reference `NotarApproval` (`own-notar-vote`) bundled with `FinalVote`**, with `NotarFallbackApproval` kept as full `fb_app` signatures. Touches R1, R3, R4, R5, R9, R10.
3. **Six tiered power-of-two key groups** (`p = 0` for the 3 hot good-slot keys, `p = 6` for the 11 cold keys in `8 + 2 + 1`). Touches R1, R2, R3, R5, R9, R10, and the verification/keygen budgets.
4. **Transactions with `public_key: "registry"`** (`falcon-512`, 817 B reference transaction). Touches R11 and R13.
5. **Channels with `ml-kem-512` and `falcon-512`**. Touches R11.

Rule-by-rule verification:

- **R1 (Authentic), R2 (Attributable), R3 (Transferable):** Every vote and approval uses a one-time signature (`nv`, `fb_nfv`, `fb_app`) or a hash reveal under a reserved one-time key opening to the validator's on-chain Merkle root (`mac` is never used). Both evidence kinds used here (`ots` and `reveal`) are authentic, attributable, and transferable. For by-reference `NotarApproval` (`own-notar-vote`), the inherited properties are the intersection of its reveal and the sender's `NotarVote` (`nv`), so it retains all three properties.
- **R4 (Hash reveals):** Direct hash reveals are used only for the four block-free messages (`SkipVote`, `SkipFallbackVote`, `FinalVote`, `SkipApproval`). The only block-naming reveal is `NotarApproval` (`own-notar-vote`), which is bound by reference to the sender's signed `NotarVote` in the same slot under its own reserved key in `g_nar`.
- **R5 (One-time key provisioning):** The checker provisions all `14` distinct per-slot keys (`1` `NotarVote`, `3` `NotarFallbackVote`, `1` `SkipVote`, `1` `SkipFallbackVote`, `1` `FinalVote`, `1` `NotarApproval` by-reference, `1` `NotarApproval` `any`, `4` `NotarFallbackApproval`, `1` `SkipApproval`), one per message instance a validator may ever send in a slot.
- **R6, R7 (Certificates):** Mode `approvals` uses the fixed 20%/60% weak/strong approval thresholds and no on-path certificate aggregation. The single bundle `["NotarApproval", "FinalVote"]` pairs two messages sharing the `notar-cert` trigger.
- **R8, R9 (Block commitment and 1,160 B datagram limit):** The block commitment is the leader's `NotarVote` (`nv`), which is attributable and transferable and has wire payload `345 B`. The largest single message payload across all scenarios is `490 B` (`NotarFallbackVote`, `NotarApproval` `any`, `NotarFallbackApproval`), well below `1,160 B`. The bundled good-slot datagram is `40 B`.
- **R10 (Finality proof):** Mode `bundle` produces a `471,124 B` proof verifiable from on-chain roots alone (`20%` `NotarApproval` + `60%` `FinalVote`).
- **R11 (Security floors and hardness families, `open` profile):** `open` requires NIST category 1 (`128` bits) across consensus, channels, and transactions, admitting hash/lattice for consensus and transactions and lattice KEMs for channels. Every primitive meets the floor: 16-byte SHA-256 hashes (category 1, hash), `ml-kem-512` (category 1, lattice), and `falcon-512` (category 1, lattice).
- **R12 (Chosen-message OTS security >= 128 bits):** All three OTS definitions (`nv`, `fb_nfv`, `fb_app`) achieve `chosenMessageBits = 128` (and unrounded `log2(valid)` and `(log2(valid) + r) / 2` both strictly above `128.0`), with honest signing failure probability below `2^-128`.
- **R13 (Transactions):** `falcon-512` is a stateless many-time signature; with `public_key: "registry"`, a reference transaction is `151 + 666 = 817 B <= 4,096 B`, verifying in `1.152 ms` per slot (`<= 400 ms`).
- **Compute budgets:** Consensus verification is `46.109 ms` in a good slot (`<= 50 ms`) and `198.981 ms` in the worst slot (`<= 200 ms`). Expected signing compressions are `4,285.347` (`nv`), `35,174.177` (`fb_nfv`), and `38,113.258` (`fb_app`), all `<= 65,536`. Per-key keygen compressions are `3,956`, `2,288`, and `2,297` (`<= 4,096`), and total validator keygen per slot is `3,956 + 3 * 2,288 + 5 * 2,297 + 5 (reveal leaves) + 28 (tree-node upper bound: 2 * (1 + 1 + 1 + 8 + 2 + 1)) = 22,338 <= 65,536`.

## 3. Cost summary (checker output)

All figures below are produced directly by `checkers/pqglow_gate.py` (`profile: "open"`, `design_sha256: 75b7d3a2b781f1eecaa5b335bedc53064124d6c8a609ea38683c642faa75408f`):

| Quantity | Starting submission | This design |
| --- | ---: | ---: |
| `consensus_bits_per_sec` (score) | 155,905,959 | **36,686,335** |
| `stack_bits_per_sec` | 205,976,347 | 57,773,112 |
| `classical_consensus_bits_per_sec` (par, not PQ) | 67,469,408 | 67,469,408 |
| `votor_good_bits_per_sec` | 128,794,080 | 28,361,080 |
| `votor_skip_bits_per_sec` | 9,113,920 | 19,666,880 |
| `votor_worst_bits_per_sec` | 577,294,880 | 313,051,160 |
| `key_list_bytes_per_epoch` (per validator to each peer) | 5,616,000 | 913,520 |
| `key_distribution_bits_per_sec` (across 1,499 peers) | 18,707,520 | 3,043,037 |
| `one_time_keys_per_slot` | 13 | 14 |
| `max_message_payload_bytes` | 992 | 490 |
| `finality_proof_bytes` | 854,824 | 471,124 |
| `transaction_auth_bytes` | 1,563 | 666 |
| `consensus_verify_core_ms` (good slot, budget 50 ms) | 23.601 | 46.109 |
| `consensus_verify_worst_core_ms` (worst slot, budget 200 ms) | 103.057 | 198.981 |
| `executed_variants` / `modelled_variants` | 8 / 0 | 9 / 0 |
| `rejection_tests` | 513 | 336 |

## 4. Limits

This document describes only the design sheet's compliance with the rules, budgets, cost model, and reference deployment of `rules.md` (`pqglow-design-v1`, `open` profile). It makes no claim of security on a real network, optimality, or novelty.
