# 16B OTS (1736/745 vc) with 6 semantic key groups

## 1. The design

This sheet adapts Quantumglow (`rules.md`, Section 9) to the `open` profile (NIST category 1 floor, hash or lattice consensus, ML-KEM channels). Consensus voting and approvals remain hash-based (16-byte hashes throughout).

- **One-time signatures (`hash_based.ots`, 16-byte hashes, `target-sum` family):**
  - `nv` (`NotarVote`): 18 chains with radices `{"216": 3, "217": 15}` (max chain-step sum 3,885), `target_sum = 2156`, `nonce_bytes = 17`. Signature size is `17 + 18 * 16 = 305` bytes; verification takes `2 + 1,729 + 5 = 1,736` SHA-256 compressions; key generation takes `18 + 3,885 + 5 = 3,908` compressions (budget 4,096); expected signing takes `4,013.073` compressions (budget 65,536, `log2(attempts) = 9.843193`). Security is `128` bits and chosen-message security is `128` bits (`valid_bits = 129.8447`, `(valid_bits + nonce_bits) / 2 = 128.0008`).
  - `fb` (`NotarFallbackVote`, `NotarApproval` `any`, `NotarFallbackApproval`): 21 chains with radices `{"105": 1, "106": 1, "107": 14, "108": 3, "111": 1, "112": 1}` (max chain-step sum 2,235), `target_sum = 1498`, `nonce_bytes = 18`. Signature size is `18 + 21 * 16 = 354` bytes; verification takes `2 + 737 + 6 = 745` SHA-256 compressions; key generation takes `21 + 2,235 + 6 = 2,262` compressions (budget 4,096); expected signing takes `27,937.228` compressions (budget 65,536, `log2(attempts) = 13.689137`). Security is `128` bits and chosen-message security is `128` bits (`valid_bits = 128.0000002`, `(valid_bits + nonce_bits) / 2 = 129.1554`).
- **Votes (`votes`):**
  - `NotarVote`: `nv` one-time signature in group `hot_nv` (`305` B evidence, `345` B payload).
  - `NotarFallbackVote`: `fb` one-time signature in group `cold_ots` (`354 + 96 = 450` B evidence, `490` B payload).
  - `SkipVote`: 16-byte hash reveal in group `cold_rev1` (`16 + 96 = 112` B evidence, `120` B payload).
  - `SkipFallbackVote`: 16-byte hash reveal in group `cold_rev2` (`16 + 96 = 112` B evidence, `120` B payload).
  - `FinalVote`: 16-byte hash reveal in group `hot_fv` (`16` B evidence, `24` B payload).
- **Certificates (`certificates`):**
  - `mode: "approvals"` with `bundles: [["NotarApproval", "FinalVote"]]`.
  - `NotarApproval`: two variants. When `own-notar-vote` holds (the sender cast a `NotarVote` for the block in that slot), a 16-byte hash reveal in group `hot_na` omitting the 32-byte block hash; in the `good` scenario it shares one 40-byte datagram payload (`8 + 16 + 16`) with `FinalVote`. Under `any`, a full `fb` signature in group `cold_ots` (`450` B evidence, `490` B payload).
  - `NotarFallbackApproval`: unconditional full `fb` signature in group `cold_ots` (`450` B evidence, `490` B payload); no by-reference variants.
  - `SkipApproval`: 16-byte hash reveal in group `cold_rev2` (`16 + 96 = 112` B evidence, `120` B payload).
- **Validator key groups (`hash_based.groups`, all `hash_bytes = 16`):**
  Each group is one Merkle tree over all keys assigned to that group across the 18,000-slot epoch (`depth = slot_levels + 15`, where `slot_levels = ceil(log2(keys_per_slot))`). The sheet provisions 14 one-time keys per slot (252,000 epoch keys total) across six groups, caching 57,095 nodes (`913,520` B/epoch per validator):

  | Group | Messages assigned | Keys/slot | Epoch keys | `slot_levels` | Tree depth | `path_levels` | Cached nodes/epoch |
  | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
  | `hot_nv` | `NotarVote` (1) | 1 | 18,000 | 0 | 15 | 0 | 18,000 |
  | `hot_na` | `NotarApproval` `own-notar-vote` (1) | 1 | 18,000 | 0 | 15 | 0 | 18,000 |
  | `hot_fv` | `FinalVote` (1) | 1 | 18,000 | 0 | 15 | 0 | 18,000 |
  | `cold_ots` | `NotarFallbackVote` (3), `NotarApproval` `any` (1), `NotarFallbackApproval` (4) | 8 | 144,000 | 3 | 18 | 6 | 2,250 |
  | `cold_rev2` | `SkipFallbackVote` (1), `SkipApproval` (1) | 2 | 36,000 | 1 | 16 | 6 | 563 |
  | `cold_rev1` | `SkipVote` (1) | 1 | 18,000 | 0 | 15 | 6 | 282 |
  | **Total** | | **14** | **252,000** | | | | **57,095** |

- **Blocks (`blocks`):** Unchanged from the starting submission (`granularity: "block"`, `evidence: "notar-vote"`). Shreds carry no signature; the leader's `NotarVote` (`345` B payload, `389` B on the wire) serves as the block commitment sent through the 64 relays.
- **Transactions (`transactions`):** `scheme: "falcon-512"` with `public_key: "registry"` (666 B transaction authorization, 817 B reference transaction).
- **Channels (`channels`):** `kem: "ml-kem-512"` and `auth: "falcon-512"`.
- **Finality proof (`finality_proof`):** Unchanged (`mode: "bundle"`).

## 2. Changes from the starting submission and why each rule holds

Relative to Quantumglow as published (`rules.md`, Section 9), this sheet makes six changes: (a) 16-byte hash outputs throughout; (b) two specialized target-sum OTS encodings (`nv` at 305 B for `NotarVote` and `fb` at 354 B for the eight cold OTS keys/slot) in place of 952 B `Ax`; (c) by-reference `NotarApproval` (`own-notar-vote`) bundled with `FinalVote` in one datagram; (d) six tiered key groups (three hot groups with `path_levels = 0` and three cold groups with `path_levels = 6` whose keys/slot counts 1, 1, 1, 8, 2, 1 are powers of two, avoiding unused per-slot padding positions inside each slot subtree); (e) `public_key: "registry"` for Falcon-512 transactions; and (f) `ml-kem-512` and `falcon-512` for channel handshakes.

- **R1 (Authentic votes and approvals):** Every vote and approval carries either a target-sum one-time signature (`nv` or `fb`) or a hash reveal under a one-time key derived from the sender's secret seed and committed into the sender's on-chain Merkle root. No channel MAC is used as vote or approval evidence.
- **R2 (Attributable votes):** Every vote uses `ots` or `reveal` opening to the sender's on-chain root; conflicting votes from the same validator remain publicly verifiable and attributable.
- **R3 (Transferable approvals):** Every approval uses `ots` or `reveal` (and for `NotarApproval` `own-notar-vote`, references the sender's transferable `NotarVote`), so a node can forward a certificate to any peer.
- **R4 (Hash reveals sign no payload):** Standalone reveals are used only for messages that carry no block hash (`SkipVote`, `SkipFallbackVote`, `FinalVote`, `SkipApproval`). The only reveal on a block-naming message is `NotarApproval` under `when: "own-notar-vote"`, which omits the block hash, uses its own reserved one-time key in `hot_na`, and is counted only together with the sender's signed `NotarVote` for the same slot.
- **R5 (One-time key provisioning):** The sheet provisions one distinct key per slot for every message instance a node may send (14 keys/slot total: 1 `NotarVote`, 3 `NotarFallbackVote`, 1 `SkipVote`, 1 `SkipFallbackVote`, 1 `FinalVote`, 1 `NotarApproval` `own-notar-vote`, 1 `NotarApproval` `any`, 4 `NotarFallbackApproval`, 1 `SkipApproval`).
- **R6, R7 (Certificate thresholds and aggregation):** `certificates.mode` is `"approvals"` with the contract's fixed 20% weak and 60% strong thresholds; no certificate aggregation is used. The single bundle `["NotarApproval", "FinalVote"]` pairs two messages triggered by the same `notar-cert` event.
- **R8, R9 (Block commitment and 1,160-byte packet limit):** The block commitment is the leader's `NotarVote` (`345` B payload), which is attributable and transferable. The largest single-message payload across all scenarios is `490` bytes (`8 + 32 + 354 + 96` for `fb` messages with 6-level paths), well under 1,160 bytes; the bundled good-slot datagram (`NotarApproval` + `FinalVote`) is `40` payload bytes.
- **R10 (Third-party finality proof):** Under `mode: "bundle"`, a third party holding only on-chain roots can verify `20% notar approvals + 60% final votes` in `471,124` bytes (`228 + 300 * (256 + 545) + 196 + 900 * 256`, using the 15-level openings of `hot_nv`, `hot_na`, and `hot_fv`).
- **R11 (Security floors and hardness families under `open`):** 16-byte hashes satisfy NIST category 1 (128-bit) in the `hash` family for consensus; `falcon-512` (category 1, `lattice`) satisfies the transaction and channel-auth floors; `ml-kem-512` (category 1, `lattice`) satisfies the channel KEM floor.
- **R12 (Chosen-message OTS security >= 128 bits):** Both `nv` (`nonce_bytes = 17`) and `fb` (`nonce_bytes = 18`) achieve `128` bits of security and `128` bits of chosen-message security under `ots.analyse`, with honest signing failure probability below `2^-128`.
- **R13 (Transactions):** A reference Falcon-512 transaction with `public_key: "registry"` is `151 + 666 = 817` bytes (`<= 4,096` bytes), signed with a stateless many-time scheme.
- **Budgets (`rules.md`, Section 4):** Good-slot consensus verification is `46.374` ms (`<= 50` ms); worst-slot consensus verification is `199.986` ms (`<= 200` ms); transaction verification is `1.152` ms (`<= 400` ms); per-key keygen is `3,908` (`nv`) and `2,262` (`fb`) compressions (`<= 4,096`); slot keygen is `22,037` compressions (`<= 65,536`); expected signing is `4,013.073` (`nv`) and `27,937.228` (`fb`) compressions (`<= 65,536`).

## 3. Cost and metrics as computed by `pqglow_gate`

| Quantity | Starting submission | This sheet |
| --- | ---: | ---: |
| `consensus_bits_per_sec` (score) | 155,905,959 | 36,686,335 |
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
| `consensus_verify_core_ms` (good, budget 50) | 23.601 | 46.374 |
| `consensus_verify_worst_core_ms` (worst, budget 200) | 103.057 | 199.986 |
| `executed_variants` / `modelled_variants` | 8 / 0 | 9 / 0 |
| `rejection_tests` | 513 | 456 |
| `design_sha256` | `0394c8506dcc5c098cf8712ec1eb8cb473044050b004097c06336236a4a286aa` | `11e104590112f33f7a68e163133122ddfc5b2622ff0f19a58b714b14c8324930` |

## 4. Limits

This proof and all reported numbers are statements about the rules, budgets, cost model, and reference deployment of `rules.md` (`pqglow-design-v1`, `open` profile) only. Nothing here claims security on a real network, optimality, or novelty. In particular, by-reference `NotarApproval` relies on the paper's network model (a lost `NotarVote` delays counting the approval until retransmission, which is not priced), omitting by-reference `NotarFallbackApproval` variants reflects their zero weight in the three scored scenarios, and the `open` profile lowers the consensus and channel security floors to NIST category 1 (128-bit) and admits 16-byte consensus hashes, ML-KEM-512, and Falcon-512 for channel handshakes.
