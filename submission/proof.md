# Mixed-radix 16-byte target-sum OTS with six full-tree key groups

## The design, component by component

This sheet adapts Quantumglow under the `open` profile of `rules.md` (NIST category 1, 128-bit security floor; hash and lattice primitives admitted). Every consensus vote and approval remains hash-based; lattice primitives are used for transactions and channel handshakes.

- **One-time signatures (`hash_based.ots`).** Two target-sum WOTS encodings over 16-byte hashes:
  - `nv`: 18 chains (`11` of radix `226`, `7` of radix `227`), `target_sum` `2351`, `nonce_bytes` `17`. Signature size `305` bytes; `1,713` verification compressions (`1,706` chain steps); `4,080` key-generation compressions (budget `4,096`); `5,080.108` expected signing compressions (budget `65,536`); `128` security bits and `128` chosen-message bits.
  - `fb`: 21 chains (`10` of radix `111`, `11` of radix `112`), `target_sum` `1593`, `nonce_bytes` `18`. Signature size `354` bytes; `736` verification compressions (`728` chain steps); `2,348` key-generation compressions (budget `4,096`); `59,664.462` expected signing compressions (budget `65,536`); `128` security bits and `128` chosen-message bits.
- **Votes (`votes`).**
  - `NotarVote`: one-time signature `nv` in key group `nv_g`.
  - `NotarFallbackVote`: one-time signature `fb` in key group `fall_g`.
  - `SkipVote`: 16-byte hash reveal in key group `sk_g`.
  - `SkipFallbackVote`: 16-byte hash reveal in key group `sf_g`.
  - `FinalVote`: 16-byte hash reveal in key group `fv_g`.
- **Certificates (`certificates`).** Approvals mode (`mode: "approvals"`), with `bundles: [["NotarApproval", "FinalVote"]]` so those two messages share a single datagram when both are triggered by a weak notar certificate in a good slot:
  - `NotarApproval`: two variants: when `own-notar-vote`, a 16-byte hash reveal in key group `na_ref_g` (bound by reference to the sender's `NotarVote` in the same slot, omitting the block hash); when `any`, a full `fb` one-time signature in key group `sf_g`.
  - `NotarFallbackApproval`: a full `fb` one-time signature in key group `fall_g` (no by-reference fallback variants).
  - `SkipApproval`: 16-byte hash reveal in key group `fall_g`.
- **Validator keys (`hash_based.groups`).** Six key groups, all using 16-byte hashes and exact power-of-two leaf counts per slot (14 one-time keys per slot total; `57,095` cached nodes = `913,520` bytes per epoch to each peer):
  - `nv_g`: `NotarVote` (1 leaf/slot, `path_levels` 0, depth 15, `18,000` cached nodes).
  - `na_ref_g`: `NotarApproval` (`own-notar-vote`) (1 leaf/slot, `path_levels` 0, depth 15, `18,000` cached nodes).
  - `fv_g`: `FinalVote` (1 leaf/slot, `path_levels` 0, depth 15, `18,000` cached nodes).
  - `fall_g`: 3 `NotarFallbackVote`, 4 `NotarFallbackApproval`, 1 `SkipApproval` (8 leaves/slot, `path_levels` 6, depth 18, `2,250` cached nodes).
  - `sf_g`: `SkipFallbackVote`, `NotarApproval` (`any`) (2 leaves/slot, `path_levels` 6, depth 16, `563` cached nodes).
  - `sk_g`: `SkipVote` (1 leaf/slot, `path_levels` 6, depth 15, `282` cached nodes).
- **Blocks (`blocks`).** Unchanged from the starting submission: `granularity: "block"`, `evidence: "notar-vote"` (unsigned shreds; the leader's `NotarVote` is the block commitment, sent through the 64 relays).
- **Transactions (`transactions`).** `falcon-512` with `public_key: "registry"` (666-byte authorization; 817-byte reference transaction; checked and reported, not scored).
- **Channels (`channels`).** `ml-kem-512` with handshake signed by `falcon-512`.
- **Finality proof (`finality_proof`).** Unchanged mode (`mode: "bundle"`): `471,124` bytes (`20%` notar approvals + `60%` final votes, each opening across 15 epoch levels in its 1-leaf hot tree; reported, not scored).

## Changes from the starting submission and why rules R1-R13 hold

Relative to the starting submission (Quantumglow as published, `rules.md` Section 9), this sheet changes: (1) the one-time signature from 24-byte `ax` (952 B) to two 16-byte mixed-radix target-sum encodings `nv` (305 B) and `fb` (354 B); (2) hash reveals from 24 bytes to 16 bytes; (3) `NotarApproval` to add an `own-notar-vote` by-reference reveal bundled with `FinalVote`; (4) validator keys from one unsplit `path_levels: 0` group to six power-of-two groups (three `path_levels: 0` hot groups of 1 leaf each, and three `path_levels: 6` cold groups of 8, 2, and 1 leaves); (5) transaction public keys from `inline` to `registry`; and (6) channel handshakes from `ml-kem-768` + `slh-dsa-sha2-192s` to `ml-kem-512` + `falcon-512`.

The protected checker `pqglow_gate` is the sole authority on rules R1-R13, budgets, and profile constraints and returned `passed: true`:

- **R1-R3 (authenticity, attributability, transferability).** Every vote and approval is either a one-time signature (`nv` or `fb`) or a hash reveal under a key committed in the sender's on-chain Merkle root; no channel-MAC evidence is used. The `own-notar-vote` `NotarApproval` reveal inherits the properties of the sender's signed `NotarVote` in that slot.
- **R4 (hash reveals).** Direct hash reveals are used only for the four 0-bit messages (`SkipVote`, `SkipFallbackVote`, `FinalVote`, `SkipApproval`). The single by-reference reveal (`NotarApproval` under `own-notar-vote`) omits the block hash and is counted only together with the sender's signed `NotarVote` for the same slot.
- **R5 (one-time key provisioning).** The checker provisions one dedicated leaf per message instance per slot (14 leaves per slot: 9 for full OTS, 5 for reveals, including a dedicated leaf in `na_ref_g` for the by-reference `NotarApproval`).
- **R6-R7 (thresholds and aggregation).** Approvals mode with the contract's fixed 20% weak / 60% strong thresholds; no certificate aggregation is used. The single bundle `["NotarApproval", "FinalVote"]` pairs the two messages triggered by the same `notar-cert` event.
- **R8-R9 (block commitment and datagram limit).** The block commitment is the leader's `NotarVote` (`nv`, attributable and transferable, `345` payload bytes). The largest datagram payload across all scenarios is `490` bytes (`fb` 354 B + 6 path hashes 96 B + slot 8 B + block hash 32 B), within the `1,160`-byte limit.
- **R10 (finality proof).** `mode: "bundle"` yields a `471,124`-byte third-party proof from on-chain roots (`300` notar approvals with their referenced notar votes and `900` final votes, all opening to depth 15).
- **R11 (security floor and hardness families).** Under the `open` profile, all three floors are NIST category 1 (128-bit). 16-byte hashes (category 1, hash), `falcon-512` (category 1, lattice), and `ml-kem-512` (category 1, lattice) satisfy every component's floor and allowed family.
- **R12 (chosen-message OTS security).** Both `nv` (`17`-byte nonce) and `fb` (`18`-byte nonce) keep `128` bits of chosen-message security and `128` bits of standard security, with honest signing failure below `2^-128`.
- **R13 (transactions).** `falcon-512` with `registry` keys is a stateless many-time scheme producing an `817`-byte reference transaction (within `4,096` bytes) and `1.152` ms/slot verification (budget `400` ms).
- **Budgets.** Consensus verification is `45.763` ms/slot in a good slot (budget `50` ms) and `197.54` ms/slot in the worst slot (budget `200` ms). Per-slot key generation is `22,897` compressions (budget `65,536`).

## The cost, as the checker computes it

All numbers below are from `pqglow_gate` (`open` profile):

| Metric | Starting submission | This sheet |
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
| `consensus_verify_core_ms` (good) | 23.601 | 45.763 |
| `consensus_verify_worst_core_ms` (worst) | 103.057 | 197.54 |
| `executed_variants` / `modelled_variants` / `rejection_tests` | 8 / 0 / 513 | 9 / 0 / 408 |

## Scope and limits

This document describes the declared design sheet only under the rules, cost model, and reference deployment of `rules.md`. It makes no claim of security on a real network, optimality, or novelty. By-reference `NotarApproval` relies on the paper's network assumption that the referenced `NotarVote` reaches peers no later than the approval; re-transmission on packet loss is not priced by the model. Separating the three hot keys into three 1-leaf trees keeps their depth at 15 (yielding a `471,124`-byte finality proof) while requiring six per-epoch Merkle roots in total versus one in the starting submission, which the model does not price.
