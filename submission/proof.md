# Open: conditional approval accounting — 36,686,335 bit/s

One full signed fallback approval binds the block even when the sender cast no matching vote. Ordinary approvals may omit the block hash only in the specific notar-vote case described below. The objective is the challenge’s per-validator upload, not the bandwidth of a measured network.

Seed: `candidates/20261206T214525661684Z-open-s3-keygroups-bedec917/sheet.json`. Method: Enumerate explicit approval OTS choices and legal conditional branches while holding the vote and block designs fixed; delete unpriced optional fallback branches and the empty group.. The published starting design uses Ax signatures, cached hash keys and unbundled approvals. This sheet’s component choices and rule checks follow.

## Authentication by message

A validator authenticates the slot and type under its own key. NotarVote and NotarFallbackVote bind the block hash. SkipVote, SkipFallbackVote, FinalVote and SkipApproval carry no block hash; in particular, FinalVote cannot identify a block. Votes supply attribution (R2), approvals supply transferable evidence (R3), and both must authenticate the sender (R1).

| Message / condition | Bound fields | Evidence | Maximum keys for this variant per slot |
|---|---|---|---:|
| `NotarVote` / `any` | slot and block hash | `nv` one-time signature, group `g0` | 1 |
| `NotarFallbackVote` / `any` | slot and block hash | `fb` one-time signature, group `g1` | 3 |
| `SkipVote` / `any` | slot only | hash reveal, group `g1` | 1 |
| `SkipFallbackVote` / `any` | slot only | hash reveal, group `g2` | 1 |
| `FinalVote` / `any` | slot only | hash reveal, group `g3` | 1 |
| `NotarApproval` / `own-notar-vote` | slot and block by reference | hash reveal, group `g0` | 1 |
| `NotarApproval` / `any` | slot and block hash | `fb` one-time signature, group `g2` | 1 |
| `NotarFallbackApproval` / `any` | slot and block hash | `fb` one-time signature, group `g1` | 4 |
| `SkipApproval` / `any` | slot only | hash reveal, group `g5` | 1 |

**R4, case by case (revision 2, §2).** For NotarApproval / own-notar-vote the rule specifies “the sender’s `NotarVote` in that slot” (apostrophe normalized). Count only if the receiver also has that same sender’s signed vote for the same slot and block; buffer the approval otherwise. Use a reserved approval key, never the notar-vote key. The unconditional ordinary approval signs its own block hash; the rule states that a correct node without a matching vote “uses the `any` variant.” The sheet assigns NotarFallbackApproval a full signature on the slot and block in every case. That remains valid whether or not a notar or indexed fallback vote exists: no receiver must guess which vote was meant. The receiver does not reinterpret a FinalVote or a different fallback vote as a signed block reference. A reveal on a payload-free message uses a key reserved for that validator, message, slot and, when appropriate, instance.

**Certificates (R3, R6, R7, R9).** Validators send approvals rather than certificates. A weak certificate needs 20% stake and a strong one 60%; vote thresholds, fallback, timeouts and finality rounds are fixed by the protocol. No aggregate is built on the hot path. Only NotarApproval and FinalVote may share a packet when both fire together: §2 says “Only `["NotarApproval", "FinalVote"]` qualifies.” Their evidence stays distinct.

## One-time keys and encodings

R5 reserves the complete per-message maximum, not an average-frequency count. Each group uses one Merkle tree per validator per 18,000-slot epoch. A validator registers the root on chain, distributes cached nodes before the epoch, and sends the stated number of sibling hashes with each signature/reveal. A key is never shared between message instances.

| Group | Hash B | Leaves/slot | Siblings | Cached nodes/epoch |
|---|---:|---:|---:|---:|
| `g0` | 16 | 2 | 0 | 36,000 |
| `g1` | 16 | 8 | 6 | 2,250 |
| `g2` | 16 | 2 | 6 | 563 |
| `g3` | 16 | 1 | 0 | 18,000 |
| `g5` | 16 | 1 | 6 | 282 |

R11–R12: the protected encoding metrics below apply to the checker’s secret-start nonce search, not a public counter from zero. The designated-consensus/selected-message floor is 128/128 bits. The checker also enforces honest signing failure ≤2⁻¹²⁸, expected signing ≤65,536 compressions and key generation ≤4,096 per key.

| Encoding (radix:count) | Hash B | Target | Nonce B | Sig B | Verify / keygen / expected sign compressions | Security / chosen bits |
|---|---:|---:|---:|---:|---|---|
| `fb`: target-sum, {"112": 21} | 16 | 1603 | 18 | 354 | 736 / 2358 / 63929.116 | 128 / 128 |
| `nv`: target-sum, {"227": 18} | 16 | 2362 | 17 | 305 | 1713 / 4091 / 5150.931 | 128 / 128 |

## Blocks, transactions, channels and finality

R8–R9: the leader’s block-level notar vote is the attributable and transferable commitment forwarded through 64 relays; the shreds themselves are unsigned. R10: a third party receives `20% notar approvals + 60% final votes` with openings through the registered roots, 480,724 bytes; proof size is reported, not scored. R13: the reference transaction uses `falcon-512`, public key `registry`, 817 bytes versus 4,096 maximum. The channel uses `ml-kem-512` with `falcon-512` handshake signatures. The profile admits these choices: category 1 consensus, channels and transactions; hash and lattice consensus evidence admitted.

## Checks and upload costs

Pinned revision `6998e9f9d75d75359c3220c7d5da22b7fa8b308b`. Good/skip/worst weights are 988/2/10 per mille. Worst case sends the full block-binding `any` approvals at their per-slot maxima. Good/worst verification is 45.763/197.54 ms of one core (limits 50/200); transactions take 1.152 ms (limit 400). Provisioned slot-key generation takes 22,988 compressions (limit 65,536). Maximum payload is 490 bytes (limit 1,160).

| Packer metric | Measured |
|---|---:|
| `consensus_bits_per_sec` | 36,686,335 |
| `stack_bits_per_sec` | 57,773,112 |
| `classical_consensus_bits_per_sec` | 67,469,408 |
| `votor_good_bits_per_sec` | 28,361,080 |
| `votor_skip_bits_per_sec` | 19,666,880 |
| `votor_worst_bits_per_sec` | 313,051,160 |
| `key_list_bytes_per_epoch` | 913,520 |
| `key_distribution_bits_per_sec` | 3,043,037 |
| `one_time_keys_per_slot` | 14 |
| `max_message_payload_bytes` | 490 |
| `finality_proof_bytes` | 480,724 |
| `transaction_auth_bytes` | 666 |
| `consensus_verify_core_ms` | 45.763 |
| `consensus_verify_worst_core_ms` | 197.54 |
| `executed_variants` | 9 |
| `modelled_variants` | 0 |
| `rejection_tests` | 408 |

The protected packer accepted the local computation. That is distinct from hosted review or acceptance. This claim concerns the published model only.
