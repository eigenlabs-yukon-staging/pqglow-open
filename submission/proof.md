# Open key groups: 36,686,389 bit/s

The protected checker at `6998e9f9d75d75359c3220c7d5da22b7fa8b308b` passed this sheet. The score measures the average validator’s upload in the challenge deployment; it is not a measurement from a running network.

## What changes and why

The starting design caches all 13 one-time keys per slot. Here a validator keeps frequently transmitted leaves at or close to the cache, but supplies Merkle paths for less frequently sent evidence. Separate groups avoid rounding up sparse subtrees unnecessarily. R5 still reserves a distinct key for every message instance, including conditional cases, per validator and per slot. Trees rotate after 18,000 slots. Cached nodes are distributed to the other 1,499 validators before each epoch; groups do not authorize reusing a key.

| Group | Hash bytes | Leaves/slot | Path hashes sent | Nodes cached/epoch |
|---|---:|---:|---:|---:|
| g0 | 16 | 1 | 0 | 18000 |
| g1 | 16 | 4 | 6 | 1125 |
| g2 | 16 | 1 | 6 | 282 |
| g3 | 16 | 1 | 0 | 18000 |
| g4 | 16 | 1 | 0 | 18000 |
| g5 | 16 | 2 | 6 | 563 |
| g6 | 16 | 4 | 17 | 1 |
| g7 | 16 | 4 | 6 | 1125 |

## Messages and evidence

R1–R4: signatures bind their payload to the sender. Reveals authenticate only a slot/type or refer to a prior signed vote from the same sender in the same slot for the same block. A receiver buffers a conditional approval until the referenced vote verifies. A fallback-vote reference identifies the vote signed by that sender with its matching fallback key. The final `any` case covers situations without the required reference. Each authenticated evidence type is attributable and transferable in this model.

| Message | When | Evidence | Group |
|---|---|---|---|
| NotarVote | any | ots nv | g0 |
| NotarFallbackVote | any | ots fb | g1 |
| SkipVote | any | reveal  | g1 |
| SkipFallbackVote | any | reveal  | g2 |
| FinalVote | any | reveal  | g3 |
| NotarApproval | own-notar-vote | reveal  | g4 |
| NotarApproval | any | ots fb | g5 |
| NotarFallbackApproval | own-notar-vote | reveal  | g6 |
| NotarFallbackApproval | own-notar-fallback-vote | reveal  | g6 |
| NotarFallbackApproval | any | ots fb | g7 |
| SkipApproval | any | reveal  | g5 |

Instead of the starting Ax encoding, the one-time signatures below use the sheet’s encodings. The verifier derives the codeword metrics; a signer searches from a secret pseudorandom nonce start. R11 requires the track’s consensus security floor; R12 additionally requires ≥128 chosen-message bits.

| OTS | Radix:count | Target | Hash / nonce B | Signature B | Security / chosen bits | Verify / expected sign / keygen compressions |
|---|---|---:|---|---:|---|---|
| nv (target-sum) | {'227': 18} | 2362 | 16 / 17 | 305 | 128 / 128 | 1713 / 5150.931 / 4091 |
| fb (target-sum) | {'112': 21} | 1603 | 16 / 18 | 354 | 128 / 128 | 736 / 63929.116 / 2358 |

R6–R7: validators broadcast approvals with fixed weak/strong thresholds of 20%/60%; no aggregate cert is built on the 20 ms response path. The 80% fast-final and 60% quorum thresholds and the fallback logic remain fixed. The sheet permits these pairs to share a good-slot datagram when sent together: [['NotarApproval', 'FinalVote']].

R8–R9: block granularity `block` uses evidence `notar-vote`. The leader’s attributable, transferable notar vote is relayed via 64 forwarders. The largest single message is 490 B (limit 1,160).

R10: `bundle` finality proof supplies third parties the necessary evidence and openings to on-chain keys; 471,124 B, reported outside the score.

R11/R13: transactions use `falcon-512` with public key `registry` rather than inline. Transaction size is 817 B (limit 4,096); authentication uses a stateless many-time signature. Channels use `ml-kem-512` and `falcon-512` for handshake authentication. The open profile admits category 1 for consensus/channels/transactions and hash or lattice consensus. The consensus score prices authentication of fixed reference blocks, not the sheet’s transaction bandwidth.

## Protected-checker costs

| Metric | Measured |
|---|---:|
| `consensus_bits_per_sec` | 36,686,389 |
| `stack_bits_per_sec` | 57,773,166 |
| `classical_consensus_bits_per_sec` | 67,469,408 |
| `votor_good_bits_per_sec` | 28,361,080 |
| `votor_skip_bits_per_sec` | 19,666,880 |
| `votor_worst_bits_per_sec` | 313,051,160 |
| `key_list_bytes_per_epoch` | 913,536 |
| `key_distribution_bits_per_sec` | 3,043,090 |
| `one_time_keys_per_slot` | 18 |
| `max_message_payload_bytes` | 490 |
| `finality_proof_bytes` | 471,124 |
| `transaction_auth_bytes` | 666 |
| `consensus_verify_core_ms` | 45.763 |
| `consensus_verify_worst_core_ms` | 197.54 |
| `executed_variants` | 11 |
| `modelled_variants` | 0 |
| `rejection_tests` | 468 |

Limits: good/worst consensus verification 45.763/197.54 ms versus 50/200; transaction verification 1.152 ms versus 400; slot keygen 23,000 versus 65,536; per-key generation ≤4,096 and expected signing ≤65,536 compressions. The deployment weights good/skip/worst at 988/2/10 per mille; epoch uploads are amortized across 18,000 slots. No real-network security, novelty or global optimality claim is made.
