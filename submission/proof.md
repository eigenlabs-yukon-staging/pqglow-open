# 16-byte one-time signatures for all votes, tiered key groups

## Idea

A second solver's refinement of the 16-byte hash design under the open profile. The notar vote uses an 18-chain target-sum signature of radix 227 over 16-byte hashes (target sum 2362, 17-byte nonce): 305 bytes. Fallback votes and any-variant approvals use a lighter one-time signature (21 chains of radix 112, 18-byte nonce, 354 bytes) instead of Falcon-512, which cuts worst-slot upload while staying inside the 200 ms worst-slot verification budget. Key groups: a fully cached hot group with only the three good-slot keys, and the other keys in groups that carry short Merkle paths. Approvals for the sender's own voted block go by reference and share a datagram with the final vote. Channels use ML-KEM-512 with Falcon-512 handshakes; transactions use Falcon-512 with keys in a registry.

## The design, component by component

**One-time signatures.**

- `nv`: target-sum, 16-byte hashes, 18 chains (18 of radix 227), target sum 2362, 17-byte nonce: 305 bytes, 1713 compressions to verify, 128.0 chosen-message bits.
- `fb`: target-sum, 16-byte hashes, 21 chains (21 of radix 112), target sum 1603, 18-byte nonce: 354 bytes, 736 compressions to verify, 128.0 chosen-message bits.

**Votes.**

- `NotarVote`: one-time signature `nv` in key group `hot`.
- `NotarFallbackVote`: one-time signature `fb` in key group `fbg`.
- `SkipVote`: a 16-byte hash reveal in key group `cold`.
- `SkipFallbackVote`: a 16-byte hash reveal in key group `cold`.
- `FinalVote`: a 16-byte hash reveal in key group `hot`.

**Certificates.** Mode `approvals`: nodes broadcast approvals, no certificate messages. Bundles: NotarApproval+FinalVote may share one datagram when both are sent.

- `NotarApproval`: a 16-byte hash reveal in key group `hot` when the sender cast a notar vote for the block (by reference to that vote, no block hash); one-time signature `fb` in key group `fbg` otherwise.
- `NotarFallbackApproval`: a 16-byte hash reveal in key group `cold` when the sender cast a notar vote for the block (by reference to that vote, no block hash); a 16-byte hash reveal in key group `cold` when the sender cast a notar-fallback vote for the block (by reference to the vote signed with the matching notar-fallback key, no block hash); one-time signature `fb` in key group `fbg` otherwise.
- `SkipApproval`: a 16-byte hash reveal in key group `cold`.

**Validator keys.**

- Key group `hot`: 16-byte hashes, `path_levels` 0 (every one-time key cached before the epoch).
- Key group `cold`: 16-byte hashes, `path_levels` 7 (each signature or reveal in this group carries 7 path hashes; validators cache the tree nodes 7 levels above the leaves).
- Key group `fbg`: 16-byte hashes, `path_levels` 6 (each signature or reveal in this group carries 6 path hashes; validators cache the tree nodes 6 levels above the leaves).
- One-time keys per slot: 18; key list 918,000 bytes per epoch.

**Blocks.** Granularity `block`; shreds carry no signature and the block commitment is the leader's notar vote, sent through the 64 relays.

**Transactions.** falcon-512, public key `registry` (checked and reported, not scored).

**Channels.** ml-kem-512, handshake signed with falcon-512.

**Finality proof.** A bundle of votes and approvals with their key paths.
 Size 519,124 bytes (reported, not scored).

## Why the rules hold

The protected checker `pqglow_gate` is the authority on every rule and budget and returned passed: true for this sheet. In brief:

- R1-R3: every vote and approval is a one-time signature, a hash reveal or a registry signature under a key only its sender holds; by-reference approvals inherit the properties of the referenced signed vote.
- R4: hash reveals are used only for messages that name no block, or for approvals sent by reference to the sender's own signed vote for the block in that slot.
- R5: the checker provisions one key per message instance of WP Table 14 (by-reference variants get their own keys).
- R6, R7: approvals mode with the fixed 20% / 60% thresholds; no aggregation on the voting path.
- R9: the largest message payload is 490 bytes, within 1,160.
- R11, R12: each one-time signature keeps at least 128 chosen-message bits (listed above).
- Budgets: consensus verification 45.763 ms in a good slot (limit 50) and 197.616 ms in the worst slot (limit 200).

## The cost, as the checker computes it

| Part | Value |
| --- | ---: |
| Voting, good slot | 28,361,080 bit/s |
| Voting, skipped slot | 21,585,600 bit/s |
| Voting, worst slot | 315,929,240 bit/s |
| Validator keys | 3,057,960 bit/s |
| **Score: consensus_bits_per_sec** | **36,733,877 bit/s** |
| Starting submission (Quantumglow as published) | 155,905,959 bit/s |
| Classical Alpenglow in the same model (par, not post-quantum) | 67,469,408 bit/s |

The checker executed 11 message variants and 678 rejection tests. Every number here is the checker's own; it is repeated only so a reader can follow it.

## Limits

This is a statement about the rules, cost model and reference deployment of rules.md only. It does not claim security on a real network, optimality, or novelty. By-reference approvals rely on the paper's network model (the referenced vote reaches a node no later than the approval); the re-send cost when it does not is not priced by the model.
