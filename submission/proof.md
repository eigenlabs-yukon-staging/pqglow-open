# Four key groups, 16-byte target-sum encodings: 36,686,335 bit/s

## The design, component by component

**One-time signatures** (both target-sum, 16-byte hashes, verified for real by the checker):

- `nv`: 18 chains of radix 227, target sum 2362, 17-byte nonce: 305 bytes, 1,713 compressions to
  verify, 4,091 compressions of key generation, 128 security bits and 128 chosen-message bits.
- `fb`: 21 chains of radix 112, target sum 1603, 18-byte nonce: 354 bytes, 736 compressions to
  verify, 128 security bits and 128 chosen-message bits.

**Votes.**

- `NotarVote`: one-time signature `nv` in key group `hot`.
- `NotarFallbackVote`: one-time signature `fb` in key group `fall`.
- `SkipVote`: a 16-byte hash reveal in key group `sk`.
- `SkipFallbackVote`: a 16-byte hash reveal in key group `sf`.
- `FinalVote`: a 16-byte hash reveal in key group `hot`.

**Certificates.** Mode `approvals` (no certificate messages). One bundle:
`["NotarApproval", "FinalVote"]`, the one pair rules.md admits as triggered by the same event.

- `NotarApproval`: when the sender cast its own notar vote for the block, a 16-byte hash reveal in
  group `hot` sent by reference to that vote (no block hash; its own reserved one-time key);
  otherwise (`any`) one-time signature `fb` over slot and block hash, in group `sf`.
- `NotarFallbackApproval`: one-time signature `fb` over slot and block hash, in group `fall`
  (no by-reference variant).
- `SkipApproval`: a 16-byte hash reveal in group `fall`.

**Validator keys.** Four groups, all 16-byte hashes:

| Group | Members | Leaves per slot | `path_levels` | Cached nodes per epoch |
| --- | --- | ---: | ---: | ---: |
| `hot` | NotarVote, NotarApproval (by reference), FinalVote | 3 | 0 | 54,000 |
| `fall` | 3 NotarFallbackVote, 4 NotarFallbackApproval, SkipApproval | 8 | 6 | 2,250 |
| `sf` | SkipFallbackVote, NotarApproval (`any`) | 2 | 6 | 563 |
| `sk` | SkipVote | 1 | 6 | 282 |

14 one-time keys per slot; key list 913,520 bytes per epoch.

**Blocks.** Granularity `block`: shreds are unsigned and the block commitment is the leader's
notar vote, sent through the 64 relays (unchanged from the starting submission).

**Transactions.** Falcon-512 with the public key in a registry (checked and reported, not scored).

**Channels.** ML-KEM-512, handshake signed with Falcon-512.

**Finality proof.** `bundle` (votes and approvals with their key paths; 519,124 bytes, reported,
not scored).

## What changes from the starting submission, and why each rule still holds

- **Ax replaced by two 16-byte target-sum encodings** (R11, R12, budgets). The open profile's
  consensus floor is NIST category 1 (128 bits) and admits hash constructions with 16-byte
  outputs. The checker reports 128 security bits and 128 chosen-message bits for both encodings,
  honest-signing failure below 2^-128, key generation within 4,096 compressions per key and the
  per-slot total within 65,536, and expected signing within 65,536 compressions.
- **NotarApproval by reference** (R3, R4). The by-reference variant is one of the three cases
  rules.md section 2 admits: it names the block only through the sender's own signed NotarVote
  for that slot, uses its own one-time key (R5), and inherits that vote's authenticity,
  attributability and transferability. A sender without such a vote uses the `any` variant, a
  full `fb` signature over the block hash.
- **Reveals for messages that name no block** (R4). SkipVote, SkipFallbackVote, FinalVote and
  SkipApproval carry only their type and slot (rules.md section 2 and WP 5.2, "signing 0-bit
  messages"); a reveal under a one-time key reserved for that message, slot and validator is
  complete evidence for them. No message that names a block uses a reveal except the
  by-reference NotarApproval above.
- **NotarFallbackApproval always a full signature.** No by-reference keys are provisioned for it;
  every instance signs slot and block hash.
- **Bundle** (R9). NotarApproval and FinalVote share one datagram when both are sent; this is the
  only pair rules.md section 2 admits for `bundles`.
- **Key groups with Merkle paths** (R1 to R3, R5, R10). Every one-time key still opens to the
  validator's single on-chain root; groups with `path_levels` 6 carry six path hashes per message
  and validators cache the nodes six levels up. The checker builds these trees at full depth,
  checks the evidence opens to the epoch root in exactly the analysed bytes, and counts the cached
  nodes by enumeration.
- **ML-KEM-512 and Falcon-512 channels** (R11). Category 1, lattice: admitted for channels in
  the open profile.
- **Falcon-512 transactions in a registry** (R13). Stateless many-time, 817-byte transaction.
- **R6, R7**: approvals mode with the fixed 20% and 60% thresholds, no aggregation.
- **R8**: the block commitment is the leader's NotarVote, a one-time signature: attributable and
  transferable.
- **R9**: the largest payload is 490 bytes, within 1,160.

## Checker result

`pqglow_gate` returns `passed: true`, stage `verified`, `consensus_bits_per_sec` 36,686,335 under
the open profile. Good-slot verification 45.763 ms (budget 50), worst slot 197.540 ms (budget
200). 9 message variants executed, 414 rejection tests.

This is a statement about the rules, cost model and reference deployment of rules.md only. It is
not a claim that the design is secure on a real network, that it is optimal, or that any idea in
it is new.
