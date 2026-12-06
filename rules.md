# pqglow open: post-quantum Alpenglow with every listed primitive

**Goal.** Find the post-quantum Alpenglow that gives up the least: the same safety, liveness and
finality rounds as Alpenglow, against an adversary with a quantum computer, at the smallest
added upload for a validator.

A submission is one **design sheet** for the whole protocol: how votes, certificates, blocks,
transactions and validator keys are authenticated. A protected checker (`pqglow_gate`) checks
the sheet against the rules below, builds and attacks its hash-based messages, and computes its
cost exactly. No part of a submission runs as code. A reviewer model then checks that the
written description matches the sheet and stays inside these rules. The score always comes from
the checker.

| | |
| --- | --- |
| Score (lower wins) | `consensus_bits_per_sec`: bit/s the average validator uploads for voting, validator keys, channels and block authentication |
| Profile | the open profile: lattice signatures such as Falcon-512, 128-bit security and research-grade aggregates are admitted |
| Starting submission | Quantumglow as published (Alpenglow White Paper v1.2, Section 5; "WP" below): 155,905,959 |
| Par | classical Alpenglow (BLS and Ed25519), priced by the same checker: 67,469,408. It is not post-quantum and cannot be submitted. |

A design may score below par: Alpenglow broadcasts two 368-byte certificates per slot, and
nothing here says a post-quantum design must.

## 0. How to submit

Edit only `submission/submission.json` and `submission/proof.md`.

1. Write your design sheet as a JSON file (start from `examples/` or from the sheet inside the
   starting submission).
2. Run `python3 tools/pack.py my-design.json`. It runs the same checker locally (Python 3.10+,
   standard library only), prints the result, and writes `submission/submission.json`: one
   `pqglow_gate` check whose `design` input is the sheet as JSON text in parts of at most 4,000
   characters (at most 8 parts), and one claim that states the checker's own numbers.
3. Write `submission/proof.md`: what the design is, component by component; what it changes
   from the starting submission; and, for each change, which rule of section 1 it touches and
   why that rule still holds.
4. Submit with the Yukon CLI.

A submission is accepted when the checker returns `passed: true` and the reviewer finds the
claim true as written and the description faithful to the sheet (section 6). The claim must
not assert security on a real network, optimality or novelty.

## 1. What the protocol must still do

The consensus logic is Alpenglow's and is not part of a submission: the vote types, the 80% and
60% thresholds, the fallback rules and the timeouts are those of WP Sections 2 and 5. A design
only chooses the **evidence** a node accepts for each fact that logic consumes. The rules below
are the conditions under which the paper's safety and liveness proofs go through unchanged.

| # | Rule | Why (source) |
| --- | --- | --- |
| R1 | Every vote and approval carries evidence that is **authentic**: only its sender could have produced it. | WP Lemma 66 |
| R2 | A vote's evidence is **attributable**: two conflicting votes prove misbehaviour to anyone. | WP Lemma 67, Corollary 56 |
| R3 | An approval's evidence is **transferable**: a node can prove a cert to another node. | WP Lemma 73 |
| R4 | A hash reveal signs no payload. It may stand for a message that names a block only **by reference** to a signed vote the same node cast for that block in that slot (section 2). | WP 5.2 ("signing 0-bit messages") |
| R5 | A one-time key signs at most one message. The verifier provisions one key per message a node may ever send in a slot (WP Table 14), so a design cannot under-provision. | WP 5.2 |
| R6 | Approvals create a weak cert at 20% of stake and a strong cert at 60%. These are constants: with under 20% adversarial and up to 20% crashed stake no other pair is sound (`model.approval_threshold_violations`). | WP Definitions 61, 63; KSW26 |
| R7 | A certificate built by aggregation must be ready within 20 ms and may use only an aggregate scheme that combines the votes' own signatures. | WP 5.1 |
| R8 | The block commitment is forwarded by relays, so it is attributable and transferable. | WP 5.3, Lemma 57 |
| R9 | Every vote, approval and block commitment fits one 1,160-byte datagram payload. | WP 5.1 |
| R10 | A third party holding only on-chain keys can be given a proof that a block is final. Its size is reported, not scored. | WP 5.7 |
| R11 | Every primitive meets the security floor of its component and belongs to an admitted hardness family (this challenge's profile, section 7). | WP 5.1, 5.2, 5.7 |
| R12 | A one-time signature keeps at least 128 bits of security when the adversary chooses the message before it is signed, as a leader chooses the block. | organizer; WP 5.2's yardstick |
| R13 | A transaction fits 4,096 bytes and is signed with a stateless many-time scheme. | SIMD-0385; WP 5.7 |

**On R12.** Hitting a signed codeword with a fresh digest costs about 2^192 for Ax. Finding two
messages with the same codeword costs far less if the signer's nonce can be predicted, so the
reference signer starts its nonce search at a secret pseudorandom point, and the verifier
reports `chosenMessageBits = min(v, (v + r) / 2)` for `v` = log2 of the valid codewords and `r`
= nonce bits left unpredictable after the search. Ax as published (16-byte nonce) has 147 bits.
The floor is 128 because that is the collision resistance of the 256-bit block hash the
protocol already relies on; below it the block hash, not the signature, is the weaker link.

## 2. The design sheet

The sheet is strict ASCII JSON (no duplicate keys), at most 16 KiB. It travels inside
`submission/submission.json` (section 0). Unknown fields are rejected. The starting submission
is the worked example; `examples/` holds more.

| Section | Fields |
| --- | --- |
| `hash_based.ots` | up to 8 named one-time signatures: `family` (`target-sum` or `checksum`), `hash_bytes` 16–32, `radices`, `target_sum`, `nonce_bytes` |
| `hash_based.groups` | up to 8 named key groups: `hash_bytes`, `path_levels` |
| `votes` | evidence for `NotarVote`, `NotarFallbackVote`, `SkipVote`, `SkipFallbackVote`, `FinalVote` |
| `certificates` | `mode: "approvals"` with evidence for `NotarApproval`, `NotarFallbackApproval`, `SkipApproval` and optional `bundles`; or `mode: "broadcast"` with an `aggregate` |
| `blocks` | `granularity` (`block`, `slice`, `shred`) and `evidence` (`"notar-vote"` or a `sig`) |
| `transactions` | `scheme` and `public_key` (`inline` or `registry`) |
| `channels` | `kem`, and `auth`: the validator's identity signature on the handshake, held to the consensus floor |
| `finality_proof` | `mode: "bundle"`, or `"aggregate"` with a scheme |

### Messages

The consensus logic sends eight messages (WP Tables 5, 14 and 18). Whether a message names a
block is fixed here and is not a design choice.

| Message | Names a block? | Most per node per slot | Sent when |
| --- | --- | ---: | --- |
| `NotarVote` | yes: slot and block hash | 1 | the node receives the block |
| `NotarFallbackVote` | yes: slot and block hash | 3 | the node's fallback condition for that block holds |
| `SkipVote` | no: slot only | 1 | the node's timeout fires |
| `SkipFallbackVote` | no: slot only | 1 | the node's skip fallback condition holds |
| `FinalVote` | no: slot only | 1 | the node records the notar cert of the block it voted for |
| `NotarApproval` | yes: slot and block hash | 1 | the node records a weak notar cert |
| `NotarFallbackApproval` | yes: slot and block hash | 4 | the node records a weak notar-fallback cert |
| `SkipApproval` | no: slot only | 1 | the node records a weak skip cert |

`SkipVote`, `SkipFallbackVote`, `FinalVote` and `SkipApproval` carry only their type and slot
number (WP 5.2, "signing 0-bit messages"). A hash reveal under a one-time key reserved for that
message, slot and validator is complete evidence for them: there is no payload to bind, and the
key cannot be used for another slot or message. For the four messages that name a block, a
reveal is admitted only by reference, as described below.

### Evidence

| Kind | Written as | Adds to the message | Properties |
| --- | --- | --- | --- |
| signature | `{"kind": "sig", "scheme": S}` | the scheme's signature | authentic, attributable, transferable |
| one-time signature | `{"kind": "ots", "ots": O, "group": G}` | the signature plus `path_levels` hashes | authentic, attributable, transferable |
| hash reveal | `{"kind": "reveal", "group": G}` | one hash plus `path_levels` hashes | authentic, attributable, transferable; signs no payload (R4) |
| channel MAC | `{"kind": "mac"}` | nothing (the 16-byte MAC is on every message) | authentic only |

A message is written `{"evidence": E}`, or as `variants` for the two approvals that may be sent
by reference:

```json
"NotarApproval": {"variants": [
  {"when": "own-notar-vote", "evidence": {"kind": "reveal", "group": "hot"}},
  {"when": "any",            "evidence": {"kind": "ots", "ots": "ax", "group": "cold"}}
]}
```

`when` is `own-notar-vote` (the sender cast a notar vote for this block) or, for
`NotarFallbackApproval`, also `own-notar-fallback-vote`. The last variant must be `any`.

**By reference, exactly.** A by-reference message omits the block hash and has its own one-time
key. A receiver counts it only when it also holds the referenced vote from the same sender for
the same slot, and it reads the block from that vote; until the vote arrives it buffers the
message. There are exactly three by-reference cases, and the checker rejects any other:

| Message | `when` | The vote it refers to |
| --- | --- | --- |
| `NotarApproval` | `own-notar-vote` | the sender's `NotarVote` in that slot |
| `NotarFallbackApproval` | `own-notar-vote` | the sender's `NotarVote` in that slot |
| `NotarFallbackApproval` | `own-notar-fallback-vote` | the j-th such approval refers to the `NotarFallbackVote` the sender signed with its j-th notar-fallback key, and to no other |

All three satisfy R4. A by-reference variant inherits the weaker of its own properties and the
referenced vote's. A correct node that approves a block it cast no such vote for uses the `any`
variant.

### Key groups

A group is one Merkle tree per validator and epoch over all one-time keys of the messages that
name it: 18,000 slots times the keys per slot (WP Figure 15 is one group of 13 keys per slot,
19 levels). `path_levels = p` says how many levels of path a signature carries. Validators
exchange and cache the nodes `p` levels above the leaves before the epoch:

| `p` | Cached per epoch | Carried per signature |
| --- | --- | --- |
| 0 | every key (Ax as published) | nothing |
| up to the slot's levels | one node per `2^p` keys | `p` hashes |
| above that | one node per `2^(p − slot levels)` slots | `p` hashes |

All cached nodes hash to one root registered on chain, as in the paper.

### Certificates

- **`approvals`** (Quantumglow): no certificate messages; nodes broadcast approvals. `bundles`
  lists pairs of messages that are triggered by the same event and may share a datagram when
  both are sent. Only `["NotarApproval", "FinalVote"]` qualifies.
- **`broadcast`** (Alpenglow): each node broadcasts certificates. `aggregate` is `"naive"`
  (the votes concatenated) or a registry scheme, subject to R7.

### Blocks

`"block"` with `"notar-vote"` is the paper's design: unsigned shreds and one block commitment,
which is the leader's notar vote, sent through the 64 relays. `"slice"` sends one signed
commitment per slice the same way. `"shred"` puts a signature in every shred, as Alpenglow
does today. `slice` and `shred` take a `sig` evidence.

## 3. What a design costs

Reference deployment (all in `checkers/contract.py`, with sources):

| Constant | Value | Source |
| --- | ---: | --- |
| validators | 1,500 | WP 6.3 |
| slot | 200 ms | WP Table 21 |
| epoch | 18,000 slots | WP Table 21 |
| datagram payload; MAC and headers | 1,160 B; 44 B | WP 5.1; Tables 22, 24 |
| slot field; block hash; signer bitmap | 8 B; 32 B; 188 B | WP Tables 22, 24 |
| shreds per slice, data shreds | 64, 32 | WP Table 21 |
| shred Merkle path | 192 B | WP 5.3 |
| shred index fields | 16 B | organizer |
| reference load | 1,600 transactions/s | Anza, 3 Dec 2026 |
| reference transaction | 151 B plus its authorization (a 215 B transfer today) | mainnet, 6 Dec 2026 |
| scenario shares | good 98.8%, skip 0.2%, worst 1% | organizer; skip rate from mainnet |

Bytes are what the **average validator uploads**.

- **Votor.** In each scenario a node sends the datagrams below to each of the 1,499 others.
  A datagram is `8 + (32 if it carries a block hash) + evidence + 44` bytes.

  | Scenario | `approvals` mode | `broadcast` mode |
  | --- | --- | --- |
  | good | notar vote; notar approval (the sender voted for the block) and final vote | notar vote, final vote, notar cert, fast-finalization cert |
  | skip | skip vote; skip approval | skip vote, skip cert |
  | worst | every per-slot maximum of WP Table 14, nothing by reference | every vote maximum and 1, 4, 1, 1, 1 certs |

- **Validator keys.** Each validator sends its cached nodes to every other validator once per
  epoch: `1,499 × cached nodes × hash_bytes`.
- **Channels.** One KEM handshake per pair per epoch, signed by both sides.
- **Blocks.** Each shred travels leader → relay → every node, so the average validator sends
  it once. A block of `B` bytes needs `2B / d` shreds of 1,204 wire bytes, where `d = 1,160 −
  16 − 192 −` (evidence inside the shred). Commitments add `64 ×` their wire size per block or
  per slice. The `2B` bytes of the block itself are subtracted: only overhead is scored. The
  block is fixed at 320 reference transactions of 215 B, so the score does not depend on the
  sheet's transaction choice.

```
score = ceil( 40 × ( 0.988 × (votor_good + blocks)
                   + 0.002 ×  votor_skip
                   + 0.010 × (votor_worst + blocks)
                   + (keys + channels) / 18,000 ) )          bit/s
```

All arithmetic is exact (rationals); 40 turns bytes per 200 ms slot into bits per second.

**Transactions are checked and reported, not scored.** `stack_bits_per_sec` is the same sum with
the block carrying the sheet's own transactions (`151 +` signature `+` public key if `inline`).
It is 205,976,347 for the starting submission and 69,104,531 for par. It is not scored because the
transaction choice interacts with nothing else: it adds 50,070,388 bit/s to any sheet with an
inline Falcon-512 key and 21,086,777 with a registry.

## 4. Budgets

| Budget | Value | Note |
| --- | ---: | --- |
| consensus verification, good slot | 50 ms of one core | votes, approvals, certificates, shreds; baseline 23.6 ms |
| consensus verification, worst slot | 200 ms of one core | the whole slot; baseline 103.1 ms |
| transaction verification | 400 ms of one core per slot | two cores; baseline 1.2 ms |
| one-time signing, expected | 65,536 compressions | Ax 33,624 |
| one-time key generation | 4,096 compressions per key | Ax 1,263 |
| all of a validator's keys for a slot | 65,536 compressions | Ax 11,403 |
| honest signing failure | at most 2^-128 | |
| work between trigger and send | 20 ms | binds aggregation (R7) |

A compression is one 64-byte SHA-256 block, priced at 17 ns: the paper's 7.5 µs for one Ax
verification over this model's 445 compressions. Signature verification times are in
the checker's registry (`checkers/primitives.py`) with their sources; like the paper's figure for Ax, each is the
fastest published one. Without the verification budgets a score in bytes alone would favour
signatures that are small and slow to verify.

## 5. What the checker does

`pqglow_gate` runs, in order, on the declared sheet:

1. **Parse.** Strict JSON; unknown fields, names or shapes are rejected, and sizes are bounded,
   before anything is computed.
2. **Rules and budgets.** Sections 1, 4 and 7. Sizes of hash-based evidence are computed, never
   declared; everything else comes from the registry.
3. **Execution.** Every message variant that uses a one-time signature or a hash reveal is
   built and verified for real over a counted SHA-256 oracle, in three slots of a full-depth key
   tree. The wire length must equal the analysis; the verification work must equal it
   (target-sum signatures, reveals) or stay within it (checksum signatures); the evidence must
   open to the epoch root in exactly the analysed bytes; the number of cached tree nodes must
   equal a direct enumeration. Altered, replayed, truncated and re-used messages, messages from
   another validator, and by-reference messages without the vote under the matching key must
   all be refused (513 rejections for the starting submission).
4. **Result.** `passed` is true only if every step passed. `stage` is `verified`,
   `policy_rejected` (malformed sheet), `contract_rejected` (a rule or budget) or
   `execution_rejected`; `message` says why. On failure every number is 0.

Reported with the score: `stack_bits_per_sec`, `classical_consensus_bits_per_sec`,
`votor_good_bits_per_sec`, `votor_skip_bits_per_sec`, `votor_worst_bits_per_sec`,
`key_list_bytes_per_epoch`, `key_distribution_bits_per_sec`, `one_time_keys_per_slot`,
`max_message_payload_bytes`, `finality_proof_bytes`, `transaction_auth_bytes`,
`consensus_verify_core_ms`, `consensus_verify_worst_core_ms`, `executed_variants`,
`modelled_variants`, `rejection_tests`, and `design_sha256` (of the parsed sheet).

## 6. What the reviewer checks

The checker is the sole authority on rules R1 to R13, the budgets, the profile and every
number. The reviewer model does not choose the score and does not re-derive the rules. It
returns valid if and only if:

1. the single `pqglow_gate` check passed;
2. every claim is true as written: its numbers are the checker's, and it does not assert
   security on a real network, optimality or novelty;
3. `proof.md` does not contradict the declared sheet. A component that is the same as in the
   starting submission (section 9) may be described as unchanged or left out. Missing detail is
   not a reason to reject; a statement that contradicts the sheet is.

If the reviewer believes the checker passed a sheet that breaks a rule, it still judges by 1 to
3 and says so in its reason.

## 7. Profile

This challenge uses the `open` profile: every rule of section 1 holds, and every primitive in the
registry is admitted.

| Setting | Value |
| --- | --- |
| security floor, consensus; channels; transactions | NIST category 1 (128-bit) for all three |
| hardness families, consensus | hash or lattice |
| hardness families, transactions; channels | hash or lattice; lattice (ML-KEM) |
| schemes that are not yet standards | admitted |

Beyond what the sister challenge `pqglow-consensus` admits, this opens: hash reveals and one-time
signatures at 128 bits (R12 still asks 128 bits against chosen messages); Falcon-512 votes,
approvals, block commitments and per-slice or per-shred signatures; ML-KEM-512, Falcon and ML-DSA
for channels; and an aggregate finality proof (Falcon-512 with LaZer). No aggregate certificate
is ready within 20 ms (R7), so approvals remain the practical certificate mode.

## 8. Scope

- **Not scored:** latency in milliseconds, signing time beyond the budgets, storage, the size of
  the finality proof, transaction authorization, the cost of registering keys on chain, repair
  and standstill traffic.
- **Fixed, not designable:** Votor's logic and thresholds, Rotor's erasure code and relay
  sampling, the block hash, the 16-byte channel MAC, the fault model (under 20% adversarial,
  up to 20% more crashed).
- **What "checked" means.** The rules are the conditions the paper's proofs rely on; the
  verifier checks a design against them and runs its hash-based parts. It is not a
  machine-checked proof of the consensus protocol, and it cannot judge a mechanism the sheet
  cannot express. Such ideas need a new evidence kind or message in a new contract version.
- **Registry schemes are modelled, not run.** Lattice and stateless hash signatures contribute
  their standard sizes and published verification times.
- **By reference relies on the paper's network model**: a vote a correct node broadcast earlier
  reaches every correct node no later than the approval that refers to it. A node that never
  received the vote cannot count the approval until the vote is re-sent; that cost is not
  priced.
- **Security statements are classical and per primitive.** A 192-bit hash output gives about 96
  bits against Grover search, which is what NIST category 3 assumes.

## 9. The starting submission

Quantumglow as published, component by component. "Unchanged" in a `proof.md` means equal to this.

| Component | Starting submission |
| --- | --- |
| One-time signature | Ax: target-sum, 24-byte hashes, 39 chains of radix 32, target sum 781, 16-byte nonce (952 bytes) |
| `NotarVote`, `NotarFallbackVote` | a full Ax signature |
| `SkipVote`, `SkipFallbackVote`, `FinalVote` | a 24-byte hash reveal |
| Certificates | approvals mode, no bundles |
| `NotarApproval`, `NotarFallbackApproval` | a full Ax signature, no by-reference variant |
| `SkipApproval` | a 24-byte hash reveal |
| Validator keys | one key group of 24-byte hashes, `path_levels` 0: 13 keys per slot, all cached |
| Blocks | granularity `block`; the block commitment is the leader's notar vote |
| Transactions | Falcon-512, public key `inline` |
| Channels | ML-KEM-768; handshake signed with SLH-DSA-SHA2-192s |
| Finality proof | `bundle` |
| Score | 155,905,959 bit/s |
