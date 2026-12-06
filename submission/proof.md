# Falcon-512 votes, with approvals by reference

## The design

The sheet keeps the structure of the starting submission (approvals mode, unsigned shreds with
the leader's notar vote as block commitment, Falcon-512 transactions with the key inline,
ML-KEM-768 channels) and changes the evidence. It uses what the open profile admits: a lattice
signature for consensus, 128-bit hashes, and an aggregate that is not yet a standard.

- **Votes.** Notar and notar-fallback votes carry a Falcon-512 signature (666 bytes) under the
  validator's registered key. Skip, skip-fallback and final votes are 16-byte hash reveals.
  There is no one-time signature in this design.
- **Certificates.** Approvals mode.
  - `NotarApproval`: a 16-byte reveal by reference when the sender itself cast a notar vote for
    the block (`own-notar-vote`); otherwise (`any`) a Falcon-512 signature.
  - `NotarFallbackApproval`: by reference to the sender's own notar vote or to its own j-th
    notar-fallback vote; otherwise a Falcon-512 signature.
  - `SkipApproval`: a 16-byte reveal.
  - The pair `NotarApproval`, `FinalVote` is bundled: 8 + 16 + 16 + 44 = 84 wire bytes.
- **Validator keys.** One key group of 16-byte hashes with `path_levels` 0, holding only the
  nine reveal keys per slot. Falcon keys are long-term and registered on chain once.
- **Blocks.** Shreds carry no signature. The block commitment is the leader's notar vote, a
  Falcon-512 signature, sent through the 64 relays.
- **Transactions.** Falcon-512, with the public key in the transaction.
- **Channels.** ML-KEM-768, with the handshake signed with Falcon-512.
- **Finality proof.** A LaZer aggregate of the Falcon-512 notar votes of 80% of stake.

## Why each rule still holds

The by-reference variants used here are the cases listed in rules.md, section 2 ("By reference,
exactly"). Final, skip and skip-fallback votes and the skip approval name no block (rules.md,
section 2, "Messages"), so a reveal alone is their evidence.

- **R1 to R3.** Falcon-512 signatures and hash reveals are authentic, attributable and
  transferable evidence in rules.md. A by-reference approval inherits these from the signed
  vote it points to.
- **R4.** Reveals stand for block-naming messages only by reference. A receiver counts one only
  with the sender's signed vote for the same slot, and reads the block from that vote; the j-th
  by-reference fallback approval pairs with the sender's j-th notar-fallback vote. A correct
  node that approves a block it did not vote for uses the `any` variant.
- **R5.** Nine one-time keys per slot, one per reveal a node could send. Falcon keys are
  many-time.
- **R6, R7.** Approvals mode with the fixed thresholds; nothing is aggregated on the voting
  path. The LaZer aggregate is used only for the finality proof, which is built off that path.
- **R8, R9.** The block commitment is a Falcon-512 notar vote. The largest message is 8 + 32 +
  666 = 706 payload bytes.
- **R10.** The finality proof is 8 + 32 + 188 + 73,500 = 73,728 bytes.
- **R11.** Falcon-512 is NIST category 1 and lattice-based; 16-byte hashes are category 1;
  ML-KEM-768 is category 3; LaZer is not a standard. The open profile admits all of them. The
  paper profile would not admit Falcon-512 votes, 16-byte hashes or LaZer.
- **R12.** There is no one-time signature, so nothing to check.
- **R13.** Falcon-512 with an inline key: a reference transaction is 1,714 bytes, under 4,096.
- **Budgets.** Consensus verification is 6.089 ms of one core in a good slot and 49.311 ms in
  the worst, with Falcon-512 verification priced at 3.6 microseconds (the registry's figure).

## The cost, as the checker computes it

| Part | Starting submission | This design |
| --- | ---: | ---: |
| Voting, good slot | 128,794,080 bit/s | 50,006,640 bit/s |
| Voting, worst slot | 577,294,880 bit/s | 421,039,120 bit/s |
| Key list per validator per epoch | 5,616,000 bytes | 2,592,000 bytes |
| Validator keys | 18,707,520 bit/s | 8,634,240 bit/s |
| Finality proof | 854,824 bytes | 73,728 bytes |
| **Score: consensus_bits_per_sec** | **155,905,959** | **65,643,691** |

Good slot: a 750-byte notar vote and one 84-byte datagram to 1,499 peers, 834 x 1,499 x 40 =
50,006,640 bit/s. Key list: 9 x 16 bytes x 18,000 slots = 2,592,000 bytes.

## Limits

The checker does not run Falcon-512, ML-KEM or LaZer: their sizes are the registry's and four
message variants are reported as modelled, not executed. Security falls from category 3 to
category 1 and rests on lattice assumptions, which the paper's own design avoids. The LaZer
size is one published measurement at about a thousand signers. By-reference approvals rely on
the paper's network model. The design is not claimed to be secure on a real network, optimal
or new: Falcon-512 votes and LaZer aggregation are options the white paper itself lists.
