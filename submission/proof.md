# Starting submission: Quantumglow as published

## The design

This sheet is Quantumglow as the Alpenglow White Paper v1.2 describes it in Section 5.

- **Votes.** Notar and notar-fallback votes carry Ax, the paper's one-time hash signature
  (WOTS with target sum, chain length 32, 39 chains, target 781, 24-byte hashes, a 16-byte nonce:
  952 bytes). Skip, skip-fallback and final votes name no block, so each is a 24-byte hash reveal.
- **Certificates.** Approvals mode: nodes broadcast approvals instead of certificates. Notar and
  notar-fallback approvals carry a full Ax signature; the skip approval is a 24-byte reveal.
  Nothing is sent by reference and nothing shares a datagram.
- **Validator keys.** One key group with `path_levels` 0: every one-time key is sent to every
  validator before the epoch, 13 keys per slot (9 for full signatures, 4 for reveals).
- **Blocks.** Shreds carry no signature; the leader's notar vote is the block commitment, sent
  through the 64 relays.
- **Transactions.** Falcon-512 with the public key in the transaction. The paper allows
  ML-DSA-44 or Falcon-512 and does not say where the key travels.
- **Channels.** ML-KEM-768, with the handshake signed with SLH-DSA-SHA2-192s. The paper names
  no handshake signature; this one keeps consensus hash-only.
- **Finality proof.** A bundle of votes with their key paths.

## Why each rule holds

- R1 to R3: every vote and approval is a one-time signature or a reveal under a key that only
  its sender holds and that opens to the sender's on-chain root, so it is authentic,
  attributable and transferable.
- R4: reveals are used only for messages that name no block.
- R5: the checker provisions the 13 keys per slot of the paper's Table 14.
- R6, R7: approvals mode with the fixed 20% and 60% thresholds; no aggregation.
- R8, R9: the block commitment is a signed notar vote of 992 payload bytes, the largest message.
- R10: a third party can be given 300 notar approvals and 900 final votes with their paths
  (854,824 bytes).
- R11: 24-byte hashes are NIST category 3; ML-KEM-768 is category 3; Falcon-512 is category 1,
  which the transaction floor admits.
- R12: with a 16-byte nonce whose search starts at a secret point, Ax keeps 147 bits when the
  leader chooses the block.
- R13: a reference transaction is 1,714 bytes.

## The cost, as the checker computes it

| Part | Value |
| --- | ---: |
| Voting, good slot | 128,794,080 bit/s |
| Voting, skipped slot | 9,113,920 bit/s |
| Voting, worst slot | 577,294,880 bit/s |
| Validator keys (a 5,616,000-byte list per epoch to each of 1,499 peers) | 18,707,520 bit/s |
| **Score: consensus_bits_per_sec** | **155,905,959 bit/s** |
| Classical Alpenglow in the same model (par) | 67,469,408 bit/s |

The good-slot figure is the paper's 129 Mbit/s (Section 6.4), counted to 1,499 peers. The
checker computes every number itself; they are repeated here only so a reader can follow them.

## Limits

This is the published design, stated as the baseline to beat. It is a statement about the
rules, cost model and reference deployment of rules.md only. It says nothing about security on
a real network, and it is not claimed to be optimal.
