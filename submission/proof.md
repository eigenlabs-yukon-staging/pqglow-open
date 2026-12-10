# High-headroom 16B mixed-radix OTS, 6 semantic groups (open)

## 1. The design

This design sheet targets the `open` profile of `rules.md` (`pqglow-design-v1`), keeping all Votor
and Rotor consensus logic unchanged while authenticating votes, approvals, keys, blocks,
transactions, channels and finality proofs as follows.

### One-time signatures (`hash_based.ots`)

Two 16-byte-hash (NIST category 1) target-sum WOTS encodings are defined:

- **`nv`** (used for `NotarVote` and, via `blocks.evidence = "notar-vote"`, the block commitment):
  - `family`: `"target-sum"`, `hash_bytes`: `16`, `radices`: `{"221": 3, "222": 15}` (18 chains,
    total chain steps `M = 3 * 220 + 15 * 221 = 3,975`), `target_sum`: `2,262`, `nonce_bytes`: `17`.
  - Wire size: `17 + 18 * 16 = 305` bytes.
  - Work: `1,720` verification compressions (`1,713` chain steps + `2` digest blocks + `5` public-key
    blocks), `3,998` keygen compressions (budget `4,096`), `4,538.151` expected signing compressions
    (budget `65,536`, `signExpectedAttemptsLog2 = 10.139648`).
  - Security: `128` security bits and `128` chosen-message bits (unrounded `valid_bits = 130.140298`,
    `nonce_bits = 125.860352`, `(valid_bits + nonce_bits) / 2 = 128.000325 >= 128.0`).
- **`fb`** (used for `NotarFallbackVote`, `NotarApproval` (`any`), and `NotarFallbackApproval`):
  - `family`: `"target-sum"`, `hash_bytes`: `16`, `radices`: `{"107": 12, "108": 9}` (21 chains,
    total chain steps `M = 12 * 106 + 9 * 107 = 2,235`), `target_sum`: `1,498`, `nonce_bytes`: `18`.
  - Wire size: `18 + 21 * 16 = 354` bytes.
  - Work: `745` verification compressions (`737` chain steps + `2` digest blocks + `6` public-key
    blocks), `2,262` keygen compressions (budget `4,096`), `27,950.749` expected signing compressions
    (budget `65,536`, `signExpectedAttemptsLog2 = 13.689875`).
  - Security: `128` security bits and `128` chosen-message bits (unrounded `valid_bits = 128.001716`,
    `nonce_bits = 130.310125`, `(valid_bits + nonce_bits) / 2 = 129.155921 >= 128.0`).

### Key groups (`hash_based.groups`)

Six Merkle key groups, all using `hash_bytes = 16`, partition the 14 one-time keys per slot with
power-of-two leaf counts (zero padded leaves) and `57,095` total cached nodes (`913,520` bytes per
epoch per peer):

| Group | Members (leaves per slot) | Leaves (`m`) | `slot_levels` | `depth` | `path_levels` | Cached nodes / epoch |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `hot_nv` | `NotarVote` (1) | 1 | 0 | 15 | 0 | 18,000 |
| `hot_na` | `NotarApproval` `own-notar-vote` (1) | 1 | 0 | 15 | 0 | 18,000 |
| `hot_fv` | `FinalVote` (1) | 1 | 0 | 15 | 0 | 18,000 |
| `cold_ots` | `NotarFallbackVote` (3), `NotarApproval` `any` (1), `NotarFallbackApproval` (4) | 8 | 3 | 18 | 6 | 2,250 |
| `cold_rev2` | `SkipFallbackVote` (1), `SkipApproval` (1) | 2 | 1 | 16 | 6 | 563 |
| `cold_rev1` | `SkipVote` (1) | 1 | 0 | 15 | 6 | 282 |
| **Total** | **14 one-time keys per slot (9 OTS, 5 reveals)** | **14** | | | | **57,095** |

### Votes, certificates, blocks, transactions, channels, finality proof

- **Votes (`votes`):**
  - `NotarVote`: `{"kind": "ots", "ots": "nv", "group": "hot_nv"}` (`305` B evidence; `345` B payload).
  - `NotarFallbackVote`: `{"kind": "ots", "ots": "fb", "group": "cold_ots"}` (`354 + 6*16 = 450` B evidence; `490` B payload).
  - `SkipVote`: `{"kind": "reveal", "group": "cold_rev1"}` (`16 + 6*16 = 112` B evidence; `120` B payload).
  - `SkipFallbackVote`: `{"kind": "reveal", "group": "cold_rev2"}` (`112` B evidence; `120` B payload).
  - `FinalVote`: `{"kind": "reveal", "group": "hot_fv"}` (`16` B evidence; `24` B payload unbundled).
- **Certificates (`certificates`):**
  - `mode`: `"approvals"`, `bundles`: `[["NotarApproval", "FinalVote"]]`.
  - `NotarApproval`: two variants:
    1. `when = "own-notar-vote"`: `{"kind": "reveal", "group": "hot_na"}` (`16` B, omits the 32-byte
       block hash; bundled with `FinalVote` into one `8 + 16 + 16 = 40`-byte datagram payload in the
       good scenario).
    2. `when = "any"`: `{"kind": "ots", "ots": "fb", "group": "cold_ots"}` (`450` B evidence; `490` B payload).
  - `NotarFallbackApproval`: single unconditional `any` evidence `{"kind": "ots", "ots": "fb", "group": "cold_ots"}` (`490` B payload; no by-reference variants).
  - `SkipApproval`: `{"kind": "reveal", "group": "cold_rev2"}` (`112` B evidence; `120` B payload).
- **Blocks (`blocks`):** Unchanged from the starting submission (`granularity: "block"`, `evidence: "notar-vote"`). Shreds carry no signature (`952` B data per shred), and the leader's `NotarVote` (`345` B payload) serves as the block commitment forwarded via the 64 relays.
- **Transactions (`transactions`):** `scheme: "falcon-512"`, `public_key: "registry"` (`666` B authorization, `817` B reference transaction).
- **Channels (`channels`):** `kem: "ml-kem-512"`, `auth: "falcon-512"`.
- **Finality proof (`finality_proof`):** Unchanged (`mode: "bundle"`). The smallest bundle is 20% notar approvals (`own-notar-vote`, opening both `hot_na` and the referenced `NotarVote` in `hot_nv`) plus 60% final votes (`hot_fv`): `471,124` bytes.

## 2. Changes from the starting submission and why rules R1–R13 hold

Relative to Quantumglow as published (`rules.md` Section 9), this sheet makes five changes:

1. **16-byte hash floor and two mixed-radix target-sum OTS encodings (`nv`, `fb`) instead of 24-byte `Ax`.**
   - Touches **R1, R2, R3, R8, R9, R11, R12** and the budgets of Section 4.
   - Both `nv` and `fb` are one-time signatures under keys opening to the sender's on-chain epoch roots, so votes, approvals and the leader's block commitment (the leader's `NotarVote`) remain authentic, attributable and transferable (**R1, R2, R3, R8**).
   - Under the `open` profile (`rules.md` Section 7), consensus admits hash constructions at NIST category 1 (`16`-byte hashes, `128` bits), so **R11** holds.
   - Both encodings achieve `128` security bits and `128` chosen-message bits (`>= 128.0` unrounded, capped at `8 * 16 = 128.0`, with `valid_bits` and `(valid_bits + nonce_bits) / 2` both `> 128.0`) with secret-start nonce search, satisfying **R12**, while staying within expected signing (`<= 65,536`), per-key keygen (`<= 4,096`), per-slot keygen (`22,127 <= 65,536`), good-slot verification (`45.949 <= 50` ms) and worst-slot verification (`199.561 <= 200` ms) budgets.
2. **By-reference `NotarApproval` (`own-notar-vote`) bundled with `FinalVote`.**
   - Touches **R1, R3, R4, R5, R9**.
   - `NotarApproval` (`own-notar-vote`) is one of the three admitted by-reference cases (`rules.md` Section 2). It uses its own reserved one-time key in `hot_na` (**R5**) and refers to the sender's signed `NotarVote` in the same slot, inheriting `NotarVote`'s authentic, attributable and transferable properties (**R1, R3, R4**). When the sender did not cast a `NotarVote` for the block, it uses the full `fb` `any` variant.
   - `NotarApproval` and `FinalVote` share the `notar-cert` trigger and their combined payload (`40` bytes) fits well within `1,160` bytes (**R9**).
3. **Six power-of-two key groups (`hot_nv`, `hot_na`, `hot_fv` at `p = 0`; `cold_ots`, `cold_rev2`, `cold_rev1` at `p = 6`) instead of one `p = 0` group.**
   - Touches **R1, R2, R3, R5, R9, R10, R11**.
   - Every one-time key required by WP Table 14 plus the dedicated `NotarApproval` (`own-notar-vote`) key is provisioned (`14` keys/slot, **R5**). Each carried Merkle path verifies against the cached level-`p` node and opens cleanly to the group's on-chain root (`16`-byte hashes, **R11**).
   - Keeping the three hot leaves in individual depth-15 trees avoids carrying paths on hot messages and keeps finality proof openings to 15 hashes per leaf (`471,124` bytes, **R10**). Cold messages carry 6-hash paths (`96` B), leaving the largest payload at `490 <= 1,160` bytes (**R9**).
4. **Registry public keys for Falcon-512 transactions (`public_key: "registry"`).**
   - Touches **R11, R13**.
   - Falcon-512 is a stateless many-time NIST category 1 lattice signature admitted for transactions under the `open` profile (**R11**). A reference transaction is `151 + 666 = 817 <= 4,096` bytes (**R13**), verifying in `1.152 <= 400` ms/slot.
5. **ML-KEM-512 and Falcon-512 for peer channel handshakes.**
   - Touches **R11**.
   - Under the `open` profile, channels and consensus both have a NIST category 1 floor and admit lattice primitives (`ml-kem-512` and `falcon-512`).

### Unchanged components and rules

- **`NotarFallbackApproval` structure (R1, R3, R4, R5):** As in the starting submission, `NotarFallbackApproval` retains no by-reference variants; every instance carries a full `fb` signature over the slot and block hash under its own reserved key in `cold_ots`.
- **Certificate mode and thresholds (R6, R7):** Approvals mode retains the fixed 20%/60% weak/strong thresholds (**R6**) and uses no certificate aggregation (**R7**).
- **Block dissemination structure (R8):** `blocks` configuration remains `granularity: "block"` with `evidence: "notar-vote"` (with the underlying `NotarVote` signature changed from `Ax` to `nv`, as noted in item 1).
- **Finality proof mode (R10):** Remains `mode: "bundle"`.

## 3. Checker results (`pqglow_gate`, `open` profile)

| Metric | Starting submission | This sheet |
| --- | ---: | ---: |
| `passed` / `stage` | `true` / `verified` | `true` / `verified` |
| `design_sha256` | — | `542adc25068381297bee1856f7a65110513f1fd2c5ceb5fe7eb7ba7f12f63b7a` |
| **`consensus_bits_per_sec`** | **155,905,959** | **36,686,335** |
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
| `consensus_verify_core_ms` (budget 50) | 23.601 | 45.949 |
| `consensus_verify_worst_core_ms` (budget 200) | 103.057 | 199.561 |
| `executed_variants` / `modelled_variants` | 8 / 0 | 9 / 0 |
| `rejection_tests` | 513 | 456 |

## 4. Scope and limits

All numbers and rule checks above apply strictly to the rules, budgets, cost model and reference
deployment of `rules.md` (`pqglow-design-v1`, `open` profile). This document makes no claim that
the design is secure on a real network, that it is optimal, or that any idea in it is new.
Omitting by-reference variants on `NotarFallbackApproval` (leaving it unconditional as in the
starting submission) saves key-distribution overhead in the reference scenarios (where fallback
approvals are never sent by reference), whereas a network that frequently sends fallback approvals
for blocks the validator already voted on would see larger fallback approvals. Using six key groups
requires registering six per-epoch Merkle roots on chain instead of one; on-chain root registration
is not priced by the reference model.
