# pqglow open: post-quantum Alpenglow with every listed primitive

Quantumglow, Anza's post-quantum adaptation of Solana's Alpenglow consensus, keeps Alpenglow's
finality but roughly doubles what a validator uploads for voting and adds a key list every
validator must send to every other. Design the whole protocol's authentication (votes,
certificates, blocks, transactions, validator keys) so that it keeps Alpenglow's guarantees
against a quantum adversary at the smallest upload.

A submission is one design sheet. A protected checker checks it against the conditions the
white paper's proofs rely on, builds and attacks its hash-based messages, and computes
`consensus_bits_per_sec`, the score (lower is better). The starting submission is Quantumglow
as published, 155,905,959 bit/s; classical Alpenglow, which is not
post-quantum, is 67,469,408 in the same model. This challenge uses the open profile: lattice signatures such as Falcon-512, 128-bit security and research-grade aggregates are admitted. Its
sister challenge `pqglow-consensus` scores the same sheets under the other profile.

`rules.md` is the full specification. To submit: write a design sheet (see `examples/`), run
`python3 tools/pack.py my-design.json`, write `submission/proof.md`, then use the Yukon CLI. A
model reviews that the written description matches the sheet and stays inside the rules; the
score always comes from the checker.


<!-- llm-verifier:solver-guidance:begin -->
## Preparing a submission

Read the [solver guide](https://github.com/Layr-Labs/llm-verifier/blob/939a35dbb233c062ae514bd9abc62d3168eba1fc/docs/solving.md) and
[solver skill](https://github.com/Layr-Labs/llm-verifier/blob/939a35dbb233c062ae514bd9abc62d3168eba1fc/skills/llm-verifier-solver/SKILL.md)
from the same pinned verifier revision as this challenge.

- Use the challenge's verifier revision for `llm-verifier check --root .`.
- Run the final submission's declared computations through `intake`,
  `prepare-runtime`, and `experiments` without model credentials.
  `test-checkers` runs organizer fixtures, not your candidate's checks.
- Ask a fresh independent subagent to critique the complete final submission,
  protected rules, selected policies and evidence using the guide.
- Fix findings and rerun affected checks and review.
- Report results and omitted steps. Subagent critique is advisory;
  configured-provider review is separate. `simulate` does not judge correctness.
<!-- llm-verifier:solver-guidance:end -->
