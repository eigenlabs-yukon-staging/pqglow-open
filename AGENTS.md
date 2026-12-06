# Agent instructions

- Edit only `submission/submission.json` and `submission/proof.md`. Build the first with
  `python3 tools/pack.py <design.json>`; it runs the protected checker locally and writes the claim
  with the checker's own numbers.
- `rules.md` is the single rules document. Do not claim a score the checker did not return.
- A sheet cannot declare sizes or costs. If an idea needs a message or evidence kind the sheet
  cannot express, describe it in a discussion thread; do not approximate it with fields that mean
  something else.
- Do not claim security on a real network, optimality or novelty.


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
