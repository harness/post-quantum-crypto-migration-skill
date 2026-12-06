## PQC findings

<!-- List every affected PQC-<uuid>, its current and proposed state, or explain why no finding is affected. -->

## Evidence

<!-- List EV-<uuid> values and durable artifact/URI links only. Never attach or copy evidence artifacts, secrets, or unredacted sensitive data into this PR. -->

- [ ] Every finding update and transition is backed by the cited evidence.
- [ ] The AI checked JSON/schema contracts, evidence references/hashes, dependencies, history, transitions, and destination-state gates; any check not run is disclosed in the PR.

## Changes and verification

<!-- Describe the mitigation target, tests/probes, coverage gaps, and residual risk. -->

- [ ] Every changed file is required to mitigate the named finding. This PR diff contains only the necessary remediation code/configuration/infrastructure/dependency/test/documentation changes; no planning/approval artifact, `pqc/`, `runs/`, tracking ledger, evidence bundle, report, CBOM, auxiliary file or unrelated edit is included.
- [ ] All repository changes required for mitigation are contained in this reviewed PR; external tracking artifacts are not included, and no direct default-branch change, force-push or AI-agent merge was made.
- [ ] Breaking changes are explicit, backward compatibility/rollback is preserved where required, and fallback/default removal is gated on verified peer/verifier coverage.
- [ ] Required/superseded PR states, base/head SHAs, review/check head coverage and merge commits are current and evidence-backed; stale heads and base drift are resolved.
- [ ] Any ambiguous merge/write outcome was reconciled against authoritative provider state before retrying; no duplicate or forced merge occurred.

## Rollback and session

<!-- Summarize rollback and link the host session when applicable. -->
