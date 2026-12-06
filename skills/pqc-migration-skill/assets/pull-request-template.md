## PQC findings

<!-- List every affected PQC-<uuid>, its current and proposed state, or explain why no finding is affected. -->

## Evidence

<!-- List EV-<uuid> values and durable artifacts/URIs. Do not attach secrets or unredacted sensitive data. -->

- [ ] Every finding update and transition is backed by the cited evidence.
- [ ] The AI checked JSON/schema contracts, evidence references/hashes, dependencies, history, transitions, and destination-state gates; any check not run is disclosed in the PR.
- [ ] Deferred findings include a reason, future review date, and unblock conditions.

## Changes and verification

<!-- Describe target, tests/probes, deployed revision if applicable, coverage gaps, and residual risk. -->

- [ ] This PR contains only remediation code/configuration/infrastructure/dependency/test/documentation changes; no `pqc/`, `runs/`, tracking ledger, evidence bundle, report, CBOM or unrelated artifact is included.
- [ ] All changes are contained in this reviewed PR; no direct default-branch change, force-push or AI-agent merge was made.
- [ ] Breaking changes are explicit, backward compatibility/rollback is preserved where required, and fallback/default removal is gated on verified peer/verifier coverage.
- [ ] Required/superseded PR states, base/head SHAs, review/check head coverage and merge commits are current and evidence-backed; stale heads and base drift are resolved.
- [ ] Any ambiguous merge/write outcome was reconciled against authoritative provider state before retrying; no duplicate or forced merge occurred.
- [ ] Deployment revisions contain every included required merge commit by equality or evidenced ancestry.
- [ ] Migrated claims cover every planned environment and acceptance criterion with `scope_complete: true`.

## Rollback and session

<!-- Summarize rollback and link the host session when applicable. -->
