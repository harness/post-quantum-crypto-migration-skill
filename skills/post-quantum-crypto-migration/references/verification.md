
# AI-led PQC Verification

Verify findings in `implemented`, or regressions in `verified`/`migrated`, using existing AI and test/deployment integrations. Prefer independent verification from the implementer. Do not change application code; fixes return to migration by PR. Deployment requires explicit authorization.

## Procedure

1. Read this skill's `../assets/pqc-guidance.md` and `../assets/pqc-finding.schema.json`, then current protocol/validation sources where available. Asset paths are relative to this playbook. Validate the finding and re-read authoritative PR/target-branch state to detect post-ledger changes. Identify every `required_for_migration: true` PR. Each must be human-merged with a real merge commit; the AI never merges PRs; reconcile its recorded head/base and merge evidence, including actual merge-queue/squash/rebase results, rather than assuming the merge commit equals the reviewed head. Closed superseded PRs must be `required_for_migration: false` and have evidence explaining the replacement. Never substitute a PR head or branch for a deployed revision.
2. Verify deployment containment for each repository/environment after the complete required PR set is reconciled; one merged PR cannot compensate for another missing/conflicted PR. A release revision may equal or be a descendant of merge commits; use code-hosting or Git ancestry evidence to prove every included commit is contained. Do not assume a tag name or deployment label proves containment.
3. Execute every applicable acceptance criterion:
   - intended PQC/hybrid mode and parameters are actually negotiated or used, including TLS 1.3 where required;
   - weaker fallbacks and non-PQC defaults planned for removal are actually disabled or absent, with negative/downgrade tests proving the result;
   - the planned PQ CA/root operator or provider is established, certificates are reissued, and required software/firmware/update packages are re-signed with approved algorithms and accepted by their verifiers;
   - peers interoperate, including allowed legacy/hybrid peers during transition;
   - invalid, unsupported, downgraded, or misconfigured cases follow policy;
   - affected key generation/storage/rotation, certificates, signing/verification, encryption/decryption paths work;
   - authoritative algorithm known-answer and protocol test vectors pass, plus cross-implementation interoperability;
   - malformed public keys/ciphertexts/shares, invalid lengths/signatures, decapsulation failures, and RNG failures follow exact protocol behavior without leaking sensitive details;
   - ephemeral/static key lifecycle, proof-of-possession/key-confirmation where required, and side-channel assumptions match SP 800-227 and the protocol;
   - LMS/XMSS state cannot repeat across retries, rollback, cloning, failover, backup/restore, or disaster recovery;
   - existing functional and regression suites pass;
   - measured complete handshake/certificate/token/signature/key/ciphertext sizes and encoded request paths meet approved budgets, including multi-segment ClientHello inspection, path-MTU/fragmentation/loss, TCP initial-window and QUIC anti-amplification behavior, UDP/DTLS/DNSSEC/RADIUS fallback, headers/cookies/URLs, proxies/middleboxes, database/ASN.1/TLV fields, QR/log lines, constrained RAM/flash/storage, latency, CPU, energy and entropy where applicable;
   - where required, the exact module/version/configuration has active CMVP validation evidence and uses its documented approved mode; algorithm/protocol claims are not inferred from that certificate;
   - rollback is exercised or has fresh scoped evidence without key/data loss or forbidden classical downgrade;
   - authorized production telemetry for each planned connection leg confirms the intended actual negotiation/fallback rates over the approved observation window, or the lack of required telemetry remains an unmet acceptance criterion rather than a passing assumption;
   - where applicable, CA-chain replacement, signing-key revocation, algorithm rollback/recovery and incident-response exercises meet the approved operational objectives.
4. Capture redacted commands/tool versions, UTC time, repository, environment, deployed revision, included merge commits, and durable CI/deployment URIs. Never record secrets or sensitive payloads.
5. Append real `deployment` and `test` evidence independently. Add or update `verification` with one deployment record per repository/environment. This example is partial until the other planned environments are covered:

   ```json
   {
     "verified_at": "<UTC timestamp>",
     "result": "pass",
     "scope_complete": false,
     "deployments": [{
       "repository": "org/partner-api",
       "environment": "staging",
       "deployed_revision": "<40-character release or merge commit>",
       "included_merge_commits": ["<40-character required PR merge commit>"],
       "evidence_ids": ["EV-<deployment-and-containment-uuid>"]
     }],
     "checks": [{
       "name": "Peers negotiate the approved hybrid mode and reject a disallowed downgrade",
       "result": "pass",
       "evidence_ids": ["EV-<test-uuid>"]
     }],
     "evidence_ids": ["EV-<deployment-and-containment-uuid>", "EV-<test-uuid>"],
     "residual_risk": "Production is not yet deployed; classical fallback remains separately tracked."
   }
   ```

6. Update `updated_at` and append an `update` history event. A passing partial result may transition `implemented -> verified` when at least one deployment and all recorded checks pass, but `scope_complete` remains false. Once all planned environments, required PRs, and acceptance criteria are covered, update the deployment list/checks, set `scope_complete: true`, and transition `verified -> migrated` with evidence.
7. Before `migrated`, the AI explicitly reconciles:
   - every required PR merge commit appears in at least same-repository `included_merge_commits` list;
   - each listed commit is equal to or an ancestor of that deployment's `deployed_revision`, backed by evidence;
   - deployment environments cover every `plan.environments` entry, with no unapproved substitution;
   - all checks pass and top-level evidence includes passing test and deployment records;
   - no open required PR, unresolved blocker, or unexecuted acceptance criterion remains.
8. `migrated` covers only the approved plan's declared scope. New environments, peers, or cryptographic usages require an updated plan or separate finding, not an implicit expansion of this claim. Preserve previous verification events when adding scope. Continue authorized periodic discovery for reintroduced classical/draft algorithms, new dependencies/peers, changing standards, and module-certificate status; reopen on evidence rather than assuming permanent completion.
9. If any executed check fails or is inconclusive, record that result and evidence and transition `implemented -> in_progress`, or `verified`/`migrated -> in_progress` for regression. Hand off for a new PR; never rewrite failed history. If material redesign is needed, continue `in_progress -> assessed` and re-plan with evidence.
10. Validate schema, all evidence references/hashes, check results, required PR states, deployment containment/coverage, `scope_complete`, history, and transitions. Keep verification and local tracking changes in the external run directory; never submit tracking/evidence/ledger PRs. Any required remediation correction returns to migration through a new fix-only PR. Emit a JSON report conforming to `../assets/pqc-report.schema.json`, including every finding, deferred reviews, results, revisions, evidence, residual risks, remaining environments/dependencies, and PR URLs.
