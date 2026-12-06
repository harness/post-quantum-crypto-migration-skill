# PQC Migration Audit Report — <run-###>

<!-- Required reading order: summary/readiness -> scope -> ranked work items and detailed findings -> run context/history/reconciliation/coverage/artifacts -> grouped provisional details -> continuation/review. -->

> **<verified | partial | failed | errored | cancelled>** · <finding-count> findings · <code-fixable-count> code-fixable now · <validation-count> validation items
>
> **No mitigation performed.** Use run `<run-###>` in every continuation prompt.

## Executive Summary

<Keep this to four decision-oriented bullets that a nontechnical leader can read without the appendices. Use actual counts, named owners and scope; do not repeat the later operational tables.>

- **Outcome and scope:** <run state, authorized systems/repositories and immutable revisions, inspection coverage, and finding/validation counts in plain language.>
- **Business impact:** <highest actual risk to data confidentiality, service trust, software integrity or availability; distinguish future quantum risk from current compromise.>
- **Decision and owner:** <the specific decision, eligible work item and accountable owner; name validation/vendor prerequisites and state that assessment did not perform mitigation.>
- **Confidence and coverage:** <strongest direct evidence and the material deployment/provider/client/inventory gaps that limit confidence.>

**How to use this report:** Start with the summary and readiness metrics, confirm scope and exclusions, then review work items and detailed findings in priority order. Decision makers approve only intended next steps. Asset owners use the practical actions and proof of completion. Technical reviewers use the supporting evidence and appendices. Grouped provisional validation items preserve every unresolved lead and original anchor without a duplicate final index. Provisional items are unresolved leads, not confirmed vulnerabilities.

**Words used here:** `PQC` means cryptography designed to resist known classical and quantum attacks; `classical` means currently deployed RSA/ECC or related public-key operations; `hybrid` combines classical and PQ components using an exact protocol-defined construction; `HNDL` means recorded ciphertext may be decrypted after a future CRQC; `fallback` means an older classical path remains allowed; `CBOM` is the cryptographic bill of materials. Quantum-vulnerable does **not** mean currently compromised. Hybrid key establishment does **not** prove PQ certificate authentication or remove classical fallback.

### Finding and work-item summary

| Metric | Value | Interpretation / next action |
| --- | --- | --- |
| Confirmed findings | <count and lifecycle summary> | <e.g. all proposed and deferred; no mitigation started> |
| Provisional validation items | <count> | Not confirmed findings; complete listed validation first |
| Proposed work items | <count and WI-ID range/list> | <shared remediation/validation grouping> |
| Code-fixable work items | <count> | <eligibility and prerequisite summary> |

**Cryptographic inventory:** [cbom.json](cbom.json) — <actual-total> assets (<finding-components> finding components + <additional-components> additional assets). This is the run-local CBOM location.

<If zero code-fixable items, state plainly: **No remediation is eligible yet. Complete the validation and external prerequisites below first.** Otherwise name the eligible work items and their required approval.>

### Severity counts

| Severity | Count | Human meaning |
| --- | ---: | --- |
| Critical | <n> | Exceptional PQC migration emergency requiring emergency replacement/rotation; conventional compromise/exposure without a quantum-vulnerable migration unit is excluded |
| High | <n> | Default-exposed confidentiality or broadly depended-on long-lived trust needing early action |
| Medium | <n> | Scoped, optional, fallback, supply-chain or rotating-trust migration work |
| Low | <n> | Narrower/short-lived or non-default migration work; still tracked |
| Informational | <n> | Positive hybrid/PQ or contextual observation; not a vulnerability count |
| **Total** | <n> | Every finding exactly once |

### Finding types in this run

<Compute from actual records. Use the applicable explanations in `assets/finding-type-guide.md`; do not invent a type count from asset categories.>

| Finding type | Count | What it means | First useful action |
| --- | ---: | --- | --- |
| <key establishment, classical fallback, certificate/identity signature, code/artifact signing, public-key encryption, at-rest wrapping, informational or other> | <n> | <one plain-language sentence tied to actual usage> | <validate / remediate / provider request / monitor> |

### Category counts

<Show nonzero categories in this summary table; preserve the complete category/severity matrix later.>

| Category | Count |
| --- | ---: |
| <infrastructure, identity, repository, delivery_pipeline, data, external_provider or other> | <n> |
| **Total** | <n> |

## Progress at a glance

<Use actual counts. `Completed` means attempted, not necessarily verified. Link details rather than repeating them.>

| Stage | Total inputs | Attempted / completed | Verified / passed | Partial / failed / errored / skipped | Next gap |
| --- | ---: | ---: | ---: | ---: | --- |
| Discovery categories / area lanes | <n> | <n> | <n> | <queued/running/partial/failed/errored/skipped> | <unfinished category, lane or dependency> |
| Passive recon sources | <n> | <n> | <n> | <n> | <missing source or quota> |
| Domain candidates / DNS | <n> | <n> | <n> | <n> | <unresolved names> |
| TLS baseline attempts | <n> | <n> | <n> | <n> | <failed addresses> |
| SSH negotiation attempts | <n> | <n> | <n> | <n> | <unsupported, DNS, timeout or auth-free observation gaps> |
| PQC and classical-fallback attempts | <n> | <n> | <n> | <n> | <unsupported or unattempted groups> |
| Agent record validation | <n> | <n> | <n> | <n> | <unvalidated records> |
| Subagent tasks | <n> | <n> | <n> | <queued/running/failed/timed-out/cancelled/stale> | <uncollected or exhausted assignments> |
| Artifact/schema validation | <n> | <n> | <n> | <n> | <failed or unrun checks> |

## Readiness metrics

<Report actual readiness outcomes, not purchases or capability claims. Preserve numerator, denominator, scope, observation window and evidence links. Use `unknown` for absent or zero denominators; never substitute supported-configuration or one-shot probe counts for actual-connection rates.>

| Metric | Actual result | Scope / denominator / window | Evidence and coverage limit |
| --- | --- | --- | --- |
| Owned cryptographic dependencies | <count / percentage or unknown> | <owned / total discovered units> | <inventory/ownership evidence> |
| Actual approved PQ/hybrid connections | <count / percentage or unknown> | <hybrid/PQ, classical-only and unknown / observed connections per leg and window> | <telemetry evidence; not capability probes> |
| Protected factory data, artifacts and recoverable copies | <count / percentage or unknown> | <verified datasets/artifacts/copies / required total> | <key-hierarchy and restore evidence> |
| PQ-capable required verifiers | <count / percentage or unknown> | <capable verifiers / required total> | <signer/verifier matrix> |
| Long-lived factory signing roots with a PQ upgrade path | <count / percentage or unknown> | <supported roots / long-lived total> | <signing/HSM/provider evidence> |
| Factory providers with tested versioned commitments | <count / percentage or unknown> | <qualified integrations / critical total> | <provider evidence and test date> |
| Safe CA replacement / key revocation / algorithm recovery time | <duration or unknown> | <exercise or actual incident and scope> | <operational evidence> |

## Scope decisions and exclusions

<Call out confirmed, out-of-scope and uncertain domain/organization associations. Do not hide suspicious expansions in an exclusion count.>

| Candidate / discovery path | Decision | Domain–organization rationale | Evidence | Next step |
| --- | --- | --- | --- | --- | --- |
| <hostname, ASN, org or CNAME path> | <in scope / out of scope / needs_validation> | <why it belongs or does not belong to the supplied scope> | <zone/account/deployment/repository/RDAP/BGP evidence> | <validate, exclude, or request explicit confirmation> |

### Domain endpoint status

<For authorized domain/TLS scope, build rows from current DNS, TLS and leaf-certificate observations. Include confirmed in-scope endpoints and unresolved exact-suffix candidates, including unreachable names. Classify every endpoint as `Production` or `Non-production` on the second endpoint line for prioritization. Use deployment/owner/inventory evidence first, then documented hostname/service conventions: explicit staging/dev/test/qa/uat/sandbox/demo/lab/preview names and known test applications are Non-production. If evidence remains absent, use `Production (assumed for priority)` rather than `environment unknown`, so public exposure is not silently deprioritized. Record the classification rationale below the table. Never infer TLS details from CT alone.>

#### Actionable (<actual-count>)

| Endpoint | Environment | TLS Version | Key Exchange | Leaf Certificate | Status |
| --- | --- | --- | --- | --- | --- |
| <hostname> | <Production / Production (assumed for priority) / Non-production> | <TLSv1.3 / TLSv1.2 / —> | <observed group or unknown> | <observed leaf algorithm or unavailable reason> | <verification and migration state> |

#### Verified (<actual-count>)

<Observed standardized hybrid/PQ key establishment. Verified does not mean fallback retirement, certificate migration, all-address/leg coverage or actual-client migration is complete.>

| Endpoint | Environment | TLS Version | Key Exchange | Leaf Certificate | Status |
| --- | --- | --- | --- | --- | --- |
| <hostname> | <environment> | <protocol> | <hybrid/PQ group> | <leaf algorithm> | verified<br>Quantum-Safe Transit |

#### Needs Validation (<actual-count>)

<NXDOMAIN, NODATA, timeout, failed handshake, unobserved cryptography and ownership/authorization-pending candidates.>

| Endpoint | Environment | TLS Version | Key Exchange | Leaf Certificate | Status |
| --- | --- | --- | --- | --- | --- |
| <hostname> | <environment> | — | unknown | <NXDOMAIN/NODATA/error/pending reason> | Unreachable / Not probed |

<Reconcile all three counts to the complete domain inventory; do not duplicate a row across categories.>

<Use `verified<br>Quantum-Safe Transit` only for a successful observation of an exact standardized PQ/hybrid key-establishment group. This label covers that negotiated key establishment only, not certificate authentication, other addresses/legs or classical fallback. For a verified classical endpoint with an actionable finding, start with its actual `analysis.priority`: preserve it for Production; for Non-production, display P2 when the base is P1 and otherwise preserve the base, unless production data or production-impacting trust requires the higher priority. This is an endpoint-specific prioritization overlay, not a severity change; shared findings/work items retain their highest required priority. Use `verified<br>Actionable (<actual or adjusted P1/P2>)` and document the base and overlay below the table. For NXDOMAIN, preserve the candidate as `— | unknown | no such host (stale CT record) | Unreachable`; for other failures state the actual sanitized reason. Unconfirmed third-party or ownership-unresolved candidates remain `Not probed`, never `Unreachable` or `verified`. Link the underlying TLS/certificate evidence below the table.>

## Priority work items

<Group findings by work item and order by the selected ranking. Use an action card rather than a wide table. Show every work item, but keep each card short and action-oriented.>

### 1. <WI-ID> — <remediation or validation outcome>

- **What is happening:** <one plain-language sentence naming the asset, cryptographic job and observed problem>
- **Why it matters:** <one sentence distinguishing future confidentiality loss from future forgery and giving actual exposure/lifetime>
- **Do this next:** <specific safe next step and responsible role; label `Validate`, `Vendor request` or `Remediate`>
- **Waiting on:** <exact validation, peer/verifier, human key action, vendor support, dependency or “Nothing”>
- **Evidence:** <runtime-verified / observed counts, key facts and artifact link; no invented precision>
- **Done when:** <observable protocol/verifier/test/deployment/telemetry and rollback outcome, not merely code merged>

**Evidence:** <actual-finding-count and lifecycle/severity summary>; [grouped finding details](#detail-wi-id); <shared assessment-artifact link>.

<Do not repeat the per-finding evidence table in this card. Every linked finding appears in the grouped Detailed findings section with its original anchor, reference ID, endpoint, status and evidence. Use the actual finding type: key establishment/fallback is not certificate authentication.>

**Validation:** <actual-provisional-count> provisional records; see [Provisional validation items](#provisional-validation-items) for their grouped detail entries.

<Include this line only when the count is nonzero. Do not repeat a candidate table in the work-item card. Every unresolved concrete candidate appears once in Provisional validation items; no separate final validation queue is needed. The grouped detail holds its disposition, missing evidence, address results and next action. Multiple raw addresses/attempts per endpoint remain visible in that detail and the raw-to-normalized reconciliation. Third-party CNAME skips remain labelled excluded/out of scope, not unresolved in-scope targets. Omit empty finding tables and zero-candidate sections.>

<Repeat for each work item. Put code-fixable work first when ranking ties. For a validation-only work item, label the next action `Validate`; for vendor work, label it `Vendor request`; for eligible code work, label it `Remediate`.>

## Detailed findings

<Group by work item and migration target/approach. Shared migration guidance appears once per group; every finding retains its original anchor, reference ID, endpoint, status and evidence.>

<a id="detail-wi-id"></a>

### <WI-ID> — <shared migration outcome>

**Group scope:** <finding count, severity, disposition and shared target>.

**What this means:** <shared cryptographic job and observed problem, with asset-specific exceptions retained in rows.>

**Why it matters:** <shared future confidentiality/forgery consequence and priority rationale.>

**What to do now:** <shared actions and prerequisites; do not repeat them per finding.>

**Done when:** <shared measurable negotiation/verifier/telemetry/rollback outcome.>

**Rollback / compatibility:** <shared peers, readers, limits, retained data and rollback requirements.>

**Group validation:** <schema, evidence-hash and discovery-link checks actually run. Full lifetimes and replacement metadata remain linked to `cbom.json`.>

| Finding ID / Reference ID | Endpoint and usage | Algorithm / protocol | Status / confidence | Evidence |
| --- | --- | --- | --- | --- | --- |
<a id="finding-pqc-id"></a>
| [PQC-ID](#finding-pqc-id)<br>`<reference_id>` | <actual display_name> | <algorithm / protocol> | <status / confidence> | <actual artifact links and evidence IDs> |

<For every blocked system, include its specific mitigation plan: owner, blocker, interim safeguards, prerequisites, observable unblock conditions and review date. A generic deferred label is insufficient.>

<Repeat each proposed finding exactly once in the compact rows. Do not omit deferred, regressed, unsupported or informational findings, and do not filter by confidence, priority or remediation eligibility. Include separate classical-fallback/key-establishment and RSA/ECDSA authentication units where observed; a hybrid success is not proof of complete migration. Grouping under work items never removes linked findings from this section.>

## Run context

| Field | Details |
| --- | --- |
| Run ID / report | `<run-###>` · `runs/<run-###>/REPORT.md` |
| Source / acquisition | <path or URL; laptop/worker; local/connector/SCM/public; revision and dirty-state limits> |
| Access provided | <read/probe/write permissions actually available; never credentials> |
| State of run | <state and concise rationale> |
| Prior run data used | <related run IDs, scope intersection and exact reuse, or “None”; never list unrelated runs as used> |
| Generated / mode / interaction | <UTC timestamp> · assessment-only · guided / uninterrupted / non_interactive |
| Threat profile / ranking | <actual values> |
| Errors / retries / failover | <classes, attempts and retry exhaustion; Retry-After/deferrals and source failover, or “None”> |
| Subagent coordination | <worker pool, task/result counts, replacement attempts, outstanding agents/leases and sequential fallback, or “None”> |

### Observations

Every artifact reference must be a Markdown link relative to the document containing it. Include the complete nested path and never use a bare filename such as `dns-results.json` when the actual target is `evidence/infrastructure/dns-results.json`. Verify every local link exists before completing the report.

| Observation | State | Count | Artifact |
| --- | --- | ---: | --- |
| <type> | <verified/partial/failed/errored/skipped> | <n> | [<artifact-name>](<relative/path/from/REPORT.md>) |

### Assumptions

<List every material assumption as a short bullet, or “None.” Never present assumptions as observations.>

## Changes from prior run

<If no related prior run was used, say “No prior run used.” Otherwise compare only the overlapping scope from the actual related previous run without hiding regressions or importing unrelated findings.>

| Change | Finding / work item / scope item | Previous | Current | Evidence |
| --- | --- | --- | --- | --- | --- |
| <new / resolved / reopened / severity changed / evidence refreshed / scope changed> | <ID or domain> | <prior state or —> | <current state> | <artifact link> |

## Reconciliation

<Explain aggregation and deduplication so raw file/attempt counts are not mistaken for missing or duplicate data.>

| Raw input | Normalized result | Count / percentage | Reconciliation note |
| --- | --- | --- | --- |
| <CT rows, raw probe files, address attempts, scanner matches, worker outputs> | <unique domains, endpoints, discovery records, findings, merged work items> | <actual counts> | <multiple addresses per endpoint, duplicate sources, excluded wildcards, retries or —> |

## Severity and category totals

<The decision summary shows nonzero categories for readability. This complete matrix preserves all counts.>

| Category | Critical | High | Medium | Low | Informational | Total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Infrastructure | <n> | <n> | <n> | <n> | <n> | <n> |
| Identity | <n> | <n> | <n> | <n> | <n> | <n> |
| Repository | <n> | <n> | <n> | <n> | <n> | <n> |
| Delivery pipeline | <n> | <n> | <n> | <n> | <n> | <n> |
| Data | <n> | <n> | <n> | <n> | <n> | <n> |
| External provider | <n> | <n> | <n> | <n> | <n> | <n> |
| Other | <n> | <n> | <n> | <n> | <n> | <n> |
| **Total** | <n> | <n> | <n> | <n> | <n> | <n> |

## Coverage and validation

<List completed sources, probes and validators; failed/partial observations; skipped directories/files; scan budgets; unknowns and blind spots. Link redacted evidence. State what was not run.>

## Audit artifacts

| Artifact | Document-relative path | Records / size | SHA-256 | Validation |
| --- | --- | ---: | --- | --- |
| Human report | [REPORT.md](REPORT.md) | self | [artifact-manifest.json](artifact-manifest.json) | External hash and link checks |
| JSON report | [report.json](report.json) | <findings / bytes> | <hash> | <report reconciliation result> |
| CBOM | [cbom.json](cbom.json) | <components / bytes> | <hash> | <CycloneDX, complete finding coverage and additional-inventory reconciliation> |
| Run metadata | [run-metadata.json](run-metadata.json) | <bytes> | <hash> | <metadata schema result> |
| <discovery/TLS/scanner/shard artifact> | <document-relative link> | <records / bytes> | <hash> | <schema and cross-link result> |

<Include every other required artifact and its actual hash/validation status. Keep only required artifacts inline and link the complete external manifest instead of embedding a second full manifest. Mark missing or failed artifacts explicitly rather than omitting them. Do not stat or hash `REPORT.md` while constructing it: its size and SHA-256 belong only in the external manifest, avoiding both a missing-file read and an impossible self-hash.>

<Finalize in this order: write the complete `REPORT.md`; generate `artifact-manifest.json` from the on-disk report and current artifacts, excluding the manifest itself and acquired source checkouts; validate every report link and anchor and write `validation/report-links.json`; regenerate the manifest so it includes the final link-check result. Verify the regenerated manifest without writing another indexed artifact. If any indexed artifact later changes, rerun its checks and refresh its index/manifest entry. Never modify final run metadata merely to stabilize a hash.>

<a id="provisional-validation-items"></a>

## Provisional validation items

<Group provisional records by missing evidence, next action, owner and work item. Explain each shared reason once; every tracking ID retains its original anchor and source locations.>

### Validation group <n>: <shared missing-evidence reason>

- **Records:** <count>
- **Why this is not a confirmed finding yet:** <shared plain-language reason>
- **Next validation action and owner:** <actual action and known owner>
- **Work item:** <WI-ID or unassigned>

| Tracking ID | Candidate / source locations | Status / agent | Provisional band |
| --- | --- | --- | --- |
<a id="validation-tracking-id"></a>
| [<tracking_id>](#validation-tracking-id) | <name and actual starting points> | <status / agent_id> | <Would be band, or not established> |

<Repeat for every needs_validation or unresolved discovery record. These are not confirmed findings. Do not repeat generic Unknowns, validation, next-action and owner text in every row; preserve those facts once per group and unique source/status facts per row.>

## How to continue

No remediation, branch/PR creation, local tracking persistence, merge, deployment, production key action or shared-infrastructure change was performed by this assessment only.

### 1. Revalidate or investigate further

Use a new assessment only that references this report. The skill will create a new run ID and record `<run-###>` in `prior_runs` rather than overwriting this run:

```text
Mode: assessment-only. Source run: <run-###>. Revalidate the unresolved items and investigate the listed coverage gaps. Reuse eligible prior evidence and proposed/work-item IDs only where the source and current scopes overlap, reconfirm historical runtime observations, and produce an updated REPORT.md.
```

### 2. Approve mitigation for selected findings

After reviewing the findings and prerequisites, submit a **new prompt** explicitly selecting standard mode and only the intended authorization:

```text
Mode: standard. Source run: <run-###>. Findings: <all eligible IDs or named PQC IDs>. Implement the approved remediation on non-default branches and submit reviewed PRs whose diffs contain only the changes required for mitigation and nothing else. Additional authorized writes: branch and PR. Do not merge or deploy.
```

The source-run reference selects the evidence and work items; it does not grant write authorization. Selecting or requesting this handoff does not itself start mitigation. Merge, deployment, production key rotation/rollback and shared-infrastructure changes require separate explicit authorization.

### 3. Stop for now

No continuation prompt is required. Keep `runs/<run-###>/REPORT.md` and the rest of that run directory for future reference and reuse.

## Review decision

```text
What would you like to do next with run <run-###>?

❯ 1. Finish with the audit artifacts (Recommended)
   Leave all <actual-total> work items proposed but unstarted.
  2. Remediate all eligible items (<actual-count>)
   <If zero: No items currently qualify; validation, human key actions, or vendor support must come first. Otherwise: Request a standard-mode handoff for every eligible item.>
  3. Type something.
   Name WI-### or PQC-IDs to select a subset, request prerequisite validation first, or ask about the report.
```

A menu choice alone does not authorize or start mitigation. Use the explicit standard-mode prompt above for any approved work.
