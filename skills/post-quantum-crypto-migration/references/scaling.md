# Distributed and high-volume discovery

Use this playbook when discovery may exceed comfortable single-file processing or when multiple agents validate records concurrently. It preserves the same evidence and finding gates; scale never relaxes them. Apply [the shared resilience playbook](resilience.md) for error classification, retry budgets, cancellation, subagent result envelopes and replacement attempts in addition to the shard recovery rules below.

## Partition and storage layout

Partition by stable `tracking_id`, not by arrival order. Derive `shard_id` from the first eight lowercase hex characters of SHA-256(`tracking_id`) unless organizational infrastructure specifies another deterministic mapping. Keep the mapping and shard count stable for a run. Use enough shards for bounded files and available workers. Every record receives its own subagent validation assignment by default, but subagents are bounded concurrently and may be reused sequentially across records; never launch an unbounded agent per record. Within each shard, write discovery records sorted by `tracking_id` so streaming validation can detect duplicates without an in-memory index.

```text
<run-dir>/
├── workflow-manifest.json
├── discovery/
│   └── shard-<id>/records.jsonl
├── events/
│   └── shard-<id>/transitions.jsonl
├── observations/<asset-category>/
├── evidence/<asset-category>/
├── work-products/<task-id>/       # Unaccepted external worker staging; not authoritative or PR content
├── reports/
│   └── shard-<id>/REPORT.md
└── validation/
```

Use `workflow-manifest.json` conforming to `../assets/pqc-workflow-manifest.schema.json` for record/shard counts, per-shard revisions, state and checkpoints. Do not place a million records in one `discovery-log.json` or one report. Existing small-run JSON contracts remain valid; this layout is the high-volume equivalent.

## Area-level fan-out

Run independent software-factory discovery areas concurrently instead of waiting for one factory-wide phase to finish. Schedule by six primary-ownership categories: **Source and dependencies** (application code, supply chain); **Build and delivery** (delivery pipelines); **Runtime and connectivity** (runtime infrastructure, network/communications); **Identity and artifact trust** (identity/trust); **Data and artifact protection** (data/archival); and **Provider integrations** (factory providers). Domain/TLS is a cross-cutting runtime/connectivity lane using `tls-discovery.md`. Create a lane for each applicable guide rather than one monolithic worker per category, so an unavailable vendor or platform cannot block its peers. A lane may start as soon as its immutable inputs and authorization are ready; domain/TLS does not wait for repository, infrastructure or other area scans to finish.

Use this scheduling contract:

1. **Snapshot and register:** the lead first pins source revisions and creates shared registries for normalized domain roots, endpoint/transport keys, tracking IDs, artifact ownership and provider limits. Deduplicate crypto-mention paths into bounded source-reading batches; workers read only assigned matched files and directly referenced supporting context, never the whole repository. All lanes read the same verified checkout and immutable scan results rather than cloning or rescanning independently.
2. **Fill available slots:** dispatch all eligible area lanes as background tasks, then fill freed slots with nested repository, root-domain or tracking-ID shards. Area concurrency multiplied by nested concurrency must never exceed the single host-wide worker pool or per-provider/repository limits. A small scope may use one worker per available area; a large scope uses bounded batches rather than one agent per asset.
3. **Stream cross-area candidates:** application, infrastructure, identity, supply-chain and other workers return newly discovered hostnames and certificate/service references in their checkpoints. The lead normalizes and deduplicates them immediately, records source provenance and assigns one owner per confirmed root. New roots join the domain/TLS work queue without restarting an already completed area. No area may independently probe a root or endpoint already claimed by another task.
4. **Preserve gates at boundaries:** ownership/scope confirmation remains a barrier before DNS/TLS probing. Analysis of a verified record may establish its evidence-backed base band and recommendation while unrelated areas continue, but final threat-profile adjustment, cross-area work-item IDs/grouping, ranking and the `assessed`/`deferred` transition wait for all required lanes and dependent records to be collected and reconciled. Canonical writes, CBOM/report generation and completion follow that final aggregation; never let an early worker assign final global ranking or duplicate work-item IDs. Before final report generation, run `node ../scripts/validate-quiescence.cjs <run-dir>` and reject any active work, pending notification, active lease or unaccepted result.
5. **Isolate lane failures:** retry or replace workers using `resilience.md`, checkpoint completed portions and continue unrelated lanes. A blocked provider or failed area affects its own coverage and dependents; it must not be reported as an empty area or prevent collection of other area results.

Use stable keys for cross-area deduplication: normalized root for domain inventory, normalized hostname/port/transport for probes, `tracking_id` for discovery records, and asset plus cryptographic usage/migration unit for findings. When areas overlap—for example infrastructure and identity both observing a certificate or KMS key—the lead assigns one primary record owner and shares the evidence reference with the other lane. Cross-links do not create duplicate findings or transfers of lease ownership.

Give each lane disjoint staging under `work-products/<task-id>/observations/` and `work-products/<task-id>/evidence/`; staging is never authoritative input to finding/report reconciliation. Workers return proposed final run-relative paths, and the lead validates then moves/merges accepted outputs serially into `observations/<asset-category>/` and `evidence/<asset-category>/`, verifying those final paths/hashes before use. Preflight every source as an existing file and create every destination parent with recursive mkdir before copying. Copy to a temporary file in the destination directory, verify its hash against the validated staging source, then atomically rename it; never overwrite accepted evidence. Use a complete idempotent registration script rather than partial inline fragments, and do not save task/workflow manifests or claim registration until every required artifact is durable. On failure, leave manifests unchanged and retry only missing/unaccepted artifacts after diagnosing the error. Preserve failed staging as gap evidence without mixing it into authoritative records. Shared registries, endpoint inventories, manifests, external local tracking findings, CBOM and reports are lead-written or CAS/lock protected. Worker completion means its result envelope and all assigned IDs are accepted, not merely that its area scan command exited.

## Lifecycle and compare-and-swap transitions

Every record retains `tracking_id`, `status`, `prior_status`, `agent_id`, `revision`, `updated_at`, `validation`, and an optional `lease`. Every transition also appends a JSONL event conforming to `../assets/pqc-work-event.schema.json`.

1. **Plan:** insert a missing record once with `status: planned`, `agent_id: null`, `prior_status: none`, `revision: 1`, and a validation need. Reencountering the same tracking ID is idempotent reconciliation, not a new record.
2. **Claim:** a bounded worker compares the current revision before updating it. On success, increment revision, set `in_progress`, real `agent_id`, `prior_status`, heartbeat and lease expiry, and append an event with the next per-shard sequence. A failed compare-and-swap means another worker owns the revision; stop or re-read rather than overwriting it.
3. **Heartbeat:** renew `lease.heartbeat_at` and `lease.expires_at` while work progresses. Long tasks produce partial evidence and checkpoints instead of depending on one process lifetime.
4. **Validate:** apply the assigned domain skill, write redacted evidence, then append the validation result and revision. Only a verified record with successful agent/skill validation can promote to a finding.
5. **Promote idempotently:** use `discovery_tracking_id` plus the verified record revision as the promotion key. Reconcile an already-created finding before writing again, so retries cannot duplicate findings. Preserve evidence and append finding history through the existing controls.
6. **Checkpoint:** update the shard revision, status counts and manifest checkpoint after persisted transitions. The event sequence, record revision and shard revision together identify the exact observable state at any moment.

Delivery is at least once across crashes. Correctness comes from deterministic IDs, revision compare-and-swap, idempotent outputs and replay—not an unsupported claim of exactly-once execution.

## Recovery and reconciliation

- A worker crash leaves events and the last persisted record/checkpoint in the external run directory. On restart, replay the affected shard events, reconcile any event/record mismatch, then resume from the persisted revision.
- An expired lease permits a new claim. Increment `lease.attempt`, set a new agent/lease and append the reassignment event while preserving the previous actor and failure. Never allow two holders of an unexpired lease to write the same record. Reject results from a stale agent, attempt, lease or source revision; late output requires explicit evidence reconciliation and cannot overwrite the current record.
- Reconcile the manifest and each shard continuously and at run completion. `verified` requires no unexplained in-flight transitions, missing evidence, open required validation, uncollected subagent result or count mismatch; otherwise use partial/failed/errored as appropriate. On cancellation, stop new claims/retries, preserve persisted external state, release owned leases and transition unfinished records to `blocked` with a cancellation open question rather than silently leaving them owned.
- Preserve failed and superseded events. Never rewrite history to make a later run appear consistent. Event logs are append-only: use `appendFileSync`/streaming append under a per-shard write lock and determine the next sequence from the last valid event, not `events.length`. Never read/truncate/rewrite an event file during normal transitions. Inspect and quarantine a partial tail before appending, then reconcile it explicitly rather than hiding the gap.
- Avoid whole-shard `readFileSync(...).split(...)` mutation scripts for large records or events. Stream transforms to a same-filesystem temporary file, fsync and atomically rename record shards only under the shard lock; append events separately and checkpoint the manifest last.

## Bounded distributed execution

Use a bounded subagent pool per host and overall backpressure. A pooled subagent may validate many records sequentially, while each record retains its own assignment, validation result, event history and evidence. If subagents are unavailable, use the lead sequentially and disclose the fallback. Assign whole shards or disjoint tracking-ID ranges, with no overlapping output files. Workers return structured result envelopes and shard checkpoints rather than million-record payloads; the lead validates every claimed ID, artifact and check before acceptance. Apply repository/domain concurrency and provider rate limits; cache immutable fetches and observations. Use the worker timeout, steering, resume, cancellation and one-replacement policy in `resilience.md`; never end with owned agents running or uncollected. Subagents inherit the same mode, scope and authorization and never self-escalate.

The lead owns shard allocation, lease recovery, final reconciliation and shared external local tracking writes. In standard mode, implementation work still uses disjoint authorized branches/worktrees; human/code-owner merge, deployment and production/shared-infrastructure decisions remain gated; the AI never merges PRs.

## Streaming validation and reports

Validate shards incrementally without loading the run into memory:

```sh
node ../scripts/validate-workflow.cjs . --jobs 16 > validation/workflow.txt
```

Use the workflow driver for complete runs. It discovers record/event shards itself, validates with bounded in-process concurrency, emits results in deterministic path order, and validates the manifest after shard results. It avoids process-per-shard startup overhead and hand-built `xargs` argument-order errors. Use `validate-jsonl.cjs` only for an individual shard and `validate-artifacts.cjs workflow-manifest` for a manifest-only check. For a standalone finding/link reconciliation, run `node ../scripts/reconcile-findings.cjs <run-dir> [--artifact-root <dir>]`. Do not pass `--findings-dir` to the monolithic `discovery-log` validator when findings are linked across sharded logs; use the workflow driver, which supports both layouts. Never append a filename to `validate-jsonl.cjs` through `xargs -n1 node ... --schema ...`; the resulting argument order is invalid and usage output is not validation.

`validate-jsonl.cjs` checks each record against the packaged schema, sorted tracking IDs for discovery shards, contiguous event sequences per shard, JSON syntax and a bounded error budget. The manifest validator reconciles total records, status counts, shard IDs and completed-shard counts. `validate-workflow.cjs` additionally reconciles every finding to its verified discovery record and optional `discovery_revision`, using deterministic shard lookup without building a run-wide discovery index. For a small monolithic log, `reconcile-findings.cjs` provides the same cross-check without requiring a workflow manifest. These checks prove contract consistency, not the truth of an observation.

Aggregate counts and ranking with streaming reducers. Root `REPORT.md` contains run state, totals, highest-priority items, coverage gaps and links to complete per-shard detailed reports; do not hide unresolved work by truncating to a top-N display. Every finding still has its detailed record and shard report. Group report findings by work item/target and provisional records by missing evidence/action/owner, retaining every original anchor and unique evidence/source fact while writing shared guidance once. Host responses may summarize, but must disclose that detail is in the linked shard reports rather than claiming millions of records were displayed inline.
