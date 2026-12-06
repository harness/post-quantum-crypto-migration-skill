# Errors, retries and subagent recovery

Apply this playbook to every phase, connector, helper, probe, artifact write, PR operation and subagent. It supplements the phase-specific rules; it never relaxes scope, authorization, evidence gates or lifecycle transitions. An error is not a negative cryptographic observation, an empty result is not an error, and a retry is not fresh verification.

## Record every attempt

Give each logical operation a stable `operation_id` derived from its run, target and immutable input revision. For each attempt, record the operation ID, safe target identifier, attempt number, actor/agent ID, UTC start/end, outcome and error class. Preserve provider status codes, retry delays, checkpoint/cursor, sanitized error summary and resulting evidence IDs when available. Never record credentials, request Authorization headers, private payloads or untrusted response bodies. Apply `../assets/secret-handling.md` to attempt logs, retries, temporary files, checkpoints and error output: sanitize before writing and represent secret values only with `[REDACTED]` or an approved reference. Link detailed attempt output from the discovery record, shard event reason or validation artifact; do not replace prior failures with the final success.

Use one of these dispositions:

| Class | Examples | Action |
| --- | --- | --- |
| `invalid_input` | Invalid arguments, malformed local JSON, unknown option, unsafe path | Correct the input; do not retry the unchanged operation. |
| `unauthorized` | Missing mode/write approval, unconfirmed scope, forbidden active technique | Stop that operation and record `blocked` or `excluded` as applicable. Never retry to bypass a gate. |
| `access` | Missing credential, HTTP 401/403, repository permission denied | Do not retry with the same access. Continue independent sources and state the exact required access. |
| `not_found` | HTTP 404/410, deleted branch/repository | Reconcile identity and current provider state. Do not treat absence as success or blindly retry. |
| `conflict` | HTTP 409/412, CAS/lease loss, branch or PR already exists | Re-read and reconcile by stable identity. Resume only from the newer revision; never overwrite the winner. |
| `rate_limited` | HTTP 429, provider quota or concurrency limit | Honor `Retry-After`, reduce concurrency and retry within the budget. A hard quota is `blocked`/`partial`, not a tight retry loop. |
| `transient` | Connection reset/refused, temporary DNS failure, timeout, HTTP 408/500/502/503/504 | Retry only within the applicable budget, then fail over or record `errored`/`partial`. |
| `protocol` | Truncated provider response, malformed success payload, incomplete pagination | Preserve the response hash/cursor, retry at most once when corruption could be transient, then use another source or mark a coverage gap. Never parse partial data as complete. |
| `deterministic` | Schema mismatch, failing test/build, bad certificate/hostname, unsupported transport, NXDOMAIN/NODATA | Diagnose or record the result; an unchanged automatic retry cannot make it pass. A run after a code/input/environment fix is a new attempt with new evidence. |
| `resource` | Disk full, response/file/memory limit, process or host capacity exhausted | Stop growth, preserve checkpoints, reduce shard/batch size or free authorized capacity. Do not repeatedly allocate the same resource. |
| `worker` | Subagent launch failure, crash, timeout, stale lease, missing/malformed result | Use the subagent recovery procedure below. Never convert a missing worker result into lead-verified evidence. |
| `cancelled` | User/host cancellation, shutdown or superseding run | Stop launching work, stop retries, preserve persisted external state and release owned leases. Do not start replacement work. |

Authentication failure, authorization denial and scope uncertainty are different classes: do not describe them as network failures. TLS certificate verification and handshake failures are observations/coverage gaps, not automatically PQC findings. A successful HTTP response still requires schema, pagination and provenance checks before it counts as successful discovery.

## Bounded retry policy

Unless a provider or phase gives a stricter limit, use **at most three retries after the initial attempt** for transient network/API failures. Use full jitter in `[0, min(30 seconds, 1 second * 2^retry_number)]`, where the first retry has `retry_number = 0`; apply a separate overall operation deadline supported by the host. Honor a valid `Retry-After` in preference to computed backoff. If it exceeds the remaining deadline or authorized wait, stop sleeping, preserve the retry time/cursor and schedule or report the later action. Do not use backoff to evade a provider quota.

1. Before attempting an operation, check mode, scope, authorization, cancellation and available capacity. A denied or cancelled operation has zero attempts.
2. On failure, classify the actual cause. Retry only `transient`, `rate_limited` and the single permitted transient-looking `protocol` failure. Reconciliation after `conflict` is a new revisioned attempt, not a blind replay.
3. Keep retries sequential for one operation. Use bounded concurrency across independent operations and lower it after rate limiting, repeated timeouts or resource pressure. Never create one sleeper/process/agent per waiting record.
4. Retry the same immutable input and stable idempotency identity. Cache successful immutable reads. Do not repeat successful pages, probes or records; resume from the last persisted cursor/checkpoint.
5. After the budget is exhausted, try an already authorized independent source where the phase permits failover. Record both the failed source and failover coverage; a different source is not a retry of the failed evidence and may have a different coverage window.
6. Never retry merely to obtain a desired answer. Do not retry unchanged invalid input, denied access, deterministic validation/test failures, unsupported protocols, negative DNS answers, certificate errors, resource exhaustion or cancellation.

DNS `SERVFAIL` and resolver timeout are transient; `NXDOMAIN` and confirmed `NODATA` are current negative observations subject to normal later reconciliation. HTTP 400/401/403/404/410/422 and other unlisted 4xx responses are not transient. HTTP 501/505 are unsupported, not transient. TLS alerts, unsupported cipher/group offers and certificate/hostname failures require diagnosis rather than replay. Connection/timeout errors during local commands follow the same rule, while a nonzero deterministic command result is preserved and diagnosed.

### Side effects and unknown outcomes

All allowlisted Harness POST operations are read-only queries, but HTTP method alone does not prove idempotency. Before retrying a branch, commit, PR, comment, Slack, ticket, deployment or other externally visible operation, determine whether the first attempt completed using its idempotency key and current provider state. If it completed, reconcile and return that result instead of creating another. If the outcome is unknowable, stop with an ambiguous-outcome blocker rather than risking a duplicate or repeated side effect. Merge, deployment, key rotation/rollback and shared-infrastructure actions remain separately authorized and are never automatically retried.

For local artifacts, use a same-filesystem temporary file, flush/close it, validate it and atomically rename it under the appropriate lock. Never overwrite the only copy of prior evidence. A write that failed before persistence completed may be repeated with the same identity; a write with unknown persistence state must first be inspected and hash-reconciled. Append-only event partial tails follow `scaling.md`; never truncate them to make validation pass.

### TOCTOU and stable-snapshot fences

Time-of-check/time-of-use races cannot be eliminated by prose or one upfront check. Detect them and prevent stale output from being persisted:

- **Source:** pin the immutable repository revision at dispatch and verify it again at worker start and result acceptance. Hash directly read files/artifacts where practical. If source, generated output or dependency resolution changes, invalidate affected tasks and requeue them against the new revision; never combine evidence from revisions without explicit correlation. Do not overwrite uncommitted user changes or treat a dirty worktree as the pinned commit.
- **Artifacts:** serialize same-path writes and validate the exact staged/persisted bytes, not an earlier pathname-only snapshot. For final run validation, quiesce required writers or capture record/manifest/event boundaries, validate that snapshot, then re-read their revisions. If anything changed, discard the validation verdict and repeat on the newer snapshot. A continuously changing run cannot receive a clean final `verified` state.
- **DNS/network:** repeat ownership/scope and resolved-address authorization immediately before each connection; record the actual address and observation time used. A prior DNS answer or authorized address does not authorize a changed answer. Reconcile DNS changes and never reuse an old probe as current evidence.
- **Read/modify/write:** use provider ETag/revision/CAS or an owned lock where supported. Re-read after conflict and apply changes to the newer state; never overwrite because an earlier read appeared unchanged. Preserve idempotency identity across the retry.
- **Workers:** treat agent ID, task attempt, record revision and lease attempt as fencing tokens. Reject late writes/results after lease loss even when the process still appears alive.
- **Branches/worktrees:** verify expected base/head and owned-worktree state immediately before commit/push. Reconcile unexpected commits or user edits instead of resetting or overwriting them.

These checks prove whether a specific validated/merged revision matched its evidence at the recorded observation time. They do not claim the external state will never change afterward; subsequent changes require fresh reconciliation.

### Terminal handling and reporting

Isolate failures to the smallest target and continue independent work. Fail fast only for global scope/authorization defects, cancellation, corrupt shared coordination state, or a resource condition that makes further work unsafe. On interruption, finalize every available required artifact with the true run state:

- `verified`: required outputs and validations passed with no material unexplained coverage or in-flight work.
- `partial`: useful work completed but targets/sources were skipped, capped, inaccessible or incomplete.
- `failed`: required artifact/schema/reconciliation checks failed.
- `errored`: execution or exhausted transient/access errors prevented completion.
- `cancelled`: the user/host stopped the run or it was superseded.

A failed subtask does not automatically set the whole run to `errored`; reconcile its actual coverage effect. Never report an unreachable source as an empty inventory or a failed check as passing. Include attempts remaining, retry exhaustion, failover, unresolved worker assignments and exact next actions in limitations, validation output and `REPORT.md`. Preserve a resumable checkpoint even when no reportable finding was produced.

## Subagent lifecycle

The lead owns authorization, scope, scheduling, external local tracking writes, evidence acceptance and the final report. Workers receive only their assigned scope and authorization. Prefer background agents for independent tasks so the lead can schedule and monitor other work; foreground execution is appropriate only when the next scheduling decision depends on that result. Do not end the engagement while owned agents are still running or their results are uncollected.

### 1. Plan and dispatch

1. Create a task manifest in run validation artifacts containing `run_id`, `task_id`, stable `operation_id`, discovery `area_category` and `area_lane`, dependency task IDs, assigned tracking IDs/shards, source revision, mode, scope, allowed writes, output paths, worker `agent_id`, attempt, lease, deadline, state, terminal_state, `host_state`, `host_checked_at`, notification_received_at, collected_at, accepted_at and result/checkpoint references. Schedule independent areas together under one global pool; when a checkpoint produces a new confirmed root or asset, enqueue its dependent task immediately rather than restarting or waiting for unrelated areas. Existing discovery records and shard events remain authoritative for record lifecycle; this manifest coordinates execution rather than replacing them.
2. Partition by disjoint repository, shard, tracking-ID range, endpoint set or finding. Set a finite worker pool and per-provider/repository limits before launch. Reserve output ownership and idempotency keys before starting the worker.
3. Prompt every worker with the exact mode/scope, immutable checkout/revision, applicable playbooks, `../assets/secret-handling.md`, input tracking IDs/revisions, permitted tools/writes, output schema/path, required commands/checks, deadline/checkpoint expectations, prohibited actions and the structured return contract. Include the domain **Core discipline** blocks required by `SKILL.md`.
4. Transition assigned records using CAS and append the assignment event with the real host agent ID. Launch only after the assignment is durable. If launch fails before an agent exists, release/reclaim the assignment and retry launch once within the worker budget; if subagent capability is unavailable, use the disclosed sequential-lead fallback instead.

### 2. Monitor and steer

- Track `queued`, `running`, `succeeded`, `failed`, `timed_out`, `cancelled` and `stale` task states independently of discovery evidence states. Heartbeat and checkpoint long-running workers. A process returning or an agent notification arriving does not itself prove task success.
- Prefer completion notifications. When waiting is necessary, use a bounded host wait and then inspect persisted checkpoints; never poll in an unbounded tight loop. Continue unrelated ready tasks while waiting.
- Use the host's steering mechanism only on a running agent to correct scope, provide missing inputs, request checkpoints or stop obsolete work. Steering cannot grant new authorization. If an agent cannot accept steering or has exited, do not pretend the instruction was delivered.
- On user/host cancellation, stop dispatch and retries, cancel/steer owned running agents where supported, and wait for acknowledgement or mark their leases for recovery. Preserve completed outputs. Do not cancel unrelated agents or delete user changes.
- Resume an existing agent only when the host supports it, its task identity and source revision still match, and preserved context is useful. Otherwise start a fresh bounded attempt with the full prompt. Never create a resume/redirect loop.

### 3. Validate and collect results

Require every worker to return a structured envelope with `task_id`, discovery `area_category` and `area_lane`, `agent_id`, `attempt`, `status`, completed and remaining tracking IDs, source revision, output/checkpoint references, newly discovered domain/asset candidate IDs, proposed records/findings, evidence IDs, commands/checks and actual exit outcomes, errors/coverage gaps and next actions. The lead then:

1. Matches task/agent/attempt/lease and input revision against the manifest. Reject or quarantine unknown, duplicate, stale-lease and stale-revision results; late output can be evidence only after explicit reconciliation, never a CAS overwrite.
2. Verifies that output files exist, stay in the assigned scope, parse and validate, contain every claimed tracking ID exactly once, and have evidence references/hashes. Check that claimed commands/tests actually appear in worker evidence with their real outcomes.
3. Reconciles remaining IDs and coverage. A success envelope with missing assigned IDs is incomplete. A malformed or missing envelope is a `worker` error even if the agent produced prose claiming success.
4. Rejects duplicate tracking IDs across accepted area logs/shards rather than allowing last-writer-wins. Moves validated worker staging into authoritative run paths and verifies final hashes before reconciliation. Applies the threat profile once after aggregation, allocates/reuses global work-item IDs, serializes shared external local tracking writes, regenerates CBOM/report outputs and runs final cross-shard validation. Do not mark a record verified from an unvalidated worker claim.

### 4. Recover failures and timeouts

- For launch/infrastructure failure, crash, lost agent or malformed worker transport, allow **one replacement subagent attempt** after reclaiming an expired/released lease and reconciling checkpoints. Reuse the same task/operation IDs, increment the attempt and preserve the previous actor/error. Do not blindly repeat expensive probes; resume remaining IDs.
- For a worker timeout, first inspect its checkpoint and actual host state. Stop it or let its lease expire before reassignment; never run two writers for the same scope. A timeout with valid partial output remains partial and only remaining work is reassigned.
- For deterministic bad worker output, steer the running agent once to correct the contract when safe, or assign one fresh worker with the validation error and original evidence. Do not keep regenerating output until it happens to validate.
- Missing access, scope denial, unresolved evidence, negative probes and ordinary failing repository tests are task results, not agent-infrastructure failures. Do not spend the replacement-agent budget on them; route them through the applicable discovery/migration state.
- After the replacement budget is exhausted, mark affected records `errored`, `partially_verified`, `blocked`, `failed` or `unverified` according to evidence, retain open questions/next actions and continue unrelated shards. Do not silently substitute lead validation while subagent capability is otherwise available. The sequential-lead fallback is only for unavailable subagent capability and must be disclosed.
- Reject writes from an agent whose lease was lost. Reconcile already completed external side effects before any reassignment. Never roll back or delete another actor's valid work merely because its result arrived late.

Before completion, enumerate all owned agents and tasks, collect or reconcile every result, stop fallback polling when no owned work remains and release all leases. Any uncollected, running, stale or exhausted required assignment prevents a clean `verified` run and must be visible in the report.

### Terminal quiescence and late notifications

The assessment statement is a terminal action, not a signal to start or continue work. Before sending it:

1. Mark the run `closing` in coordination state (not the public run-metadata state enum) and stop all new claims, launches, retries, failover, scheduled polls and dependent dispatches. Existing workers must finish or be cancelled/reclaimed according to their current state; do not silently abandon them.
2. Enumerate the host's complete owned task/agent registry, not only the lead's remembered IDs. For every background agent, call the host's result/wait API (for Auggie, `get-subagent-result(..., wait: true)`) and require an actual terminal host state; a result file, task state or prose success does not prove the agent exited. Record the real `agent_id`, `host_state`, `host_checked_at`, `terminal_state`, `notification_received_at`, `collected_at` and `accepted_at` for each task attempt. Consume every completion notification through the host-supported result/notification mechanism before continuing.
3. Accept results only after host-confirmed completion and only for the current run ID, task ID, attempt and lease generation. A completion from an earlier attempt is historical evidence, not a new task to launch. Preserve duplicate/late results without rerunning probes or rewriting accepted state.
4. Perform a bounded quiescence check: after the last expected notification, verify again through the host API and task registry that no owned task is queued/running, no notification is unconsumed, no lease is active and no result is awaiting acceptance. If notification delivery cannot be drained deterministically, use foreground execution for remaining required work and preserve the host limitation rather than finalizing around outstanding background work. If the host cannot provide this guarantee, mark the run `partial` and disclose the limitation rather than claiming complete collection.
5. Run `node ../scripts/validate-quiescence.cjs <run-dir>` **before generating any final `REPORT.md`, `report.json`, CBOM or artifact manifest**, and use its zero-exit status as a required gate. A failure blocks final report generation; provisional drafts belong only under `work-products/`. After final validation and artifact hashing, launch no new work. If another notification arrives before the terminal response, collect/reconcile it, rerun quiescence and every affected validation/artifact hash. Only then send `assets/final-response.md`. Do not send an assessment statement while any owned agent is still running or any completion notification is pending.

If a completion notification arrives after the response following a verified quiescence barrier, do not launch work, rerun the run, send another assessment statement or claim that an outstanding agent exists. Reconcile it against the task registry and respond only with the already-accepted attempt/result when a response is required. If it was not accepted, preserve it as a late-result coverage gap and use a new explicitly requested run; never silently add it to a finalized report. Never use this late-notification rule to excuse a report generated before the required barrier or to dismiss a result whose acceptance was not actually recorded. This prevents duplicate work and misleading `no outstanding agents` claims.
