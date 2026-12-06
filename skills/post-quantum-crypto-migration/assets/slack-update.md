# PQC Slack update template

Use Slack mrkdwn. Replace bracketed placeholders and omit only sections that are genuinely empty. Use `[none]` when an empty section prevents ambiguity. Keep the message concise and link to the host session, PR, or JSON report for detail. Post only to an explicitly approved channel with appropriate visibility. Never include secrets, private keys, sensitive payloads, exploit details, or unapproved internal hostnames/architecture.

```text
*PQC migration update — [scope]*
[UTC timestamp] • Phase: [discovery / analysis / planning / migration / verification / monitoring] • Overall: [on track / blocked / needs approval]

*Summary*
[One sentence describing the material change.]
Findings: [discovered N] • [assessed N] • [ready N] • [deferred N] • [in progress N] • [implemented N] • [verified N] • [migrated N]

*Finding updates*
• `<PQC-ID>` [short title] — *[previous state] → [new state]*. [Evidence-backed result or decision]. <[finding/report URL]|Details>
• `<PQC-ID>` [short title] — *[unchanged state]*. [Only include when this finding has a material update.]
• `<PQC-ID>` recommendation — [proposed target or unresolved decision]; [high-level actions]. Confidence: [high / medium / low]. Recommendations are advisory, not implemented.

*Pull requests*
• <[PR URL]|[repository]#[number]> — [open / merged / closed], checks [pending / pass / fail], review [pending / approved / changes requested], head [short SHA], base [branch/short SHA], last checked [UTC timestamp].
• [Required human/code-owner review and merge. The AI never merges PRs.]

*Evidence and verification*
• Evidence: [EV-ID and durable artifact/CI/deployment links].
• Tests/probes: [executed result; include environment, deployed revision and merge containment when relevant].
• Validation: [JSON/schema/evidence/history/transition checks actually performed].
• Coverage gaps: [untested endpoints, unknown groups, unsupported transports, or none].

*Deferred findings and blockers*
• `<PQC-ID>` — [blocker/deferral reason]; review by [YYYY-MM-DD]; unblock condition: [observable condition].
• [Failed PR/check, closed required PR, required policy decision, or none.]

*Next action*
[Immediate next step, owner, and required approval. For open PRs, state that monitoring continues.]

<[Host session URL]|Session> • <[External JSON report path or fix-only PR URL]|Report/PR>
```

## Update cadence and idempotency

- Send updates on material events: a new finding, disposition/plan decision, PR opened or materially changed, failed checks/review, PR closed/merged, deployment/verification result, newly due deferral, or a newly identified blocker.
- For PR polling, batch material changes into the monitoring interval. Do not post for unchanged polls or duplicate code-hosting events.
- Deduplicate by host session, finding ID, PR URL, event timestamp, and update type. If delivery is uncertain, verify before retrying rather than blindly posting twice.
- Include both previous and new finding state when a transition occurs. Never use celebratory completion language for an open PR, partial verification, failed evidence, or `scope_complete: false`.
- Use a thread for subsequent updates about the same scope/batch when the integration supports it. Link evidence rather than attaching sensitive raw output.
- If Slack delivery is not authorized or unavailable, include the rendered update in the host session and report that it was not posted; never claim delivery.
