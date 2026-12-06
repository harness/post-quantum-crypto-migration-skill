# End-of-run response template

Use this format for the user-facing response after every run, including partial, failed, empty, cancelled and merged-subagent runs, and after every remediation-choice selection including `Finish with the audit artifacts`. Do not paste the report again. Start with the actual absolute path and use concise bullets; omit a bullet only when its subject is genuinely not applicable. Keep the report as the complete source for details and all record counts.

```text
The assessment report is available at <absolute-path-to-REPORT.md> (relative: <current-working-directory-relative-path-or-not-applicable>).

- **Overall risk:** <Highest confirmed severity and the most important unresolved risk. If coverage is incomplete, say what remains unchecked instead of declaring that no high-severity finding exists.>
- **Working protection:** <Where hybrid/PQ protection was actually observed, with the exact endpoints and scope. Do not extrapolate to authentication, other addresses or other connection legs.>
- **Remaining exposure:** <Where classical transport, signatures or encryption remains, including classical fallback and certificate authentication separately.>
- **Inventory:** <Total records, confirmed findings by severity and items needing validation. Explain any difference between raw observations and normalized records.>
- **Remediation:** <Number of proposed work items and which are code-fixable now, with the specific device/peer/verifier validation, human key action or vendor support still required.>
- **Verification:** <Validators actually run and their results, plus the CBOM asset count and the actual absolute cbom.json path and its current-working-directory-relative path when meaningful.>
- **Repository and data safety:** <Whether the audited repository changed, which sensitive artifacts were removed, and any material access or coverage limits. State only actions actually performed.>
- **Next step:** <The most useful source-run-specific continuation prompt or routine authorized monitoring; include any standard-mode PR monitoring state and required human action here or in Remediation.>
```

## Messaging rules

- Send this response even after the user chooses Finish; a menu selection is not the terminal response. Include actual work-item counts/outcomes and top finding IDs/lifecycle states, grouped to stay concise when volume is high. Never end with only commentary, a bare confirmation, or a late-notification acknowledgment.
- Use the actual absolute path to `<run-dir>/REPORT.md`; never invent it or claim the file exists before verifying it. The run directory must be outside every target repository.
- Start with the path exactly as above. Do not add `Status`, `PRs`, `Evidence`, `Decisions or blockers`, or `Next action` headings; the bullets carry that information. Use exactly eight bullets and no other headings.
- In **Overall risk**, include the highest-severity finding IDs and lifecycle states, plus the main unchecked risk. In **Remaining exposure**, distinguish classical fallback from certificate authentication and give relevant IDs/states such as `assessed`, `deferred` or `migrate_now`.
- Include the actual absolute `cbom.json` path and its current-working-directory-relative path when meaningful in Verification; verify the file exists first.
- Use actual computed counts and named evidence. Do not use the sample's severities, domains, work-item counts, CBOM count or safety claims as defaults.
- Distinguish confirmed findings from provisional records and hybrid key establishment from classical fallback and certificate authentication.
- If many domains/findings exist, show only the most decision-relevant examples and state that the report contains the complete list. Never let condensation imply missing records.
- Mention failed/partial validation and unresolved access or network blockers explicitly. Do not say both validators passed unless both actually passed, and never place run artifacts in the target repository; do not say the repository was unchanged when authorized changes were written inside it.
- State only privacy actions actually taken. Do not create raw TLS/session logs or secret-bearing artifacts; secret values are represented only by `[REDACTED]` or an approved source/evidence reference. If an accidental exposure occurred, report the authorized cleanup without claiming removal from Git/provider history, backups or logs unless independently verified.
- End with the next-action bullet, not a second `Report:` line. Keep the whole closing response concise while preserving blockers, monitoring and authorization boundaries. Include the absolute path and a current-working-directory-relative path when meaningful; for a temporary run outside that directory, say `not applicable (external temporary directory)` rather than inventing a repository-relative path.
