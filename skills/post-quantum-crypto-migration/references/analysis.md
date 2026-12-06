
# AI-led PQC Analysis

Turn every discovered quantum-vulnerable or not-yet-classified finding into an auditable decision and recommendation using existing AI tools only. Default to migration as early as possible under NSA's [Immediate Actions to Push Toward Post-Quantum advisory](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/). Do not filter out findings because there is no classical break today, data is internal/offline/short-lived, or the usage is signing/firmware rather than confidentiality. Do not modify application code. Standard-mode evidence and local tracking changes remain in the external run directory and never require a repository PR; only remediation fixes require a non-default branch and reviewed fix-only PR. Assessment only uses noncanonical external artifacts and never raises a PR.

## Procedure

1. Read this skill's `../assets/cryptographic-profiles.md`, `../assets/pqc-guidance.md`, `../assets/finding-type-guide.md` and `../assets/pqc-finding.schema.json`, then the target finding, evidence, and source revision. Asset paths are relative to this playbook. Check current linked primary sources when available; otherwise disclose the snapshot date. Use organizational policy if discoverable, otherwise apply the guidance baseline without asking for a policy document. Validate current state before proceeding. Reopen discovery rather than guessing material facts.
2. Trace actual usage, data lifetime, exposure, peer constraints, ownership, dependency support, certificate/HSM/KMS constraints, performance constraints, and upstream standards. Include applicable jurisdictions/sectors, product/endpoint/region availability and whether the organization requires distinct approved profiles; do not apply a global target where support or policy differs. Include client/server or producer/consumer sides. Before analysis, require evidence verifying the asset identity, algorithm/purpose, and actual usage. Return unverified matches, guesses, inventory-only entries, network-only/CT-only candidates, and failed probes without observed cryptographic metadata to discovery tracking/coverage output rather than analyzing them as findings. Investigate unresolved blind spots without using `unknown` to substitute for verification of the usage itself.
3. Assess every usage of quantum-vulnerable public-key cryptography. Before assigning a PQC ID/work item, require the finding to be a quantum-vulnerable migration unit, an existing PQ/hybrid informational observation, or a direct PQC-migration prerequisite/blocker. Exclude standalone expired certificates, hostname/chain-trust failures, DNS/availability failures, exposed credentials/private keys, conventional vulnerabilities, retention/compliance issues and other non-PQC findings from PQC IDs, work items and migration ranks. CBOM separately includes every verified cryptographic asset, including assets without PQC findings; noncryptographic operational issues do not become assets. preserve only separate migration-evidence observations where relevant. Assess every usage of quantum-vulnerable public-key cryptography: RSA, finite-field DH/DSA, ECC/ECDH/ECDSA, EdDSA and other quantum-vulnerable signatures, certificates, key establishment, firmware/software signing, and roots of trust. These are not thereby classically broken today, but present-day exploit evidence is not required for migration urgency. Preserve verified, policy-scoped `advisory_flags` in `cryptography.notes`, the analysis rationale and the report only when NSS/CNSA policy applies: elliptic curves other than P-384/P-521, EdDSA, deprecated DH groups and RSA under 3072 bits. Outside that scope, do not use generic `advisory_weak_*` labels. Keep policy review separate from quantum-risk status and unverified scanner leads; do not invent missing sizes or groups, and do not imply P-384/P-521 or RSA-3072+ are quantum-safe. Assess harvest-now/decrypt-later as an additional confidentiality concern, not a prerequisite. Preserve residual exposure from already-captured ciphertext/artifacts explicitly; migration cannot recall an adversary's copy or prove collection did not occur.
4. Assign `P0`–`P4` using the severity bands, blast-radius adjustments, ranking and selected threat profile in `../assets/cryptographic-profiles.md`: critical/P0, high/P1, medium/P2, low/P3 and informational/P4. Use critical only for an exceptional PQC migration emergency involving a confirmed quantum-vulnerable key/trust unit requiring emergency replacement/rotation; conventional compromise or key exposure without a quantum-vulnerable migration unit is outside this report. Quantum vulnerability alone never qualifies. Record the band rationale and any blast-radius or threat-profile adjustment in `analysis.rationale`. Also populate `analysis.severity` with `band`, `base_band`, `default_enabled`, `raised_by_blast_radius`, `adjusted_by_threat_profile` and a specific rationale, and assign `analysis.work_item` with a stable `WI-<number>` ID, remediation-focused title and explicit prerequisites. Group findings only when they share a remediation unit; use `null` for unknown default enablement rather than guessing. Populate `analysis.measurements` with observed/default-enabled/runtime-verified deployment counts, dependent-system count, confidentiality and signature-trust windows in years, and public-key plus signature/ciphertext sizes in bytes. Use `null` for unestablished measurements, never fabricate precision, and ensure enabled/verified counts do not exceed observed deployments. Preserve usage-specific lifetimes for CBOM: `confidentiality_years` for encrypted data, `signature_trust_years` for signature trust, certificate validity/expected lifetime for certificates, and expected lifetime for keys/tokens (including actual short-lived JWTs). Record owner/vendor, library/module/version, protocol, evidence basis and replacement target/approach/path; never collapse these into one generic duration. Record `threat_profile` and ranking in the external run's `run-metadata.json` and local tracking artifacts. In a parallel multi-area run, an early worker may establish the base band and recommendation, but the lead applies the selected profile once after required results are collected and allocates/reuses global work-item IDs and final ranking there; workers must not publish colliding final groups or ranks. Priority sequences the complete program but never determines whether to assess a finding or by itself justifies deferral. Never invent compliance deadlines or apply NSS-specific mandates outside their scope.
5. Link existing `PQC-...` dependencies. Record unsupported protocols, vendors, hardware, peers, or unresolved designs in `blockers`; check for self-dependencies and cycles.
6. Choose exactly one disposition:
   - `migrate_now`: the default whenever a supported target can be implemented and verified; blockers are empty. Standard mode continues with planning immediately after assessment; assessment only stops after its recommendation.
   - `deferred`: an actual protocol, vendor, hardware, peer, standardization, safety, or authorized dependency blocker prevents migration now. Lower priority, convenience, lack of a current classical exploit, or a desire to postpone alone is insufficient. Provide a concrete evidence-backed reason, the earliest credible `review_after`, and observable `unblock_conditions`. Document the blocked system's mitigation plan in `recommendation.actions`, including owner, interim safeguards and prerequisites. This is not closure.
7. Recommend a fix using the finding's `recommendation` object. Apply every applicable action in `../assets/pqc-guidance.md` **Advisory mitigation baseline**: supported TLS 1.3 PQ/hybrid establishment plus fallback removal; PQ CA/root operation or provider identification; certificate reissuance and software/firmware/update-package re-signing; dependency/product upgrades plus non-PQC-default removal; and an asset-specific mitigation plan for every blocked system. Write `summary` as a plain-language asset-specific explanation of the problem and next action, not an algorithm-only label. Use `finding-type-guide.md` to distinguish confidentiality from forgery, identify immediate/preparatory and change actions, name the owner/prerequisites and give observable completion evidence without implying work was performed. Select the controlled `approach` from `../assets/cryptographic-profiles.md`, using `accept_risk` only for an explicit human decision. Keep interim larger-classical-key measures in `stopgap`, never `target`. Use authoritative library/protocol evidence and state confidence honestly. Include high-level code/configuration/library/certificate/key-lifecycle actions and suggested verification. Include rollback when meaningful. Never present a recommendation as implemented or verified.
   - For general KEM migration, use NIST IR 8547's **ML-KEM-768 default** when practical, policy-compliant, and supported by the exact protocol. Choose another parameter only for an explicit security/performance/policy reason. A KEM still needs the protocol's authentication, symmetric protection, key lifecycle, and combiner rules.
   - For signatures, choose among final ML-DSA, SLH-DSA, and specialized LMS/XMSS based on use case, security category, size/performance, protocol support, and state-management ability. FN-DSA/Falcon and HQC are still in development in the guidance snapshot; do not describe them as final standards.
   - For TLS 1.3 key establishment, consider the final RFC 10024 hybrid groups. Keep certificate authentication as a separate finding; hybrid key exchange does not make RSA/ECDSA authentication quantum-resistant.
   - Record every relevant algorithm/protocol standard in `recommendation.standards` with `final`, `draft`, `selected_for_standardization`, `experimental`, `proprietary`, or `unknown` status. Never hide draft/pre-standard status.
   - For `migrate_now`, name the proposed standardized target only when supported. Do not invent protocol support, parameters, or hybrid constructions. Keep carefully governed link-specific pre-shared keys or larger classical parameters in `stopgap`, never as a PQ target or universal PKI replacement.
   - For `deferred`, omit an unresolved target and recommend concrete actions needed to satisfy unblock conditions, such as vendor confirmation or an interoperability test.
   - If multiple targets remain viable, select the safest supported default when possible and explain alternatives/trade-offs in `summary`; set medium/low confidence only when uncertainty is material. Resolve necessary target decisions through human review during standard-mode planning and record them in external local tracking; do not use the implementation PR to deliver target alternatives or decision content.

   ```json
   {
     "summary": "Replace classical key establishment with the protocol's supported hybrid ML-KEM mode after confirming both peers.",
     "target": "Exact standardized protocol mode and parameters when supported; otherwise omit this field",
     "actions": [
       "Upgrade both peers to library versions supporting the selected standardized mode.",
       "Enable negotiated hybrid key establishment in a controlled rollout while retaining required keys."
     ],
     "verification": [
       "Confirm actual negotiated groups on both peers and test disallowed fallback.",
       "Exercise rollback and retained-data decryption."
     ],
     "rollback": "Revert controlled negotiation configuration without deleting newly generated keys.",
     "standards": [
       {"name": "NIST FIPS 203 (ML-KEM)", "uri": "https://csrc.nist.gov/pubs/fips/203/final", "status": "final"},
       {"name": "RFC 10024 (TLS 1.3 PQ/T hybrid groups)", "uri": "https://www.rfc-editor.org/info/rfc10024/", "status": "final"}
     ],
     "confidence": "medium"
   }
   ```

8. Append `analysis`, `blocker`, `approval`, or `observation` evidence with real IDs and artifact hashes/URIs. Add an `update` history event citing it. Then add the `analysis` object:

   ```json
   {
     "priority": "P1",
     "rationale": "Long-lived confidential partner traffic; both peers support an approved target.",
     "severity": {
       "band": "high",
       "base_band": "high",
       "default_enabled": true,
       "raised_by_blast_radius": false,
       "adjusted_by_threat_profile": false,
       "rationale": "Classical-only key exchange protects default confidential partner traffic."
     },
     "work_item": {
       "id": "WI-001",
       "title": "Migrate partner API key establishment",
       "prerequisites": []
     },
     "measurements": {
       "observed_deployments": 2,
       "default_enabled_deployments": 2,
       "runtime_verified_deployments": 2,
       "dependent_systems": 2,
       "confidentiality_years": 10,
       "signature_trust_years": null,
       "public_key_bytes": null,
       "signature_or_ciphertext_bytes": null
     },
     "disposition": "migrate_now",
     "depends_on": [],
     "blockers": []
   }
   ```

   For deferral, use `disposition: deferred`, list blockers, and include `deferral.reason`, `deferral.review_after`, and `deferral.unblock_conditions` as defined by the schema.
9. Reassess the finding's top-level `confidence` against current evidence using the discovery rubric, independently of `recommendation.confidence`. Append an `update` history event with `changed_fields` listing `analysis`, `confidence` when it changed, and, when present, `recommendation`; include evidence IDs, reason, actor, and UTC time. Update `updated_at`; do not rewrite previous events.
10. For a new assessment, set `status: assessed` and append a `discovered -> assessed` transition with evidence after the required aggregation gate in `scaling.md`; in a parallel run, earlier base-analysis artifacts remain provisional until final profile/work-item/rank reconciliation. Standard mode may then use `assessed -> deferred` with blocker evidence, or remain assessed and invoke `planning.md` for migrate-now work.
11. To revisit a deferred finding, add fresh evidence and transition `deferred -> assessed` before changing its disposition. Remove `deferral` only when changing to `migrate_now` with evidence that blockers are resolved. Preserve old events. Never extend `review_after` merely to silence a due review; require fresh rationale/evidence and an update event. If a ready plan later becomes blocked, use `ready -> assessed`, then reassess and defer if appropriate.
12. Validate schema fields, evidence IDs/hashes, dependencies, recommendation honesty, transition and destination gates. Standard mode keeps analysis, findings and reports in external local tracking and reports all findings, including due deferrals and blockers; do not open an analysis/evidence/ledger PR. Only separately authorized remediation creates a fix-only implementation PR. Never report deferred findings or recommendations as completed.

## Assessment-only boundary

In `Mode: assessment-only`, assess every proposed discovery candidate and add its analysis, disposition, and fix recommendation. Update only noncanonical session JSON artifacts, with history showing discovery and assessment. Stop after `assessed`, or `deferred` when deferral is the assessment outcome. Do not invoke planning/migration/verification, mark ready, create branches/PRs, modify local tracking findings/reports, start PR monitoring, post Slack messages, merge, or deploy. Include every proposed finding exactly once, including deferred, unsupported, informational and non-code-fixable candidates, with recommendations in a noncanonical JSON report conforming to this skill's `../assets/pqc-report.schema.json`; classical fallback/key establishment and RSA/ECDSA authentication remain separate migration units, and hybrid success alone is not complete migration, then always create `<run-dir>/REPORT.md` from `../assets/report-template.md` with summary, complete detailed findings, provisional items, coverage and mitigation-review handoff, and show both summary and details to the user. Assessment-only writes are limited to the external run directory and approved host Files/Artifacts, never the target repository; use direct output when external file output is unavailable and disclose the fallback. Render Slack text as `ASSESSMENT ONLY — NOT POSTED`. Require a later explicit standard-mode run to persist the assessment in external local tracking and create fix-only implementation PRs.
