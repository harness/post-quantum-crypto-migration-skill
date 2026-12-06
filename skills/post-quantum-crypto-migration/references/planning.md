
# AI-led PQC Migration Planning

Plan only findings in `assessed` with `analysis.disposition=migrate_now`. Use existing AI tools and authoritative references; install nothing. Every plan, evidence artifact and local tracking update remains in the external run directory and is never committed to a target repository. Only the eventual remediation fix is delivered by PR. Planning does not authorize merge or deployment; the AI never merges PRs.

## Procedure

1. Validate the finding and re-read this skill's `../assets/pqc-guidance.md` and `../assets/pqc-finding.schema.json`, then evidence, dependencies, owners, and cryptographic policy. Asset paths are relative to this playbook. Check current primary sources when available and disclose use of the dated snapshot offline. Treat migration as urgent under NSA guidance regardless of whether the finding protects confidentiality, authenticity, firmware, or a root of trust. If blockers remain, return to analysis; priority alone is not a blocker.
2. Select a target supported by the protocol, peers, libraries, platforms, and policy without asking for preferences covered by guidance. Use standardized algorithms and maintained implementations. For general KEMs, default to NIST-recommended ML-KEM-768 when practical and allowed; for TLS 1.3, use an exact RFC 10024 hybrid group or another explicitly supported current profile. FN-DSA/HQC are not final standards in the guidance snapshot. Record each target standard and its final/draft status in evidence/recommendation metadata.
3. Decide whether hybrid classical/PQC mode is required for transition, interoperability, or policy. Use the protocol's exact encoding, ordering, transcript binding, KDF/combiner, validation, and error behavior; never invent a hybrid construction or custom primitive. Record exact protocol/library versions and parameters. Plan introduction of PQC/hybrid and later classical deprecation as separate observable steps, not one ambiguous switch.
4. Plan every applicable action in `../assets/pqc-guidance.md` **Advisory mitigation baseline**, including TLS 1.3 PQ/hybrid establishment and fallback removal, PQ CA/root ownership or provider identification, certificate reissuance, software/firmware/update-package re-signing, dependency/product upgrades and explicit non-PQC-default removal. Plan key/certificate lifecycle, generation/storage, serialization, negotiation, compatibility, observability, tests, documentation, rollout, and rollback. Include both protocol sides and dependencies. Use the corner-case checklist below before declaring the plan feasible.
5. Define measurable acceptance for functionality, actual negotiation/signature verification, interoperability, negative/fallback behavior, relevant performance/size budgets, and rollback. Identify breaking changes explicitly, preserve backward compatibility where required, stage fallback/default removal behind verified peer/verifier coverage, and never trade a working remediation for an unreviewed big-bang change. Do not claim performance before measurement.
6. Identify environments from deployment configuration and an accountable owner from CODEOWNERS/inventory. Record `unassigned` with an explicit next action only when ownership truly cannot be inferred. Rollback must preserve data/key access and must not silently downgrade when policy forbids it. Include supplier, procurement, budget, hardware replacement, and long-term-support dependencies where applicable.
7. If target selection or risk acceptance needs human policy input, present the recommended default and alternatives in the host session during planning. Record the decision as `approval` or `analysis` evidence in external local tracking before relying on it; do not deliver planning or decision content through the implementation PR. Do not mark ready until any indispensable decision is supplied.
8. Add a plan like this with real, scoped details:

   ```json
   {
     "owner": "team-name",
     "target": "Exact approved protocol mode, algorithm, parameters, and library versions",
     "steps": [
       "Add negotiated hybrid key establishment behind controlled configuration.",
       "Update peer configuration and key lifecycle without removing classical fallback during interoperability testing.",
       "Deploy progressively, observe negotiation, and retain documented rollback.",
       "After all peers and required data are covered, deprecate and remove classical fallback according to the approved cutoff and verify its actual removal."
     ],
     "acceptance_criteria": [
       "Both peers negotiate the intended mode and fail closed when policy requires PQC.",
       "Existing and negative interoperability tests pass within the approved latency budget.",
       "Rollback restores service without losing keys or encrypted data."
     ],
     "rollback": "Revert controlled configuration and deployed revision while retaining new key material needed to read stored data.",
     "environments": ["staging", "production"]
   }
   ```

9. Append planning evidence, add `plan`, update `updated_at`, and append an `update` history event citing the evidence and `changed_fields: ["plan"]`.
10. Set `status: ready` and append an `assessed -> ready` transition with planning/approval evidence. The AI validates that disposition is `migrate_now`, blockers are empty, the plan is complete, and all evidence references/hashes and dependencies resolve.
11. Save the plan and required decisions in external local tracking. Report finding ID, target, dependencies, acceptance criteria and required approvals. Do not open a planning/evidence/ledger PR. Invoke migration only when the finding is ready and implementation is authorized; migration creates the fix-only implementation PR.

## Corner-case checklist

- **Encryption/key establishment:** Assess recorded-traffic exposure and confidentiality lifetime separately from signatures. Plan hybrid transition where required, private-key generation/storage, key wrapping, rotation, destruction, and recovery. Usually re-encrypt/wrap keys rather than applying PQC directly to bulk data. Never lose the only key capable of decrypting retained data.
- **Signatures/trust:** Consider root/firmware/software/document lifetime, trusted timestamping, CRL/OCSP and other revocation, transparency/inclusion proofs, archival validation evidence, and verifiers that cannot upgrade simultaneously. Preserve the original signed object, certificate chain, revocation evidence and trusted timestamps; re-signing alone does not establish when the original signature existed. Use standards-based dual signatures or parallel certificate chains when required; do not assume existing signatures must be re-signed or that a new chain is trusted automatically.
- **Existing data and keys:** Inventory every reader/writer and backup/replica. Preserve old verification/decryption support for the required retention period, track re-encryption/re-signing completion, and postpone destruction until all readers and rollback paths no longer need old material.
- **Peers and rollout:** Build a version/configuration compatibility matrix for all client/server or producer/consumer combinations. Specify capability negotiation, allowlists, fail-open/fail-closed behavior, fallback telemetry, progressive cohorts, and a time-bounded classical fallback cutoff. Never let rollback silently create a forbidden downgrade.
- **Protocol and transport limits:** Measure the complete encoded artifacts and request path, not just primitive sizes. Cover multi-segment ClientHello and inspection buffers; path-MTU discovery, fragmentation, retransmission and loss; TCP initial-window and QUIC anti-amplification effects; UDP/DTLS/DNSSEC/RADIUS fallback; certificate-chain and SNI/ALPN caps; HTTP header/cookie/request-line/URL limits; database columns, ASN.1/TLV/fixed structs, QR codes and log-line truncation; and HSM/TPM/smart-card RAM, flash, throughput and energy. Test the exact proxies, TLS-inspection appliances, gateways, middleboxes and constrained links on the path. Test malformed inputs and known-answer/interoperability vectors from authoritative sources. Do not claim FIPS validation or certification merely from using an algorithm.
- **KEM implementation safety:** Follow SP 800-227 and the protocol for ephemeral/static key lifecycle, proof of possession and key confirmation where required, RNG failure handling, public-key/ciphertext validation, decapsulation failure behavior, and side-channel-resistant implementations. A KEM alone does not authenticate a peer or encrypt application data.
- **Stateful signatures:** For LMS/XMSS, prove signing state cannot repeat across retries, rollback, cloning, failover, backup/restore, or disaster recovery. Use the controlled hardware/module model and current SP 800-208 revision guidance; never deploy stateful signatures as a generic application signature library.
- **Validation:** Distinguish CAVP algorithm validation, CMVP module/version/configuration validation, and protocol/interoperability verification. When required, plan evidence for the exact active module certificate, security policy, and approved operating mode; never infer it from an algorithm name.
- **Crypto-agility:** Prefer updatable libraries/products, standard negotiation, versioned serialization, managed configuration, and observability so algorithms can be added and removed without operational disruption. Do not build a bespoke general crypto framework when maintained configuration already supplies agility.
- **Dependencies:** Sequence upstream protocol/library/HSM/KMS/vendor support, roots of trust, shared libraries, peers, procurement/budget, hardware replacement, operator training, incident-response exercises, and application changes explicitly. Include regional/jurisdictional profiles and product/endpoint/region availability instead of assuming one global configuration. A peer without a supported interoperable target remains deferred, not ready. Split PRs by independently reviewable migration units rather than hiding multiple incompatible changes in one PR.
- **Residual classical paths:** Inventory intentional fallback, test-only usage, unused code, and backup/recovery paths. Each remaining classical path needs evidence, an owner, and either its own finding or explicit approved scope; do not declare the whole estate PQC-ready from one finding.
