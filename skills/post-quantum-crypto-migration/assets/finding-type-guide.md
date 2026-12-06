# Human guide to finding types and actions

Use this guide to generate the plain-language part of every report finding. Adapt the explanation to the actual asset, evidence, protocol, exposure, owner and recommendation; never paste generic text as a substitute for those facts. Recommendations are proposed actions, not completed work. A quantum-vulnerable algorithm is not evidence of current compromise or a practical public break.

For every finding, answer in this order:

1. **What is it?** Name the asset and the cryptographic job in ordinary language.
2. **Why does it matter?** Distinguish future confidentiality loss from future forgery and include actual exposure/lifetime.
3. **What happens now?** Give the next safe read-only, first-party, dependency or provider action and its owner.
4. **What must happen first?** Name peers, verifiers, standards, hardware, vendor support, data recovery or authorization prerequisites.
5. **How will we know it is done?** Give observable protocol, verifier, test, deployment, telemetry and rollback evidence.
6. **What should we avoid saying?** Use precise claims supported by the evidence.

## Key establishment

**Examples:** TLS/QUIC/DTLS, SSH, VPN/IKE, service mesh, database/RPC transport, ECDH and KEM encapsulation.

- **Plain meaning:** Two systems use public-key operations to establish the shared secret that protects their communication. The symmetric cipher protects the bulk traffic afterwards.
- **Why it matters:** An observer may record the handshake and traffic now and attempt to recover the shared secret after a future CRQC. The risk depends on the information's confidentiality lifetime and the observer's ability to collect it; it is not a claim that the traffic is readable today.
- **Typical next actions:** Map both peers and every connection leg; confirm the actual negotiated group and classical fallback; check current protocol/library support; use an exact standardized hybrid/PQ profile where supported; test compatibility, larger handshakes and degraded networks; collect actual-traffic telemetry.
- **Done when:** Every required connection leg and peer uses the approved mode as shown by direct negotiation and relevant production telemetry, disallowed fallback follows policy, and performance/rollback criteria pass.
- **Avoid saying:** “The cipher suite proves the group,” “the checkbox means all traffic is protected,” or “hybrid key exchange also migrated the certificate.”

## Classical-only fallback

**Examples:** A server negotiates hybrid with one client but still accepts X25519/ECDHE/RSA-only with another; a VPN or service silently falls back.

- **Plain meaning:** A supported secure migration path exists, but at least one allowed connection can still use the older quantum-vulnerable establishment path.
- **Why it matters:** Supporting PQC does not mean every connection receives it. Fallback may be required temporarily for compatibility, but it remains a distinct exposure and needs an owner and cutoff.
- **Typical next actions:** Identify affected client populations and whether fallback is silent or deliberate; preserve necessary interoperability while adding hybrid/PQ; measure actual fallback rates; remove avoidable fallback only after peer coverage and downgrade policy permit.
- **Done when:** Required clients no longer need classical fallback, prohibited offers fail closed, actual telemetry confirms the approved rate, and any approved residual fallback has separate evidence, owner and review date.
- **Avoid saying:** “Hybrid is enabled, so the endpoint is fully migrated.”

## Hybrid or PQ success / informational observation

- **Plain meaning:** The observed operation used an exact hybrid or PQ profile. It is positive evidence for that operation, not proof of estate-wide migration.
- **Why it matters:** It establishes a working path and a baseline for expanding coverage, but other peers, addresses, connection legs, authentication and fallback may remain classical.
- **Typical next actions:** Preserve the exact profile and evidence; expand peer/leg coverage; monitor reintroduction and obsolete draft labels; complete separate authentication and fallback findings.
- **Done when:** This informational record remains linked to its scope and current evidence; do not convert it into a broad completion claim.
- **Avoid saying:** “Fully quantum-safe” without the complete declared scope and all required verification.

## Digital signatures and authentication

**Examples:** X.509 certificates and chains, OIDC/OAuth/JWT/SAML, mTLS, passkeys, DNSSEC/DKIM, document signatures, API/webhook signatures.

- **Plain meaning:** A signer proves that a credential, document, identity or message is authentic. A verifier uses a public key or trust root to check it.
- **Why it matters:** Future signature forgery could enable impersonation or falsified content. This is different from HNDL: it does not reveal previously recorded plaintext. The important window is how long the signature, credential or trust root must remain trustworthy.
- **Typical next actions:** Map signer, key storage/distribution and every verifier; upgrade verifiers before signers; check exact algorithm identifiers/encodings and revocation/timestamp requirements; use supported standardized ML-DSA, SLH-DSA or specialized LMS/XMSS only where appropriate; test larger tokens/chains and offline verifiers.
- **Done when:** Every required verifier accepts the chosen PQ credential/signature, rollover/revocation/recovery pass, and classical trust is removed only when policy and all relying parties allow.
- **Avoid saying:** “A PQ issuer migrated all relying parties,” or “re-signing proves when the original object was signed.”

### Code, package, image and update signing

Also identify the build/release producer, artifact repository, admission/deployment verifier, offline/downstream consumer and oldest updater. Preserve original artifacts, provenance, trusted timestamps and revocation evidence. Use dual signatures only where the format and verifier define their semantics; adding a second signature must not create algorithm-confusion acceptance.

### Long-lived documents, logs and archives

Preserve the original signed object, certificates, revocation/status evidence and trusted timestamps. Re-signing can add future verification support but does not establish the original signing time. Keep confidentiality migration separate from signature/integrity migration.

## Public-key encryption and application-level wrapping

**Examples:** RSA-OAEP, ECIES, JWE ECDH-ES, PGP/S/MIME, sealed boxes and asymmetric secret sharing.

- **Plain meaning:** A public key protects a data key, message or secret for a recipient. It is not the same operation as signing or symmetric bulk encryption.
- **Why it matters:** Copied ciphertext and wrapping/handshake material may become readable after a future break of the classical public-key operation, even if the symmetric data cipher remains sound.
- **Typical next actions:** Identify every ciphertext reader/writer and retained copy; confirm the format supports an exact standardized PQ/hybrid construction; test interoperability and payload limits; retain required decryption and rollback paths.
- **Done when:** Required readers use the approved format, old ciphertext remains readable for its required retention, negative/interoperability tests pass, and old key material is retired only after every required copy is covered.
- **Avoid saying:** “ML-KEM directly encrypts any file or database column,” or “a KMS feature automatically defines an interoperable application format.”

## Encryption at rest and key hierarchies

**Examples:** RSA/ECC-wrapped DEKs, envelope-encrypted backups, source/artifact archives, database/object-store exports and deployment-state snapshots.

- **Plain meaning:** Usually a symmetric DEK encrypts the data and another key encrypts/wraps that DEK. The key hierarchy determines whether PQC migration is needed; AES-based bulk encryption itself is not the main Shor-vulnerable problem.
- **Why it matters:** An attacker who copied the encrypted data and classical-wrapped key may recover both after a future CRQC. Already-captured copies cannot be made safe retroactively.
- **Typical next actions:** Map plaintext→DEK→KEK→KMS/HSM and every backup/replica/export; use an exact supported PQ/hybrid wrapper; rewrap inside the trusted key boundary when possible instead of rewriting bulk data; test restoration before retiring old keys; reduce future retention/exposure under approved policy.
- **Done when:** Every required recoverable copy uses approved key protection, restoration and rollback pass, and no old key is destroyed while still needed. Record residual exposure from copies already outside control.
- **Avoid saying:** “All encryption at rest must be replaced,” or “rewrapping also migrates the archive's signature.”

## Password hashing, symmetric integrity and randomness

These `cryptography.purpose` values are not interchangeable with public-key migration:

- **Password hashing:** Password hashes/KDFs and HMAC/MAC integrity are not broken by Shor's algorithm. Review their strength and implementation separately rather than creating a misleading PQC finding.
- **Symmetric encryption and hashes:** Correctly implemented AES and modern hashes do not require wholesale replacement because of Shor's algorithm. Use the organization's required strength and sound key/nonce management.
- **Randomness:** RNG/DRBG selection and failure behavior are critical migration dependencies, but an RNG is not itself a KEM or signature target. Verify suitability, isolation and failure handling without collecting private output.

For these types, explain whether the record is a valid migration prerequisite, a separate conventional-security issue, or an excluded/non-applicable discovery item. Do not inflate it into a quantum-vulnerable public-key finding.

## Unsupported, deferred and provisional records

- **Deferred finding:** Actual vulnerable usage is verified, but a concrete protocol, peer, dependency, hardware, vendor, standardization, safety or authorization blocker prevents migration now. Explain the blocker, owner, earliest credible review date and observable unblock condition. Deferred is not closed.
- **Provisional/needs-validation item:** Asset identity, algorithm/purpose, actual usage or another required fact is unresolved. Say plainly **why this is not a confirmed finding yet**, what exact observation will resolve it, and who owns that action. Never present a failed probe or scanner match as a vulnerability.
- **Informational/non-applicable item:** Explain the observed safe/non-public-key fact or exclusion rationale without adding it to vulnerability totals.

## Lifecycle language for readers

| State | Human meaning |
| --- | --- |
| `discovered` | Verified cryptographic usage exists; assessment is not complete. |
| `assessed` | Risk and recommendation are recorded; no implementation is implied. |
| `deferred` | A concrete blocker prevents action now; review and unblock conditions remain active. |
| `ready` | A feasible reviewed plan exists; implementation has not necessarily started. |
| `in_progress` | Implementation or redesign is ongoing. |
| `implemented` | Code/tests are complete and a required PR exists; merge/deployment are not implied. |
| `verified` | Recorded checks/deployment evidence pass for the covered scope; `scope_complete` may still be false. |
| `migrated` | Every required PR, planned environment and acceptance criterion in the declared scope passed with `scope_complete: true`; new scope still requires reconciliation. |

Run state (`verified`, `partial`, `failed`, `errored`, `cancelled`) describes audit execution and artifact validation, not whether cryptography is safe. Finding confidence describes evidence for the asset/algorithm/usage; recommendation confidence separately describes the proposed fix.
