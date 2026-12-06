# Identity, tokens and signing

**Category:** Identity and artifact trust.

Use for units that issue or verify tokens, integrate SSO, sign or verify webhooks, or sign anything others trust: code, artifacts, container images, packages, commits, firmware and documents. These are predominantly signature uses, so harvest-now-decrypt-later does not apply to the signature itself; prioritize signing-key trust lifetime and coordinated verifier change. Read `../../assets/cryptographic-profiles.md` and the finding schema.

## Core discipline (include in every agent prompt for this domain)

```text
- For every signature, identify three things: who signs, who verifies, and where the
  verifier gets the key. Migration has to move all three.
- Record key lifetime and rotation. A signing key with no rotation path is the finding.
- Symmetric signing (HMAC) is not a public-key use. Do not record HS256-style tokens
  or HMAC webhooks as vulnerable.
- Algorithm negotiation matters: note whether verifiers accept a list of algorithms
  or exactly one, and whether keys are discovered (JWKS, metadata) or pinned.
- Encrypted tokens and assertions (JWE, encrypted SAML assertions) are public-key
  encryption, and are exposed to harvest-now-decrypt-later. Record them separately
  from the signature.
- The identity provider is usually a vendor. Record what you configure and what only
  they can change.
```

## What to look for

### JWT, JWS and other signed tokens

Cover session tokens, access tokens, ID tokens, service-to-service tokens, signed URLs and license keys. Record `alg` (`RS256`, `PS256`, `ES256`, `EdDSA`, or another observed value), key size/curve, token lifetime, public-key publication through JWKS/metadata/static configuration, and every verifier. RFC 9964 defines ML-DSA for JOSE and COSE, but each library and identity provider must be checked rather than assumed to support it. Post-quantum signatures add several kilobytes; record header, cookie, URL and storage limits on the token path.

### OIDC and OAuth

Inspect ID/access-token signing, `private_key_jwt` and mTLS client authentication, request-object signing, provider JWKS, token encryption and workload identity federation from CI/clusters to cloud. Record the issuer, signing algorithm, key distribution and all relying parties. Separate encryption from signing where both exist.

### SAML

Record assertion/response signature methods such as `rsa-sha256`, metadata certificates and lifetimes, assertion-encryption key transport, and who controls each side. SAML certificates often live for years and rotate manually: record expiry and the exact exchange/rotation procedure. No published PQ XML Signature standard was verified for this snapshot; use `wait_for_ecosystem` or `vendor_request` unless current authoritative evidence supports another approach.

### Webhooks and API request signing

Cover inbound and outbound paths. HMAC with a shared secret is symmetric and is not recorded as vulnerable. Record public-key webhook signatures (RSA, ECDSA, Ed25519) and signed API requests. When the sender controls the algorithm, inbound webhooks use `asset.change_authority: external_provider`; record any configurable verification behavior separately.

### Passwordless and device credentials

Cover WebAuthn/passkeys, client certificates and device attestation. Record negotiation among authenticators, browsers and the relying party, especially the algorithm allowlist in first-party code or identity-provider configuration.

### Code, artifact and package signing

Coordinate build/release/deployment verification with [the delivery pipeline lane](delivery-pipelines.md); retain one primary signer/key-distribution/verifier record.

Cover release keys, Apple/Windows/Android platform signing, container image signatures, provenance attestations, registry signatures, signed commits/tags and update frameworks. Record algorithm, key location (HSM, KMS, file or vendor), lifetime, rotation and every verifier. Release workflows may name no algorithm when using workload identity, registry attestation or hosted signing: record what the workflow requests, who actually signs, and require the hosting vendor to establish the algorithm.

For commits and tags, `git cat-file -p <commit-or-tag>` can show the presence/type of signature headers without verifying them. Do not fetch keys or verify signatures against a keyring merely to classify an artifact. Give embedded verification keys in shipped products special attention because old field versions continue trusting them.

### Firmware and boot

When the factory produces firmware or boot verification code, retain this lane's ownership of the signing trust path and record hardware, field lifecycle and safety constraints as finding prerequisites rather than launching an enterprise device-fleet audit.

Cover secure-boot keys, firmware-update verification and measured boot. Hardware-fixed verification keys may require replacement rather than in-place migration. Evaluate NIST SP 800-208 LMS/XMSS and FIPS 205 SLH-DSA where supported; stateful schemes require reuse-proof one-time-key state across retries, backups, clustering, failover and restore.

### PKI you operate

Cover internal certificate authorities, mesh identity and device certificates. Record hierarchy, each CA key's algorithm/lifetime/rotation, issuing software, trust stores, dependent systems and organization-wide blast radius. Preserve existing and archival verification during rollout.

## Parallel execution and handoffs

- Partition by issuer, trust domain, identity provider tenant, CA hierarchy, signing product or verifier family under the shared worker pool and `../resilience.md`. Do not duplicate organization-wide provider metadata or JWKS/trust-root fetches; cache immutable responses and share provenance.
- Stream certificate endpoints, token encryption, firmware/devices, artifact dependencies and vendor-controlled signers to the applicable network, data, embedded, supply-chain or external-provider lane in each checkpoint.
- Return every issuer/verifier and its coverage state. Missing JWKS metadata, inaccessible relying parties or a failed vendor document fetch leaves those verifiers unresolved without blocking unrelated trust domains.
- Keep one primary record for each signer/key-distribution/verifier migration unit. Multiple applications using the same issuer and trust path share evidence rather than generating duplicate findings.

### Revocation, transparency, timestamps and archival validation

Cover CRL issuance and retrieval, OCSP responders, certificate/status caching, transparency or inclusion proofs, trusted timestamping, renewal/revocation workflows and archival validation evidence. Record each issuer/service algorithm and every verifier dependency rather than assuming a PQ leaf certificate migrates the supporting infrastructure. Preserve original signed objects, certificate chains, revocation/status evidence and trusted timestamps; a later signature alone does not establish the original signing time.

Evaluate emerging public-WebPKI structures such as Merkle Tree Certificates only from current authoritative standards, browser/CA/log implementation and deployment evidence. They introduce log, inclusion-proof and update-channel dependencies rather than eliminating infrastructure. Preview or targeted availability is not current organization-wide support and is not a reason to delay standardized hybrid key establishment.

## Universal moves

- Draw the complete trust path for each signing key: signer, key storage, public-key distribution, verifiers and oldest deployed verifier.
- Record certificate/key issuance, renewal, revocation, rollover and archival-verification behavior. A classical root certifying a PQ root retains a classical dependency, and adding a PQ credential does not protect verifiers that still accept a forged classical credential. Include cached metadata/trust stores and disconnected verifiers that may not observe a rotation immediately.
- Distinguish key compromise recovery from routine PQC rollover; discovery does not authorize revocation, key rotation or trust-store changes.
- Find fixed-size fields and limits that larger signatures/keys would break: database columns, headers, cookies, URLs, QR codes and hardware slots.
- Check that verifiers reject unexpected algorithms. Adding a second algorithm must not create algorithm-confusion acceptance; record current behavior and evidence.
- Identify dual-signing or dual-publication paths such as multiple JWKS keys or artifact signatures, and plan producer/verifier introduction separately from classical removal.
- Check JOSE/COSE, X.509 and other exact profiles in `../../assets/cryptographic-profiles.md`. A final algorithm identifier does not prove provider, CA, library or verifier support.

## Validation rules (apply before recording ANY finding here)

- The record identifies who signs, who verifies and where each verifier gets the key; do not infer this path from a login button or import.
- HMAC and other symmetric constructions are not recorded as quantum-vulnerable public-key findings.
- Key lifetime and rotation are stated, or marked unknown with a `needs_validation` discovery-log open question when they affect severity.
- A proposed PQ token/certificate algorithm names its standard and lists verifier support as a blocker until checked.
- Signature and encryption on the same token/assertion are separate records with distinct exposure and migration analysis.
- Unknown verifier coverage that prevents assessment remains a coverage lead, not a confirmed finding.
- Never fetch private signing keys or verify against a keyring merely to classify an artifact.
- Reconcile issuer, key-distribution and verifier counts; an inspected issuer without complete relying-party coverage does not establish migration feasibility.
- Confirm each emitted cross-area handoff retains signer/verifier identity, key source, immutable evidence and authorization boundaries.
