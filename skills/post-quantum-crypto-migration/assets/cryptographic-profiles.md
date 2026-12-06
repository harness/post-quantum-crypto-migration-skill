# Algorithms, classification, evidence and migration targets

**Research date:** 2026-12-04. This is the common reference for every helper, unit agent and verifier. Check current primary sources and the exact installed protocol/library before recommendations. When installed software or a newer authoritative source disagrees with this snapshot, follow the source and record it as evidence. This file classifies evidence; it does not authorize probing or prove support.

## Why these algorithms

Public-key cryptography in wide use rests on integer factoring (RSA) and discrete logarithms in finite fields (DH, DSA, ElGamal) or on elliptic curves (ECDH, ECDSA, EdDSA, X25519, X448). A sufficiently capable quantum computer running Shor's algorithm solves both. NIST IR 8547 identifies quantum-vulnerable standards and their replacements; consult it for per-algorithm transition dates rather than restating a universal deadline here.

The December 2026 joint statement from ONCD, NSA and CISA described frontier-AI advances affecting some cryptography without identifying the affected algorithms or establishing an immediate widespread threat. Do not invent affected algorithms or timelines. Inventory all classical public-key cryptography and expedite migration based on the actual system, data and trust exposure.

## Verified-use gate

A new finding requires evidence verifying asset identity, algorithm/purpose, and actual live or configured usage. A scanner match, import, package presence, inventory entry, vendor statement, unreachable endpoint, or missing handshake is only a discovery lead until verified. Unknown optional metadata is allowed only after that gate. Put unresolved leads in coverage output, not findings.

Classify evidence and preserve the distinction in `evidence.verification`:

| Verification basis | Meaning |
| --- | --- |
| `runtime_observation` | Direct read-only observation of the running system, with command/query and UTC time. |
| `source_review` | Source or local material verifies the use; it does not prove production behavior. |
| `configuration_review` | Configuration verifies intent; it may differ from the running system. |
| `provider_documentation` | Product/version-specific public documentation supports the claim and its limits. |
| `external_attestation` | An identified internal/external source attests to the use; not independent proof. |
| `derived_analysis` | Derived assessment supported by other evidence, not direct observation. |

## Quantum status and schema binding

The logical `quantum_status` vocabulary below maps to the existing finding schema rather than introducing a parallel status field. Record the family of the public-key operation, not the surrounding certificate or protocol; TLS key establishment and certificate authentication are separate records.

| Logical status | Families and meaning | Existing schema representation |
| --- | --- | --- |
| `vulnerable` | RSA, ECDSA, ECDH, EdDSA, X25519, X448, finite-field DH/DSA and ElGamal. RSA-4096 and P-521 remain in the same class as RSA-2048 and P-256. | `cryptography.quantum_risk: vulnerable`. |
| `hybrid` | An exact protocol-defined classical/PQ combination whose specified combiner retains security if either component holds, such as `X25519MLKEM768`. | `cryptography.quantum_risk: not_vulnerable` for the observed hybrid path, with `hybrid` and both components in `cryptography.notes`; do not apply this to a classical fallback path. |
| `post_quantum` | ML-KEM, ML-DSA, SLH-DSA and specialized LMS/XMSS through an exact supported profile. | `cryptography.quantum_risk: not_vulnerable`, with the exact profile recorded. |
| `symmetric_review` | Symmetric/hash use selected for thorough review; not broken by Shor's algorithm. | `cryptography.quantum_risk: not_vulnerable` plus the review rationale. |
| `not_affected` | Symmetric/hash use at a strength requiring no action. | Usually omitted from the default work list; when needed, use `not_vulnerable` and explain why. |
| `unknown` | Not established. | No new finding: use a `needs_validation` discovery-tracking entry. Existing legacy/correction records follow their documented history controls. |

A larger classical key is never the migration target. If documented as an interim risk decision, call it a stopgap and keep the real PQ/hybrid target and blocker visible.

## Function and exposure

| Purpose | Examples | Harvest-now/decrypt-later assessment |
| --- | --- | --- |
| `key_establishment` | TLS/SSH/IKE key exchange, ECDH, KEM encapsulation | Assess recorded traffic and confidentiality lifetime. |
| `public_key_encryption` | RSA-OAEP, ECIES, JWE ECDH-ES, PGP/S/MIME | Assess obtainable ciphertext and retention. |
| `encryption_at_rest` | Asymmetric wrapping of data keys, sealed secrets, backups | Assess exported/third-party ciphertext and retention. |
| `digital_signature` | Certificates, JWT/SAML, code/package/firmware signing, DNSSEC/DKIM | Use `not_applicable`; assess future forgery window and verifier/key lifetime. |
| Symmetric/hash/MAC | AES, SHA-2, HMAC | Not Shor-vulnerable; review strength separately. |

Record data and key lifetimes, reachability, who has authority to change the algorithm choice, and trust impact: signer, key storage/distribution, verifiers, dependent systems, and isolated systems. Twenty services with independent keys are not an organization-wide root. Logical `function: key_exchange` maps to `cryptography.purpose: key_establishment`; `signature` maps to `digital_signature`. Tokens and webhooks using HMAC, including JWT `HS256`, are symmetric rather than Shor-vulnerable public-key signatures.

## Exposure and control

- `harvest_now_decrypt_later`: `yes` when confidentiality protects ciphertext an outsider could record or obtain now, including public/partner traffic and third-party storage; `no` only with a boundary rationale; `unknown` when unresolved; `not_applicable` for signatures, hashes and MACs.
- Data lifetime: `ephemeral` (minutes to days), `short` (under one year), `medium` (one to ten years), `long` (over ten years), or `unknown`. Record observed data/signature trust lifetime in `asset.expected_lifetime` and supporting detail in evidence; never invent it.
- Key lifetime: record how long the key is used or trusted in `cryptography.notes` and evidence. Roots, code-signing keys and firmware-verification keys are commonly long-lived.
- Reachability: map `public`, `partner`, `internal`, `local` and `unknown` to the existing `cryptography.exposure` values `internet`, `partner`, `internal`, `offline` and `unknown`, preserving local-only detail in notes.
- Control: map `first_party`, `configuration`, `dependency` and `vendor` to `asset.change_authority` values `first_party_code`, `managed_configuration`, `upstream_dependency` and `external_provider`. If control remains `unknown`, add a linked `needs_validation` discovery entry rather than guessing.

## Blast radius

Use `analysis.trust_impact` to record what a compromised key, CA or signing root affects and what remains isolated:

- `scope: local` corresponds to one system; `shared` covers multiple systems/repositories; `organization_wide` covers most of the organization; `unknown` requires a validation follow-up.
- Name affected systems in `affected_dependents`, especially for wide reach. Record systems on separate keys/trust stores or independent additional factors in `unaffected_isolates`.
- Use `rationale` to identify the trust stores, verifier configurations, sign-in settings or deployment relationships inspected. Reach is about trust, not the number of algorithm-name matches.

Look for shared private roots, identity-provider/token signing keys, release/package/image signing roots, device-management trust, broadly privileged deploy identities, and password-reset mail domains. Every confirmed vulnerable finding needs this analysis before prioritization.

## Severity bands and ranking

Apply these bands to confirmed vulnerable findings and store the result in `analysis.priority` with a one-sentence `analysis.rationale`: **critical = P0**, **high = P1**, **medium = P2**, **low = P3**, **informational = P4**. Organizational strategy overrides these defaults where explicitly supplied.

**Critical (P0), exceptional:** a confirmed quantum-vulnerable key/trust migration unit requiring emergency PQC replacement/rotation because of active compromise, key exposure, or a comparable immediate migration trust failure. Conventional compromise or key exposure without a quantum-vulnerable migration unit is outside this report. Quantum vulnerability alone never justifies critical, and blast radius alone never promotes a finding to critical.

**High (P1), kept deliberately small:**

- Classical-only key exchange or public-key encryption protecting main traffic or stored data in the default deployed configuration.
- A secret encrypted only to a classical public key on an otherwise unencrypted default link.
- Widely pinned/installed long-lived signing keys and trust anchors in generally available features that relying parties cannot replace without acting themselves; preview-only cases are at most medium.

**Medium (P2):**

- High cases requiring non-default settings, optional components or particular deployments.
- Hybrid-preferring transport with classical fallback; classical-only secondary database, cache, mail, directory, cluster or outbound links.
- Signatures/credentials/certificates trusted for months or years and cached signing keys that can rotate in place.
- Download/update verification and third-party supply-chain signing keys.
- A key weaker than the current product default still in use: at least medium and ahead of comparable keys of its purpose.

**Low (P3):** short-lived login/session/access tokens, handshake authentication and user keys; a missing PQ option or non-default classical-only setting; key-generation commands and build-time checksum verification. **Informational (P4):** already hybrid or post-quantum.

A hard-coded algorithm alone does not raise severity, and the algorithm name alone decides nothing. Rate each fact independently. Unobservable external termination, services or administrator-supplied keys remain `needs_validation` records with a provisional band in the open-question rationale; they rank below confirmed records of that band and never become first merely because they are unknown.

Apply blast radius after the base band: low becomes medium for shared or organization-wide reach; medium becomes high only for organization-wide reach. Record the base band, adjustment and reach in the rationale. Unknown reach raises nothing and needs validation. Blast-radius adjustment stops at high/P1; wider reach sorts first within a band.

Rank higher bands first, then on-by-default before optional, confidentiality before signatures, more relying parties and longer lifetimes, confirmed before unconfirmed, and in-tree before external. If strategy explicitly sets `ranking: smaller_keys_first`, insert smaller `cryptography.key_size` first among same-role ties immediately after the default/optional tie-break; never move a record across bands, and disclose that ranking in the report.

## Threat profiles

Record the selected `threat_profile` and ranking in `run-metadata.json`, session evidence and the report narrative:

- `accelerated` (default): use the bands as written, including high priority for widely pinned long-lived signing roots. This is a prioritization choice, not a claim about a particular December 2026 algorithm advance.
- `harvest-first`: prioritize confidentiality strictly first; lower high/P1 signature findings to medium/P2 while retaining `base_level: high` and `adjusted_by_threat_profile: true` in the rationale. Do not change the underlying evidence or original band rationale.

The lead applies the profile exactly once after merging agent records to avoid double adjustment. Signatures still migrate before forgery becomes practical; harvest-first changes sequencing, not the requirement to assess every finding.

## Key size

Record every confirmed vulnerable key size in existing `cryptography.key_size`: modulus bits for RSA/DH/DSA and curve size for elliptic curves (256 for P-256, X25519 and Ed25519). Omit it when evidence does not establish size and identify where size is selected; do not invent a value. Key size never changes classical quantum-vulnerable classification. When NSS/CNSA policy is explicitly in scope, independently flag policy-review parameters: elliptic curves other than P-384/P-521, EdDSA, deprecated DH groups and RSA keys under 3072 bits. Outside that policy scope, do not label Ed25519, X25519, P-256, RSA keys under 3072 bits or other classical algorithms generically `advisory_weak_*`; their quantum-vulnerability classification remains as defined above. Policy flags require an explicit verified parameter and applicable policy, do not establish current compromise, and do not make P-384/P-521 or RSA-3072+ quantum-safe. Validators reject classical-only migration targets. Put any interim larger-key decision in `recommendation.stopgap`, label it **stopgap** wherever reported, retain the real target/blocker, and keep the finding open.

## Final algorithm standards

| Purpose | Standard | Selection guidance |
| --- | --- | --- |
| KEM | [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM-512/768/1024. Default to ML-KEM-768 when practical, policy-compliant, and supported by the exact protocol. |
| General signatures | [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA-44/65/87. Select by policy, size, performance, and protocol/verifier support. |
| Stateless hash-based signatures | [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) | SLH-DSA where its size/performance profile fits. |
| Specialized firmware/software signatures | [SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final) | LMS/HSS or XMSS/XMSSMT only with reuse-proof state across retry, rollback, clone, failover and restore. |
| KEM implementation safety | [SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final) | Preserve key lifecycle, validation, failure, RNG and side-channel requirements. |

FN-DSA and HQC remain non-final in the guidance snapshot; check the [NIST project](https://csrc.nist.gov/projects/post-quantum-cryptography/) before use. An algorithm standard does not establish protocol support or CAVP/CMVP validation for the active module/configuration. ML-KEM-768 and ML-DSA-65 are common protocol-profile choices, but organizational policy and exact peer support control selection; name applicable policies such as CNSA 2.0 only when in scope.

Post-quantum keys, ciphertexts and signatures are larger. For example, ML-DSA-65 has a 1,952-byte public key and 3,309-byte signature under RFC 9964, versus a 64-byte Ed25519 signature. Measure token, header, cookie, database, QR, DNS, MTU and hardware limits before recommending a change.

## Protocol and serialization profiles

| Protocol/profile | Published reference | Exact guidance |
| --- | --- | --- |
| TLS 1.3 hybrid | [RFC 10024](https://www.rfc-editor.org/info/rfc10024/) | `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`. Pre-standard Kyber draft groups are obsolete. Authentication remains separate. |
| TLS hybrid framework | [RFC 9954](https://www.rfc-editor.org/info/rfc9954/) | Preserve encoding, ordering, transcript binding, KDF/combiner and failure behavior. |
| SSH hybrid | [RFC 10042](https://www.rfc-editor.org/info/rfc10042/) | `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`. Published as Informational, not Standards Track. Check implementation support. |
| OpenSSH | [OpenSSH PQ guidance](https://www.openssh.com/pq.html) | `sntrup761x25519-sha512` is default from 9.0; `mlkem768x25519-sha256` was added in 9.9 and is default from 10.0; 10.1 warns about non-PQ key exchange. Check the installed version. |
| IKEv2 multiple key exchange | [RFC 9370](https://www.rfc-editor.org/info/rfc9370/) | Use negotiated multiple key exchanges and exact peer/library support; do not invent transforms. |
| JOSE/COSE signatures | [RFC 9964](https://www.rfc-editor.org/info/rfc9964/) | ML-DSA-44/65/87 `alg` values and `AKP` key type. Check token/header/cookie/database limits and verifier support. |
| X.509 ML-DSA | [RFC 9881](https://www.rfc-editor.org/info/rfc9881/) | ML-DSA certificate/CRL identifiers. This does not prove public-WebPKI or TLS client support. |
| X.509 ML-KEM | [RFC 9935](https://www.rfc-editor.org/info/rfc9935/) | ML-KEM subject-public-key identifiers. It is not a drop-in replacement for TLS authentication. |
| KEM in CMS | [RFC 9936](https://www.rfc-editor.org/info/rfc9936/) | Use the CMS profile and recipient interoperability evidence. |

Standalone `MLKEM768`/`MLKEM1024` TLS support remains draft in the guidance snapshot. Do not confuse it with final RFC 10024 hybrid groups. RFC 10024 groups require TLS 1.3; a TLS 1.2-only peer must first gain TLS 1.3 support. Hybrid key establishment does not migrate certificate authentication. OpenSSH's guidance still limits PQ support to key agreement rather than SSH host/user signatures; keep those signatures recorded with ecosystem blockers. Verify DTLS, QUIC, STARTTLS, SAML/XML Signature, DKIM, S/MIME, WireGuard and other protocols independently rather than applying TLS or SSH profiles by analogy. No PQ DKIM or S/MIME standard is asserted in this snapshot.

Use only a hybrid named by the protocol standard or installed library. Never design a new combiner, concatenation, KDF or message layout. Where no supported standard hybrid/PQ format exists, use `wait_for_ecosystem` or agree on a format migration with every consumer.

## Migration approaches

Set `recommendation.approach` to the applicable controlled value and preserve crypto-agility through configuration where practical:

| Approach | Use when |
| --- | --- |
| `enable_hybrid` | Supported software only needs a hybrid enabled or preferred. |
| `add_pq_alongside_classical` | Publish/accept both for signatures or formats, transition producers/readers, then retire classical separately. |
| `replace_with_pq` | A closed system can change both ends together. |
| `upgrade_dependency` | A newer library, runtime or base image supplies the target. |
| `change_configuration` | An operated system exposes the target setting. |
| `vendor_request` | Only the vendor can provide the change; track the request, answer and review date. |
| `increase_symmetric_strength` | A thorough-review symmetric finding requires it. |
| `retire` | The cryptographic use is unnecessary. |
| `wait_for_ecosystem` | No usable standard or implementation exists; name the required ecosystem change and observable review trigger. |
| `accept_risk` | Only an explicit human decision, never the default recommendation. |

Prefer the smallest maintained change that reaches the target. Identify readers before writers and the oldest verifier. Plan introduction and later classical removal separately. Measure key/signature/ciphertext sizes, header/database/MTU limits, CPU, memory and latency before claiming feasibility.

## Symmetric and hash strength

Shor's algorithm does not apply to symmetric ciphers or hashes; Grover provides at most quadratic brute-force speedup. NIST category 1 uses AES-128 as its reference, and NIST has not announced AES-128 deprecation, although stricter organizational policy may require more.

Default work-list runs omit symmetric/hash-only records and state that exclusion in one report line. In a thorough run or explicit request, use `symmetric_review` and low/medium prioritization for:

- Symmetric keys below 128 bits and DES, 3DES or RC4 anywhere; these are classically weak.
- MD5 or SHA-1 in signatures, certificates, untrusted-data integrity or password storage.
- AES-128/other 128-bit keys protecting long-lifetime data when policy requires 256-bit keys. Without such policy, mention the general consideration once instead of recording every use.

Do not record MD5/SHA-1 used only as non-security checksums or cache keys, and do not record AES-256, ChaCha20-Poly1305, SHA-256 or stronger merely for being present. Continue to inspect any asymmetric wrapping or trust dependency separately.

## Primary sources

| Topic | Source |
| --- | --- |
| ML-KEM | [NIST FIPS 203, 13 August 2024](https://csrc.nist.gov/pubs/fips/203/final) |
| ML-DSA | [NIST FIPS 204, 13 August 2024](https://csrc.nist.gov/pubs/fips/204/final) |
| SLH-DSA | [NIST FIPS 205, 13 August 2024](https://csrc.nist.gov/pubs/fips/205/final) |
| Transition schedule | [NIST IR 8547 final, October 2026](https://csrc.nist.gov/pubs/ir/8547/final) |
| NIST project, HQC and Falcon | [NIST PQC project](https://csrc.nist.gov/projects/post-quantum-cryptography), [HQC selection](https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption) |
| Symmetric reference | [NIST PQC FAQ](https://csrc.nist.gov/projects/post-quantum-cryptography/faqs) |
| LMS/XMSS | [NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final) |
| KEM implementation safety | [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final) |
| TLS hybrid | [RFC 9954](https://datatracker.ietf.org/doc/rfc9954/), [RFC 10024](https://datatracker.ietf.org/doc/rfc10024/) |
| SSH hybrid | [RFC 10042](https://datatracker.ietf.org/doc/rfc10042/), [OpenSSH PQ](https://www.openssh.com/pq.html) |
| IKEv2 multiple exchanges | [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html) |
| ML-DSA in JOSE/COSE | [RFC 9964](https://datatracker.ietf.org/doc/rfc9964/) |
| DKIM | [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376.html), [RFC 8463](https://www.rfc-editor.org/rfc/rfc8463.html); no PQ standard verified |
| S/MIME | [RFC 8551](https://www.rfc-editor.org/rfc/rfc8551.html); no PQ standard verified |
| ML-DSA/ML-KEM in X.509 | [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html), [RFC 9935](https://datatracker.ietf.org/doc/rfc9935/) |
| KEM in CMS | [RFC 9936](https://www.rfc-editor.org/info/rfc9936/) |
| CNSA 2.0 | [NSA CNSA 2.0 algorithms](https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF); linked, not universally applied |
| CBOM | [CycloneDX 1.6 JSON](https://cyclonedx.org/docs/1.6/json/), [CBOM capability](https://cyclonedx.org/capabilities/cbom/) |
| December 2026 statements | [CISA joint statement](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities), [Anthropic joint statement](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography) |
