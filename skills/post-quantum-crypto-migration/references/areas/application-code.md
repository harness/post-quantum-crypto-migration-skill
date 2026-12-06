# Application code and configuration discovery

**Category:** Source and dependencies.

Use for first-party source, generated/vendored code, tests, build scripts and application configuration. Read `../../assets/cryptographic-profiles.md` and the finding schema.

## Core discipline (include in every agent prompt for this domain)

```text
- Use crypto mentions only to select files to read. Deduplicate mention paths and
  read only matched files plus directly referenced supporting files needed to
  resolve the algorithm or default; never bulk-read unmatched repository files.
- Read the call that selects the algorithm, not the import. An import of a crypto
  library proves nothing about which algorithm is used.
- Follow configuration to its source. An algorithm passed as a variable is decided
  where the variable is set: a constant, a config file, an environment variable, a
  default inside a library. Record that place.
- A default is a choice. If the code calls a library without naming an algorithm,
  find the default for the installed version and record it, with the library
  documentation or source as evidence. If you cannot find it, use needs_validation.
- Tests, fixtures, examples and documentation are not production uses. Dismiss them,
  unless a test key or certificate is also used outside tests.
- Generated and vendored code is in scope only when the repository ships it. Say
  which it is.
- One record per use. A helper used from many places is one record at the helper.
```

`needs_validation` is not a finding status or confidence value: record an `unverified` discovery-log entry whose open question begins with `needs_validation`, identify the exact unresolved default and validation action, and do not create a finding until the evidence gate passes. When a band can be estimated, put it in the discovery record's `provisional_band`, not in finding severity; optional `default_enabled` and `work_item_id` preserve ranking and remediation grouping without promoting the lead to a confirmed finding.

## Procedure

1. Apply every core-discipline rule above. Cite the algorithm-selecting call, the configuration source or installed-version default, and the production/shipping path rather than an import or package name.
2. Cover every category in the repository work list below, including indirect wrappers and configuration defaults.
3. Identify readers, writers, deployed clients, stored ciphertext/signature formats and the oldest verifier. Record fixed-size database/header/cookie/protocol fields and serialization constraints.
4. Record `asset.change_authority`, evidence verification basis, algorithm/purpose, runtime/library version, data/key lifetime and trust impact. Never open private keys or secret-bearing files; record only their location if exposure is suspected.
5. Deduplicate `mentions[].path` into the exclusive source-reading queue, then partition those matched files into bounded background tasks using `../resilience.md`. Read only the small relevant regions and directly referenced supporting files needed to resolve an algorithm, configuration value or installed-version default; do not read unmatched files merely to fill the repository work list. Reuse the lead's verified checkout and crypto-mention output; do not let each worker clone the repository or rerun the same whole-repository scan.
6. Stream domain names, network listeners, persisted-encryption formats, signing trust paths, device constraints and external SDKs to their dedicated lanes in each checkpoint. Do not wait until the entire repository is scanned, and do not independently probe a discovered endpoint.
7. Return completed and remaining files/packages, unresolved defaults and unreadable/skipped files in every result envelope. One malformed file, missing package or failed test is recorded with its exact path and effect while unrelated packages continue.

## Repository work list

### Key generation and key loading

Find calls that create or import asymmetric keys, including `generateKeyPair`, `rsa.GenerateKey`, `ecdsa.GenerateKey`, `ec.generate_private_key`, `KeyPairGenerator.getInstance`, `EVP_PKEY_keygen`, and WebCrypto `generateKey` and `importKey`. Trace equivalent APIs and wrappers rather than treating this as an exhaustive name list. Record the algorithm, key size or curve, storage location, and key lifetime.

### Signing and verification

Cover token signing, request signing, webhook signatures, license files, update manifests, and document signatures. Record both signer and verifier: a verifier that accepts only one algorithm is a migration constraint even when another service performs signing. Identify algorithm allowlists, key distribution, deployed verifier versions, and archival verification requirements.

### Public-key encryption and key wrapping

Find RSA-OAEP, RSA PKCS#1 v1.5 encryption, ECIES, sealed boxes, JWE with `RSA-OAEP` or `ECDH-ES`, PGP and age file encryption, and envelope encryption where a public key wraps a data key. Determine what is encrypted, where the ciphertext goes, its confidentiality lifetime, and whether recorded or retained ciphertext is exposed to harvest-now-decrypt-later. Distinguish quantum-vulnerable public-key wrapping from symmetric bulk encryption. Route persisted stores, backups, exports and archival reader/writer coverage to [the data and archival lane](data-and-archival.md), sharing the same primary tracking record.

### Key agreement in application code

Find direct ECDH or X25519 used for end-to-end encryption, device pairing, custom secure channels, and Noise- or Signal-style protocols. Record both peers, protocol/version ownership, serialized prekeys or handshake state, and authentication. A custom protocol has no upstream to add a hybrid automatically; migration requires first-party protocol design, interoperability, and downgrade analysis rather than a library-name substitution.

### TLS and SSH clients and servers configured in code

Inspect `tls.Config`, `SSLContext`, `https.Agent`, `createServer` options, gRPC credentials, database drivers with TLS options, SSH client libraries, and equivalent wrappers. Record pinned versions, cipher suites, curves or groups, and pinned certificates or public keys. A pin to a classical key or a fixed classical curve/group list can block hybrid negotiation even when the peer supports it; preserve authentication and key establishment as separate findings when they migrate independently.

### Randomness, key storage and lifecycle

Inventory RNG/DRBG selection and failure behavior needed by planned PQC implementations, asymmetric key import/export boundaries, keystores and key rotation paths. Record only public metadata and configured providers; do not open private material. A weak RNG or lifecycle gap is migration-relevant evidence, not a reason to invent a new primitive or label symmetric password hashing as a Shor-vulnerable public-key use.

### Hard-coded algorithm identifiers in data formats

Find algorithm names or numeric identifiers stored in databases, files, message headers, API contracts, `alg` fields, key-type columns, fixed-length signature/key columns, and protocol version bytes. Record every reader and writer, deployed compatibility window, and fixed sizes or serialization limits that a larger key, ciphertext, or signature would overflow. These constraints determine migration difficulty and must flow into analysis and acceptance criteria.

### Embedded keys and certificates

Find public keys, certificates, and trust stores committed to the repository or compiled into the product, including update-verification keys and roots of trust. Record the algorithm, storage/compilation location, trusting components, rotation mechanism, and what compromise or replacement would affect. A committed private key is a separate urgent credential-exposure problem: record only its path and source revision, do not open, copy, print, hash, or validate its contents, and alert the human for credential-remediation handling without placing private material in findings or evidence.

### Blockchain and wallet code

Record secp256k1, Ed25519, and other externally mandated signature or key-agreement usage, including the network, wallet/chain compatibility, contract or protocol identifiers, and whether addresses or funds depend on the existing key. The external network decides the migration target and timing. Usually use a `wait_for_ecosystem` blocker with `analysis.disposition: deferred`, the earliest credible review date, and observable unblock conditions such as a deployed network standard and compatible wallet/verifier support; do not invent a new lifecycle disposition or a first-party migration target.

## Validation gate

- Open every cited file/line and verify the asset, algorithm/purpose and actual live/configured usage.
- Do not infer an algorithm from a variable name, import, package presence or memory.
- Do not cite tests/docs as production usage.
- A configuration claim remains `configuration_review` evidence until independently observed at runtime.
- If any part of that gate fails, record only a discovery/coverage lead with the exact verification needed.
- Reconcile scanned, skipped and unreadable file/package counts so a bounded scan cannot be mistaken for complete repository coverage.
- Confirm every cross-area candidate was emitted with source path/line, immutable revision and ownership status before completing the lane.
