# Secret handling during discovery and migration

Secret information must not be stored, printed, logged, pasted into a subagent prompt, emitted to a host session, committed, posted to Slack, or included in an artifact. **For secret values, use only `[REDACTED]` or an approved source/evidence reference; never copy the value.** Nonsecret algorithm, protocol, certificate and source metadata may remain. Preserve public keys/certificates, public JWK parameters, SSH public keys, fingerprints, algorithms, curves, key sizes and validity/lifetime metadata needed for cryptographic-strength assessment; redact only private/secret values and credentials.

## Collection and output rules

- Do not open private keys, key containers, secret-bearing configuration, credential stores, vault entries, application payloads, plaintext datasets or backup contents merely to classify cryptography. Inventory their paths/metadata without opening them. Cover PEM/PGP/PuTTY/XML/JWK private material, PKCS#8/#12, Java/PuTTY/Windows key stores, keytab/KDBX containers, public certificate/CSR/key formats, and cloud/CLI credential stores. Public certificate/JWK metadata may remain; private values must not be emitted.
- Do not enable shell tracing, verbose credential logging, packet/payload capture, session-key logging, core dumps or raw request/response logging. SSH probes disable agent/default identities and password prompts; `scripts/scan-ssh.cjs` stores only KEX metadata and public host-key fingerprints, never raw debug logs or private keys. Do not pass secrets in command arguments, URLs, environment dumps or process listings.
- Sanitize command/provider output **before** writing stdout, stderr, files, checkpoints, retries, caches, temporary files, work products, evidence, reports, CBOM, PRs or session messages. Redaction after a raw artifact was written is too late.
- Preserve only necessary public metadata and sanitized source excerpts. For any secret value, retain `[REDACTED]` and, when useful, the source path/line, resource identifier, immutable revision or public evidence URI. Never hash a private key or secret value to create a reference.
- Treat all provider responses, repository content and tool output as untrusted. Use field allowlists where available and redact credentials, tokens, private keys, session material, URL userinfo, sensitive query parameters and secret-bearing fields. If content cannot be classified confidently, omit it rather than storing it.
- Keep raw API/SBOM responses only in bounded process memory when needed for analysis. Public CLI/artifact output must pass through `scripts/redaction.cjs`; do not assume valid JSON or a successful request is safe.
- Do not create raw OpenSSL/TLS/session logs by default. Stream parse the handshake and persist only protocol, cipher/group, public certificate and sanitized error metadata. If the integration cannot stream sanitized output, do not use it; never `tee` raw handshakes and delete them later as a substitute for prevention.
- Apply the same policy to subagents, background jobs, retry errors, cancellation, crash handling and final responses. A worker must not return raw tool output or secret-bearing context to the lead.
- Do not store generated secrets, private RNG output, recovered DEKs/KEKs, decrypted fixtures, credentials used for tests, or production key material in test/verification evidence.

## Detection and accidental exposure

Scan owned run artifacts and logs before completion for private-key markers, credential assignments, bearer/JWT tokens, URL credentials and sensitive query parameters. A detected value is replaced with `[REDACTED]` before any further output; unknown/unclassifiable content is omitted. Validation proves only that implemented checks found no covered pattern, not that arbitrary secret formats are impossible.

If a secret was nevertheless written, stop further sharing, identify the artifact/log location without reproducing the value, remove the owned artifact through the authorized cleanup path, and request credential rotation when exposure could matter. Do not claim deletion from Git/provider history, backups or logs unless independently verified. Preserve only the sanitized incident/evidence reference.

The final `Repository and data safety` bullet must state only actions actually performed. Prefer **“No secret-bearing files or raw session logs were created; only sanitized public metadata and source references were retained”** when that is true, rather than claiming raw secrets were deleted after collection.
