# External provider discovery

**Category:** Provider integrations.

Use for code hosting, package/artifact registries, CI/CD, cloud/KMS/HSM, signing, build/deployment and other providers that supply or operate software-factory dependencies, process factory data, or sign artifacts the factory trusts.

## Procedure

1. Reconcile vendors from identity-provider application catalogs, procurement/subprocessor records, SDKs/imports, infrastructure DNS/CNAMEs, webhooks, CI/CD and secret/environment variable names only. Record source coverage and unavailable sources.
2. Identify the exact product, endpoint/integration, data flow, confidentiality lifetime, signing direction and control boundary. A generic vendor-level "quantum-safe" statement is not a finding.
3. Use product/version-specific public documents with URL and retrieval date, authorized read-only configuration/observation, or identified attestation. Distinguish **implemented**, **preview**, **beta**, **generally available**, **validated**, **enabled by default**, and **planned**; these are not interchangeable. Bind claims to exact product, version, endpoint, region, client OS/SDK, configuration and observation window, and do not convert marketing language into live proof.
4. Probe only endpoints explicitly authorized by scope and resolved-infrastructure rules. An external CNAME, vendor domain or organization-used service does not automatically expand authorization.
5. Cover endpoint key exchange/certificates, incoming and outgoing signatures, API client auth, customer-managed keys, exports/backups, SDK/agent runtime dependencies and procurement/renewal constraints.
6. Prepare product/integration-specific questionnaires for missing evidence. Do not contact the vendor unless that external write is explicitly authorized. Track no-response and unsupported products in coverage output with review dates.
7. Set `asset.change_authority: external_provider` where only the provider can change the cryptography; link runtime/client dependencies and related application findings.
8. Partition vendor products and independent integrations into bounded background tasks under `../resilience.md`. Cache authoritative product documents by immutable URL/version and retrieval date, respect source rate limits and share vendor inventory rather than repeating procurement-wide searches.
9. Stream authorized domains/endpoints, SDK/runtime dependencies, retained exports, signing trust paths and device/service constraints to their dedicated lanes immediately. A discovered vendor hostname enters ownership review, not automatic active probing.
10. Checkpoint documentation coverage, configuration access, unanswered evidence requests, unsupported products and contractual review dates. A missing document or no response remains an explicit gap while other vendors continue; do not retry contact or escalate to an external write without authorization.
11. Identify subprocessors and inherited cryptographic dependencies only from authoritative product/procurement evidence. Record contract renewal, configuration ownership, export/exit portability and customer-managed-key controls as migration constraints where established.

## Validation gate

- Each finding names the vendor product and exact endpoint/integration and has verified usage evidence.
- `provider_documentation` and `external_attestation` are not independent runtime observation.
- No vendor is classified safe or vulnerable from absence of documentation alone.
- No credentials, secret values or vendor/customer payloads are collected; no unapproved external writes or probes occur.
- Reconcile known vendor products with exact integrations assessed and unresolved; a vendor-wide claim cannot be propagated to every product without product-specific evidence.
- Every cross-area handoff retains the provider product, integration ID, data/signing direction, control boundary and authorization status.
