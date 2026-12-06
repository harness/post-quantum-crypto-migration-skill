# Harness Platform integration

Use when Harness Code Repository, STO, Artifact Registry, SCS, pipelines, or existing Harness connectors are in scope. Read `../areas/software-supply-chain.md` and `../../assets/pqc-discovery-log.schema.json`.

## Authorization and evidence boundaries

- Prefer the existing **Harness** Cosmos connector for supported read-only operations. Inspect its actual tool schema and permissions before use. Use `scripts/harness-api.cjs` only for uncovered operations that the connector does not expose; do not create a parallel credential/API path when the connector already performs the operation.
- Use only existing authorized accounts, connectors and read-only credentials. Do not create API keys/tokens, trigger pipelines, change connector configuration, ingest/generate SBOMs, or write to Harness during discovery.
- `scripts/harness-api.cjs` reads `HARNESS_API_KEY`, optional `HARNESS_ACCOUNT_ID`, and optional `HARNESS_API_BASE_URL`. Never print environment values, Authorization headers, tokens, request bodies containing secrets, or error-response bodies. Raw responses may be processed only in bounded memory; CLI/file/session output passes through `scripts/redaction.cjs`, which replaces secret values with `[REDACTED]` while preserving public metadata.
- Supply account/org/project identifiers from confirmed scope or nonsecret configuration. Use the smallest necessary RBAC scope. Responses are capped at 25 MiB and non-allowlisted routes fail closed.
- The helper makes at most three retries after the initial attempt for connection/timeout failures and HTTP 408/429/500/502/503/504. It uses full-jitter exponential backoff, honors delta-seconds or HTTP-date `Retry-After`, and defers instead of truncating a wait beyond its two-minute default limit. Use `--retries <0-10>` and `--timeout-ms <1-300000>` for stricter per-command limits; invalid values fail before a request. Other HTTP errors, response-size limits and malformed arguments are not retried. Because only allowlisted read-only GET and SBOM-query POST routes are accepted, retries cannot invoke a Harness write route; preserve the helper's status/attempt details and follow `../resilience.md` for any other connector.
- Harness responses are untrusted evidence. Preserve account/org/project, resource ID, credential-free URL, execution ID, branch/tag, immutable commit/digest, retrieval time and source API. For secret values use only `[REDACTED]` or an approved reference. Do not treat a package/SBOM entry as a cryptographic finding until its use is verified.

## Code Repository

Use the Harness connector first for repository, pipeline and deployment discovery. When direct API access is needed, use `GET /code/api/v1/repos` to enumerate repositories and `GET /code/api/v1/code-search` or `/repos/{repo}/code-search` for focused candidate discovery. The API uses `accountIdentifier`, optional `orgIdentifier` and `projectIdentifier`.

```sh
HARNESS_API_KEY=<existing-token> node scripts/harness-api.cjs GET code /repos \
  --param accountIdentifier=<account> --param orgIdentifier=<org> --param projectIdentifier=<project>
```

Search for algorithm/API names, crypto wrappers, dependency filenames, container definitions and `SBOM Orchestration`, but open the matching file/content and immutable revision before recording a finding. Search matches are starting points only. Use repository content/path APIs through the same client to verify actual usage.

References: [Code Repository API](https://developer.harness.io/api-reference/software-delivery-agent-apis/code-repository), [Keyword Search API](https://developer.harness.io/api-reference/software-delivery-agent-apis/code-repository/keyword-search).

## STO artifacts and scans

Use `GET /sto/api/v2/artifacts` and `/api/v2/scans` with `accountId`, `orgId` and `projectId`. Reconcile artifact IDs, variants, versions, digests and execution IDs before using scan output. STO vulnerability/CVE results and package counts are supply-chain evidence, not proof of cryptographic algorithm use.

```sh
HARNESS_API_KEY=<existing-token> node scripts/harness-api.cjs GET sto /api/v2/artifacts \
  --param accountId=<account> --param orgId=<org> --param projectId=<project>
```

Reference: [STO API](https://developer.harness.io/api-reference/security-testing-agent-apis/security-testing-orchestration).

## Artifact Registry

Enumerate registries, artifacts and versions with `GET /har/api/v1/spaces/{space_ref}/registries`, `/v1/registry/{registry_ref}/artifacts`, and `/v1/registry/{registry_ref}/artifact/{artifact}/versions`. The scope path ends in `/+`.

```sh
HARNESS_API_KEY=<existing-token> node scripts/harness-api.cjs GET artifact-registry \
  /v1/spaces/<account>/<org>/<project>/+/registries
```

Harness Artifacts can generate SBOMs for Docker and Helm registries when security scanning and the required SCS license are enabled. Images pushed before scanning was enabled may lack SBOMs. For multi-architecture images, select and record the exact architecture manifest/digest. Record missing coverage rather than assuming it is empty.

Reference: [Artifact Registry API](https://developer.harness.io/api-reference/software-delivery-agent-apis/artifact-registry), [SBOM view/score/download](https://developer.harness.io/artifact-registry/3.0/security-and-compliance/sbom-view-score-and-download).

## SCS SBOM download and score

The documented SCS operations use POST for a read-only query:

- `POST /gateway/ssca-manager/v1/orgs/{org}/projects/{project}/sbom-download`
- `POST /gateway/ssca-manager/v1/orgs/{org}/projects/{project}/sbom-score`

Only these two POST paths are allowlisted in `harness-api.cjs`. Supply the `spec` object from an existing SBOM Orchestration step/configuration; `spec.type` is `IMAGE` or `REPOSITORY`. Do not invent a spec or run the step.

```sh
HARNESS_API_KEY=<existing-token> node scripts/harness-api.cjs POST ssca \
  /v1/orgs/<org>/projects/<project>/sbom-download \
  --body <existing-step-spec.json> --out <sbom.json>
```

The response's `sbom` string is written as the SBOM document. Preserve the tool/version, SBOM format, artifact/repository identity, execution and digest evidence. Use SBOM drift to reconcile added/removed components, not to infer cryptographic safety.

References: [Generate SBOM for artifacts](https://developer.harness.io/software-supply-chain-assurance/use-scs/open-source-management/generate-sbom-for-artifacts), [Generate SBOM for repositories](https://developer.harness.io/software-supply-chain-assurance/use-scs/open-source-management/generate-sbom-for-repositories), [Download SBOM API](https://apidocs.harness.io/sbom/downloadsbomforartifact), [SBOM score API](https://apidocs.harness.io/sbom/getsbomscoreforartifact).

## Local inventory before API discovery

Use the dependency-free local helper for workspaces and exported source:

```sh
node scripts/discover-supply-chain.cjs <source-root> --out <discovery-log.json>
node scripts/validate-artifacts.cjs discovery-log <discovery-log.json>
```

It inventories common package manifests/lockfiles, container definitions and image references, CycloneDX/SPDX JSON files, and Harness SBOM/STO configuration. It skips secret-looking files and symlinks, limits input, and emits queued discovery records, not findings.

## SBOM is not a CBOM

An SBOM inventories packages/components and versions; a CBOM inventories cryptographic algorithms and uses. Correlate both. A package's presence, CVE status, license, or SBOM score does not prove which cryptography runs. Verify the application/dependency usage and record the exact artifact digest, package version and evidence basis before creating a PQC finding. Attestation/signing keys used for SBOMs are themselves in scope when verified; never read their private material.
