# Software supply-chain and runtime discovery

**Category:** Source and dependencies.

Use for direct/transitive libraries, language runtimes, SDKs, base images and OS cryptographic packages. Read `../../assets/cryptographic-profiles.md`.

## Procedure

1. Work from lockfiles, manifest pins and image digests. Record which resolution each describes: deployed build, development/CI, or consumer resolution for a published library. A manifest range is not a resolved deployed version.
2. Identify direct and transitive cryptographic libraries, JOSE/SAML/PGP/SSH/TLS stacks, native bindings, runtime-provided TLS, cloud SDKs, forks, vendored copies and abandoned packages.
3. Link the library to a verified first-party use or default applied on its behalf. Package presence alone is a check, not a finding.
4. Establish version-specific algorithms/defaults and PQ/hybrid support from installed source, documentation, changelog or release evidence. Record URL/commit and retrieval date. Do not rely on memory.
5. Record runtime and bundled OpenSSL/BoringSSL/AWS-LC/LibreSSL/GnuTLS/NSS/OpenSSH versions where relevant. Account for system-wide crypto policy and optional features.
6. Identify shared upgrades that resolve several verified uses, peer compatibility constraints, and the first version providing the required target when evidence establishes it.
7. Use `asset.change_authority: upstream_dependency`, link related findings with `depends_on` where lifecycle ordering is required, and keep version evidence immutable where possible.
8. Use `../../scripts/discover-supply-chain.cjs <source-root> --out <discovery-log.json>` to inventory common ecosystem manifests/lockfiles, container definitions/images, CycloneDX/SPDX JSON SBOMs, and Harness supply-chain configuration. Treat these as queued starting points, not findings.
9. When Harness is available, use `../integrations/harness.md` and the allowlisted `../scripts/harness-api.cjs` client for Code Repository search/content, STO artifacts/scans, Artifact Registry inventories, and SCS SBOM download/score. Reconcile exact commits, variants, architectures and image digests.
10. Partition repositories, ecosystems, image digests and runtime families into bounded background tasks under `../resilience.md`. Cache package metadata, documentation and immutable artifacts by digest/version so shared dependencies are researched once.
11. Emit verified crypto defaults, runtime/library identities, external SDKs and bundled device/runtime dependencies to the application, infrastructure, external-provider or embedded lane immediately. Package research does not wait for all first-party usage analysis, but it never becomes a finding without that usage gate.
12. Checkpoint resolved/unresolved dependency counts, skipped registries, stale SBOMs, unsupported package formats and documentation failures. Continue other ecosystems and preserve exact retry/failover provenance.

## Runtime and artifact correlation

- Correlate manifests and SBOMs with built artifacts, image architecture/digest, installed packages, native shared libraries and deployed runtime where authorized. Development-only and consumer-resolution dependencies remain labelled separately.
- Inspect optional features, system crypto policy, dynamically loaded providers, OS packages and bundled native libraries that manifest-only inventory can miss. Record inaccessible runtime linkage as a gap.
- For each proposed upgrade, identify the maintained target version and exact algorithm/protocol support from current authoritative evidence; a latest-version number or changelog claim alone does not prove the required deployed path works.
- Group a shared dependency upgrade only where the same resolved runtime/change can remediate multiple verified uses. Preserve independent application, peer and verifier constraints.

## Validation gate

- Every stated version comes from an opened lockfile, pin, image reference or installed package and is labelled by resolution type.
- Every support/default claim cites version-specific evidence.
- Unresolved ranges, optional extras, environment markers, missing runtime evidence, stale SBOMs, and SBOMs without matching source/digest evidence remain discovery leads.
- Do not report a vulnerable library merely because it exists; verify the usage or applied default.
- Reconcile dependency/SBOM counts with resolved, runtime-correlated and skipped items; never describe a capped or manifest-only inventory as the complete deployed estate.
- Preserve exact package version, digest, retrieval time and support-source evidence in every cross-area handoff.
