# Delivery pipeline and release-system discovery

**Category:** Build and delivery.

Use for CI/CD controllers and runners, build farms, deployment systems, artifact promotion, release signing, package publication and environment provisioning. This lane owns the `delivery_pipeline` migration unit; software supply-chain owns dependency resolution, identity and trust owns signing trust paths, and runtime infrastructure owns the underlying compute. Read `../../assets/cryptographic-profiles.md` and the finding schema.

## Procedure

1. Inventory hosted/self-hosted CI/CD, controller/runner versions, ephemeral and persistent runners, build caches, artifact repositories, deployment controllers, release automation and promotion environments. Record immutable revision/configuration and the accountable platform owner.
2. Cover pipeline-to-cloud workload identity, OIDC token signing/verification, runner/controller mTLS, webhook verification, repository/deploy credentials, deployment approvals and environment attestations. Record issuer, verifier, key source and trust lifetime.
3. Trace source commit/tag through build, provenance/SBOM generation, artifact/image/package signing, registry storage, promotion, deployment admission and deployed verification. Identify every signer and verifier, including admission controllers and offline/downstream consumers.
4. Record signing key custody, HSM/KMS/hosted signer use, keyless signing and transparency/log verification where present. A workflow using a hosted signer establishes the requested operation, not the actual algorithm; obtain provider/product evidence.
5. Inspect update frameworks, plugin/action/extension distribution, runner and agent auto-updates, build-tool wrappers and deployment-agent updates. Record embedded verification keys, rollback protection and oldest deployed updater.
6. Record long-lived provenance, attestations and signed release artifacts whose verification must survive key rotation and product upgrades. Coordinate archival-verification coverage with `data-and-archival.md`.
7. Identify pipeline algorithm allowlists, serialized metadata formats, fixed-size fields, cache/trust-store propagation, disconnected runners and rollback requirements. Never trigger a pipeline, publish an artifact or change deployment policy for discovery.

Partition independent CI systems, runner fleets, registries and deployment platforms under `../resilience.md`. Stream domains, dependencies, signing keys, retained evidence and vendor products in checkpoints with pipeline/artifact coverage counts; failed APIs or inaccessible runners remain scoped gaps while other systems continue.

## Validation gate

- Tie each algorithm to an actual build/release/deployment path, signer and verifier; workflow syntax or package presence alone is not proof.
- Record exact controller/runner/admission/registry versions and whether evidence is configuration review, runtime observation or provider documentation.
- No pipeline triggering, artifact publication, deployment, key access or approval bypass is performed.
- Reconcile pipelines and release stages with assessed, skipped and unresolved items; preserve every downstream verifier before declaring migration feasible.
