# Runtime infrastructure discovery

**Category:** Runtime and connectivity.

Use for deployment configuration, cloud resources, PKI, KMS/HSM, CI/CD and containers. Read `../../assets/cryptographic-profiles.md` and `../tls-discovery.md` for active TLS work. Use [network and communications](network-and-communications.md) for protocol negotiation and peer coverage, [data and archival](data-and-archival.md) for persisted ciphertext and restore compatibility, and [delivery pipelines](delivery-pipelines.md) for build/release workflows. Share resource evidence without creating duplicate primary records.

## Procedure

1. Inventory TLS termination, internal mTLS, SSH/bastions, VPN/tunnels, certificate automation/private CAs, KMS/HSM, sealed secrets, database/backup encryption, CI identity, registries and base-image crypto stacks.
2. Identify the layer controlling each choice: provider default, named security policy, infrastructure configuration, runtime flag or bundled library. Set `asset.change_authority` accordingly.
3. Configuration is intent, not production proof. Use authorized read-only observation where available; otherwise preserve `configuration_review` evidence and the exact runtime-validation gap.
4. For TLS, separate key establishment, leaf authentication and chain migration. Test every authorized address and transport; never infer the group from a cipher suite or absence from one failed handshake.
5. For SSH and IKEv2, verify their own exact hybrid profiles and peer support. Do not reuse TLS group names.
6. For KMS/HSM, list only metadata: identifier, spec, usage, origin, rotation and public fingerprint. Never export keys or read secret values. Identify asymmetric wrapping/signing uses and consumers.
7. For storage, distinguish symmetric provider encryption from public-key wrapping, sealed secrets, client-side encryption and backup/export ciphertext. Record retention and third-party exposure.
8. For shared certificates, roots and signing keys, record all relying parties and isolated systems in `analysis.trust_impact`.
9. Supply network listeners/transports, storage/key-hierarchy references and device resources to the applicable dedicated lane as soon as they are discovered; do not serialize those lanes behind completion of the infrastructure inventory.
10. Partition independent accounts, subscriptions, projects, clusters, namespaces and environments into bounded background tasks using `../resilience.md`. Apply per-cloud/provider rate limits and reuse cached immutable reads rather than issuing the same inventory call from every worker.
11. Checkpoint resource counts, failed API calls, unsupported resource types and unobserved configuration defaults. An inaccessible account or cluster creates a scoped coverage gap while other environments continue.

## Coverage checklist

- **Cloud control planes:** load balancers, API gateways, CDN/WAF, DNS zones, certificate managers, KMS/HSM, secrets managers, storage policies, backup services and organization security-policy defaults.
- **Orchestration and compute:** Kubernetes/OpenShift, service discovery, virtual machines, autoscaling images, serverless runtimes, container hosts and node/identity bootstrap configuration.
- **Delivery infrastructure:** runner/controller configuration, artifact registries, deployment targets, workload federation, environment promotion and rollback configuration. Stream this evidence immediately to the dedicated delivery-pipeline lane, which coordinates identity and supply-chain handoffs.
- **Runtime correlation:** reconcile declared resources with authorized read-only deployments, listeners, provider policy versions and actual image/runtime revisions. Configuration review without runtime access remains explicitly incomplete.
- **Ownership and change control:** identify the resource owner, managed versus self-managed boundary, source of truth, deployment path and whether changing a shared policy affects multiple findings.

Every checkpoint emits newly found roots/endpoints, certificates/trust stores, KMS key metadata, retained-data paths and device/vendor dependencies with stable source references. The lead registers each candidate before another lane probes or writes it.

## Validation gate

- Cite the resource, policy, version and evidence level for every claim.
- A missing setting requires a documented provider/version default or a coverage lead.
- No private keys, secret values, credentials, state-file secrets or application payloads are collected.
- Unsupported transports and failed observations stay in coverage output until verified.
- Reconcile discovered resources with attempted and observed resources per account/environment; an API list response alone does not establish actual cryptographic usage.
- Provider defaults and managed-service claims name the exact service, policy/version and authoritative evidence rather than relying on memory.
