# Software-factory PQC readiness

Use this guide when the user asks for practical PQC readiness or wants to apply readiness-publication recommendations to a software factory. The factory includes source and dependencies, build/release systems, artifact and signing trust, deployment/runtime infrastructure, software-service connectivity, retained factory data and provider integrations. It does not schedule general workforce, enterprise estate, physical-fleet or industry-specific audit lanes.

## Map factory concerns to execution

| Factory concern | Primary lanes and phases | Required evidence/output |
| --- | --- | --- |
| Application cryptography and persisted formats | `areas/application-code.md`, `areas/data-and-archival.md`; analysis through verification | Actual algorithm-selecting call and configured default, readers/writers, data lifetime, compatible standardized target and regression evidence |
| Libraries, runtimes, images and SDKs | `areas/software-supply-chain.md`, `areas/application-code.md` | Resolved and deployed versions/digests, actual usage or applied default, maintained target and peer constraints |
| CI/CD, build and release | `areas/delivery-pipelines.md`, `areas/runtime-infrastructure.md`; planning through verification | Controller/runner/release revisions, workload identity, artifact provenance, deployment verification and rollback |
| Code, package, image and update signing | `areas/identity-and-trust.md`, `areas/delivery-pipelines.md` | Signer/key-distribution/verifier map, revocation/timestamp/transparency dependencies, oldest verifier and removal of classical trust |
| TLS and service connectivity | `tls-discovery.md`, `areas/network-and-communications.md`; analysis and verification | Every client-edge-origin/internal connection leg, separate key establishment/authentication, classical fallback and actual-traffic telemetry |
| Artifact stores and retained factory data | `areas/data-and-archival.md` | DEK/KEK/KMS/HSM hierarchy, caches/source/artifact archives/backups/exports, rewrap or re-encryption path and restore proof |
| Cloud, KMS/HSM and factory providers | `areas/runtime-infrastructure.md`, `areas/external-providers.md` | Exact product/version/endpoint/region/configuration, control boundary, validated module where required and current support evidence |
| Resource and compatibility limits | Applicable source/network/identity/data lane; planning and verification | Complete encoded-size and performance measurements across buffers, packet/transport limits, proxies, persisted fields and constrained runtimes |
| Crypto-agility and operations | All applicable lanes; planning, verification and monitoring | Versioned serialization, managed configuration, observability, repeatable replacement/revocation, incident exercises and continuing reconciliation |

## Network scope

Network auditing is explicitly included, not excluded by the factory focus. Run `tls-discovery.md` and `areas/network-and-communications.md` for authorized DNS and domain inventory; TLS, QUIC, DTLS and STARTTLS; internal/external mTLS and service mesh; SSH and VPN/IPsec; API gateway, database, cache, messaging and RPC transports; DNSSEC; and custom software-service channels. Map client-to-edge, edge-to-origin, ingress-to-service and service-to-database legs separately. Measure key establishment and authentication independently, test classical-only fallback, collect actual negotiated-traffic telemetry where authorized, and exercise ClientHello, MTU/fragmentation, TCP/QUIC, UDP, proxy/middlebox and peer-compatibility limits. Network scope never expands to unconfirmed third-party infrastructure.

Use the category mapping in `discovery.md` to schedule only these factory lanes. Audit autonomy remains per record: run all workspace, public and authorized connector work autonomously and turn only unresolved evidence into named connector, owner or provider actions. When factory source produces firmware, AI, payment, blockchain or other specialized software, assess its code, dependencies, build and release cryptography through these lanes without expanding into an enterprise or industry-estate audit.

## Convert the roadmap into runs

1. **Inventory and assess:** start in assessment-only with complete scoped factory discovery and analysis. Produce proposed findings, validation queue, ownership/coverage matrix, prioritized work items, CBOM and `REPORT.md`. Include certificate chains, long-lived confidentiality/trust and supported hybrid opportunities without implementing them.
2. **Plan and implement:** after a separate explicit standard-mode request, save plans in external local tracking and create reviewed fix-only implementation PRs for eligible findings. Include verifier-first sequencing, controlled hybrid introduction, key wrapping, revocation/rollback, degraded-network testing and recovery exercises. Never open planning, evidence or ledger PRs.
3. **Verify deployed changes:** monitor every owned implementation PR and continue eligible findings while provider or peer blockers remain. Verify each deployed revision and connection/environment independently; retire classical roots/fallback or old wrapping keys only after all required verifiers, readers, backups and rollback paths are covered.
4. **Continue factory readiness:** reconcile changing repositories, dependencies, build/release paths, peers, standards, module validation and provider support. Track new research without claiming an algorithm is broken from a headline; require current authoritative evidence and reassess affected records.

A product purchase, algorithm release, enabled checkbox, successful capability probe, open PR, merge or deployment alone is not completion evidence. Use the lifecycle destination requirements in `SKILL.md` and `verification.md`.

## Factory readiness metrics

Use `../assets/report-template.md` and actual observation artifacts to report:

- inventoried source, dependency, build/release and runtime cryptographic units with an accountable owner;
- actual observed software-service connections using approved PQ/hybrid establishment, split by classical-only and unknown for each connection leg and time window;
- required factory datasets, source/artifact archives and recoverable copies with verified quantum-resistant key protection;
- required build, release, deployment and application verifiers capable of validating the chosen PQ signatures, not merely signers able to create them;
- long-lived factory signing roots with a supported PQ upgrade/replacement path;
- critical factory-provider integrations with current, versioned and tested migration commitments;
- measured time to replace a CA chain, revoke/rotate a signing key or roll back an algorithm safely.

Every ratio needs a known nonzero denominator and matching scope/time window; otherwise report `unknown`. Never replace actual-connection metrics with supported-configuration or one-shot probe counts. Preserve the numerator, denominator, evidence IDs and coverage gaps for each metric.
