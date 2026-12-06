# Network and communications discovery

**Category:** Runtime and connectivity.

Use for internal and external service connectivity beyond the domain/TLS lane: service-to-service mTLS, SSH, VPN/IPsec, messaging, database and RPC transports, DNSSEC, remote administration and application-layer secure channels. Runtime infrastructure owns the resource definition; this lane owns protocol negotiation and peer compatibility. Use `../tls-discovery.md` for normal domain/endpoint TLS work and read `../../assets/cryptographic-profiles.md`.

## Procedure

1. Inventory load balancers, API gateways, ingress/egress, service meshes, sidecars, internal listeners, bastions, VPN concentrators, clusters, queues, brokers, databases, caches, RPC frameworks and remote-management paths from authorized configuration and service catalogs.
2. Record both peers, listener/transport/port, protocol/version, authentication and key establishment separately. Include client offers and server acceptance: hybrid success does not prove classical-only fallback is disabled.
3. For TLS/QUIC/DTLS, follow the exact current protocol profile and `../tls-discovery.md`; never infer the negotiated group from a TLS 1.3 cipher suite. For STARTTLS, record downgrade/plaintext behavior separately where authorized and protocol-safe.
4. For SSH and IKEv2/IPsec, inspect exact KEX, host/peer authentication and supported hybrid profiles; do not reuse TLS group names. When authorized, use `../scripts/scan-ssh.cjs <host[:port]> --out <run-dir>/evidence/infrastructure/ssh/<host>.json` followed by `../scripts/validate-artifacts.cjs ssh <result.json>`. It disables agent/default identities and password prompts, captures actual KEX and public host-key fingerprints, and records unsupported/DNS/timeout outcomes without authentication or raw debug logs. If the existing OpenSSH tools are unavailable, preserve an unsupported coverage gap rather than installing a scanner. For other VPNs and secure channels, verify the actual protocol and implementation rather than assuming a PQC option exists. Evaluate pre-shared keys only as a carefully governed `stopgap` for specific controlled links where the protocol and policy support them, never as a universal replacement for scalable public-key infrastructure or a PQ target.
6. Cover Kafka, AMQP, MQTT, gRPC, database drivers, LDAP/LDAPS, cluster control planes and internal webhook/API transports. Distinguish transport protection from message-level encryption/signing and route the latter to application, data or identity ownership as appropriate.
7. Inspect DNSSEC signing and validation separately from DNS resolution and encrypted DNS transport. Record zone-signing/key-signing keys, registrars/parent DS publication, validators and rollover constraints; do not infer DNSSEC from an A/AAAA response.
8. Record static peer pins, allowlists, fixed group lists, unsupported legacy clients and protocol-specific downgrade behavior.
9. Map every security association and connection leg: client-to-edge, edge-to-origin, site-to-site, administrator-to-host, ingress-to-service and service-to-database. Do not infer end-to-end protection from the first or best-configured hop. Capture authorized negotiated-algorithm telemetry for actual associations where available and keep capability probes distinct from real traffic. Active probes require confirmed scope and conservative limits; failed or unsupported handshakes remain coverage gaps, not proof of absence.

Partition independent protocols, clusters, listener families and authorized endpoint shards under `../resilience.md` and the lead's endpoint registry. Stream certificate, identity, data and device candidates in checkpoints; rate-limit per network/provider and continue unrelated protocols after a failed or unsupported handshake.

## Validation gate

- Name the protocol, listener/client pair, evidence level and observed/configured algorithm; a port number or library import is insufficient.
- Do not apply TLS assumptions to SSH, IPsec, messaging, DNSSEC or custom protocols.
- Never perform brute-force negotiation, credential tests, disruptive network scans or unauthorized third-party probes. SSH probing must use `BatchMode`, no agent/default identities, no password prompts and no private-key files; `PreferredAuthentications=publickey` with `/dev/null` is only a protocol probe, not authentication evidence.
- Coordinate shared endpoint/certificate evidence through the lead's single-owner registries and preserve separate key-establishment and authentication records.
- Reconcile every mapped connection leg and peer with observed, configured, telemetry-covered and unresolved states; unknown telemetry coverage is not evidence of classical-only traffic or PQ protection.
