
# AI-led Organization-wide TLS Discovery

Build the broadest defensible domain inventory and test every authorized endpoint using existing AI, web, shell, network, and provider integrations. Install no custom scanner or dependency. Domain discovery is best-effort: report sources, time, failures, and blind spots instead of claiming every possible organization domain is knowable.

## Domain input semantics

When the user supplies a domain, interpret the request as **validate that domain and all discoverable subdomains beneath it**, not only the apex. Include the exact supplied name and descendants matching the exact DNS suffix (`name === supplied || name.endsWith('.' + supplied)`). Normalize case and trailing dots before comparison; never accept suffix lookalikes such as `example.com.attacker.test`. A specifically supplied hostname includes its own descendants, not its parent or sibling names. A port such as `harness.io:443` restricts the default TLS probe transport, **not** inventory scope: it still includes exact-suffix subdomains. Only explicit wording such as `apex only`, `this endpoint only`, or `no subdomains` narrows the scope; never infer `no other hosts` from a domain, URL or port. Use `../scripts/domain-scope.cjs` or equivalent normalization and preserve that distinction in run metadata and reports.

Use authoritative inventories, internal DNS, repository/cloud configuration and public CT/EASM sources to enumerate candidates; no brute-force subdomain guessing is implied. Wildcard DNS names and CT entries are candidates rather than proof of a live endpoint. Each discovered in-scope hostname proceeds to authorized DNS/TLS validation without requiring the user to name it separately. Third-party CNAME/redirect targets, unrelated domains, acquired brands and public-suffix siblings remain outside scope unless separately confirmed. Report the attempted sources, resolved/validated/excluded counts and unknown coverage rather than claiming all possible subdomains were found. Include a `Scope decisions and exclusions` section listing confirmed, out-of-scope and uncertain candidates with rationale and evidence; call out any discovery path that appears to leave the user's intended scope instead of hiding it in a count. An out-of-scope candidate can return only through explicit user confirmation or new authoritative evidence.

## ASN and organization inference

When the user supplies only an ASN (`AS12345` or `12345`) or organization identity, begin with passive candidate inference rather than asking immediately for domains or probing address space:

1. Normalize the ASN/organization identifier and resolve its likely legal/operating identity through internal asset inventories, CMDB/cloud accounts, procurement, DNS-zone/PKI/registrar records, and applicable RDAP/RIR registration data. Similar names, brands, subsidiaries and acquisitions are not automatically the same organization.
2. Gather candidate domains from authoritative zone/asset inventories, known service and repository configuration, certificate inventories, documented organization websites, and available CT/EASM sources. For an ASN, registration and BGP/RIR data may provide associated prefixes and passive DNS/PTR leads; these are network clues, not proof of domain ownership.
3. Correlate each candidate with the organization using authoritative account/zone/deployment ownership or another verifiable control relationship. Certificate organization fields, PTR names, WHOIS contacts, website claims and a shared ASN alone are insufficient. Cloud/CDN/hosting prefixes may contain unrelated tenants.
4. Record every candidate in discovery tracking with source, retrieval time, ownership evidence and disposition: confirmed in scope, needs_validation, duplicate or excluded with reason. **Write a short domain–organization association rationale for every decision**, citing registrar/zone/account/deployment/repository evidence and the relationship to the user's ASN/org/domain input. Flag suffix lookalikes, unrelated brands/acquisitions, redirects, historical names, CDN/cloud tenancy, unrelated CNAMEs, public-suffix mistakes and ambiguous organization-name matches. A heuristic that a candidate “feels” unrelated is a reason to mark `needs_validation`, never proof either way. Do not turn inference directly into a confirmed finding or probe an uncertain candidate.
5. After a domain is confirmed, apply the normal rule: include its apex and all discoverable exact-suffix subdomains, then perform authorized DNS/TLS validation on resolved in-scope infrastructure.

Passive public registration/CT/BGP metadata is evidence collection only. ASN ownership or an organization name does **not** authorize scanning every announced prefix, PTR result or inferred domain. Skip or mark unresolved candidates and identify the minimum ownership proof needed. Use mappings from related prior runs only for overlapping in-scope names after revalidation; never import mappings from unrelated runs. Disclose inference coverage and ambiguity instead of inventing domains.

## Authorization and safety

- DNS resolution and TLS handshakes are **allowed by default** for confirmed in-scope organization domains and resolved organization-owned or otherwise authorized infrastructure, in both assessment-only and standard modes. Do not ask for separate probe approval.
- Infer organization/root-domain and network scope from authoritative inventories and supplied context. Confirm ownership or existing authorization before each connection. Do not expand into acquired brands, redirects, CNAME targets, cloud providers, or third-party domains merely because discovered; skip unconfirmed infrastructure and record the coverage gap without interrupting the rest of discovery.
- Do not brute-force subdomains, request zone transfers, exploit vulnerabilities, test credentials, or scan at high rate unless separately authorized. Use conservative concurrency and timeouts and respect network restrictions.
- Follow `../assets/secret-handling.md`: never capture private keys, session secrets, plaintext application data or unredacted sensitive payloads, and never write raw OpenSSL/TLS/session logs. Stream parse output before any write and retain only TLS metadata, public certificates and sanitized errors. If sanitized streaming is unavailable, do not use that integration.
- Keep endpoint inventories, reports, evidence, findings, and ledger changes only in the external run directory. Never commit them to a target repository or open an evidence/finding/ledger PR; only authorized fix-only remediation changes use a reviewed implementation PR.

## Passive subdomain reconnaissance

Use every **readily available, authorized** passive source instead of relying on one CT provider. Do not install a recon framework, create accounts, bypass quotas or request new credentials during the run; use existing connectors, public read-only endpoints and existing API allowances. Follow each provider's current documentation, authentication, pagination and rate limits.

| Method | Candidate sources and use |
| --- | --- |
| Certificate Transparency | `crt.sh`, `ctlogs.dev`, Cert Spotter and other existing CT/EASM/certificate inventories; include SAN/CN names, precert/final-certificate distinctions where available, issuance time and source coverage. |
| Passive DNS and BGP | Available passive-DNS collections, RIR/RDAP, BGP/prefix associations and PTR history. Treat shared hosting/CDN relationships and PTR names as leads, not ownership proof. |
| Public DNS metadata | Existing cached DNS/security datasets for A, AAAA, CNAME, NS, MX, TXT, SRV, CAA and wildcard records. Zone-transfer attempts and brute-force enumeration are not passive recon. |
| Search and web indexes | Available web-search connectors for exact-domain queries, indexed `site:` results and public URL datasets. Extract exact-suffix hostnames rather than copying query claims blindly. |
| Archives and crawl datasets | Wayback Machine, Common Crawl, URLScan.io and similar available archives/crawls for historical hostnames, redirects and linked assets. Mark historical versus currently observed. |
| Public code and configuration | GitHub/GitLab/source-hosting search, package metadata, public containers, mobile/desktop configuration and published examples. Use the repository-to-domain provenance rules and never clone unrelated private content. |
| Public web artifacts | Indexed robots.txt, sitemaps, security.txt, documentation, OpenAPI specs, JavaScript/source maps, CSP/connect lists, links and well-known metadata available through caches or public datasets. Avoid active crawling at this stage. |
| Existing commercial/community sources | SecurityTrails, Shodan, Censys, VirusTotal, PassiveTotal, AlienVault OTX or similar sources only when already connected/authorized; record plan, query and coverage limits. |
| Internal passive inventories | CMDB, DNS zones, registrar/cloud accounts, PKI inventories, service catalogs, scope-related prior runs (overlapping names only) and authoritative organization documentation. These often provide higher-confidence names than public recon. |

For each candidate, store normalized hostname, parent root, all supporting sources, first/last observed times when supplied, retrieval time, historical/current status and ownership disposition. Merge duplicates and preserve independent corroboration instead of letting the last source overwrite earlier provenance. No single source is authoritative merely because it returns a name.

Run independent source queries concurrently with bounded rate limits and shared caching/deduplication. Classify and retry failures only as permitted by [the shared resilience playbook](resilience.md), preserving attempts, retry delays, failover and cursors. If a source fails or requires unavailable credentials, record it as `skipped`, `partial` or `errored` and continue others. Include a recon coverage matrix in observations showing each method attempted, result count, failures, quota limits and blind spots; “all passive methods” means all available methods attempted, never a claim that the subdomain inventory is exhaustive.

## 1. Build and reconcile the domain inventory

Use all available sources and record each candidate's source and retrieval time:

1. Authoritative asset inventories, DNS zone exports, registrar accounts, certificate inventories, and internal DNS.
2. Repository application code, configuration, environment templates, documentation, CI/CD, deployment scripts, and dependency configuration. Every hostname discovered here must enter the domain-candidate queue, be normalized and ownership-classified, and trigger the domain-and-subdomain workflow for each confirmed root exactly once; do not wait for the user to repeat it as a domain input. Link each result back to its source path and distinguish first-party, third-party and unresolved candidates before probing.
3. Helm values/templates/releases, Kustomize, Kubernetes Ingress/Gateway/API resources, Service annotations, cert-manager Certificates, service meshes, and service discovery.
4. Terraform/OpenTofu state or code and CloudFormation/CDK/Pulumi where authorized; inspect DNS records, load balancers, listeners, API gateways, CDN distributions, and certificates without copying secrets from state.
5. Cloud load balancers, API gateways, CDN/WAF, ingress controllers, egress proxies, and service catalogs through read-only authorized integrations.
6. Public Certificate Transparency logs for approved roots, including SAN/CN entries. CT names are candidates, not proof of endpoint existence or ownership.
7. HTTP redirects and CNAMEs as leads for scope review, not automatic authorization.

### Certificate Transparency failover

Use multiple CT sources when available, but do not let one unavailable provider stop discovery:

1. Start with the existing `crt.sh` integration or its JSON domain query. Cache successful responses and use them before making another request.
2. On a retryable timeout, temporary DNS failure, HTTP 408/429/500/502/503/504, or invalid/truncated JSON, follow `resilience.md`: use the default maximum of three retries after the initial attempt for transient network/API failures, but only one retry for a malformed/truncated success payload. Honor `Retry-After`, use full jitter and stop at the operation deadline. Do not retry NXDOMAIN/NODATA, 401/403, other deterministic 4xx responses or certificate errors. If `crt.sh` remains unavailable or its response remains invalid, use `ctlogs.dev`:

   ```text
   GET https://api.ctlogs.dev/v1/subdomains/<url-encoded-domain>
   ```

   Read current `https://api.ctlogs.dev/` documentation. Follow `has_next`/`next_cursor` with the `after` parameter until `has_next=false`; do not impose an arbitrary 10-page or 1,000-row stopping point. If the provider documents a hard anonymous/quota cap, preserve the cursor and partial response, mark that source `partial`, and immediately try other CT/passive sources rather than treating the inventory as complete. Resume the cursor when authorized capacity exists. The default result window is 90 days; use historical/archive access only through an existing authorized plan and disclose the actual window. Use an existing configured API key in an `Authorization: Bearer` header, never in a URL, command log, finding, or evidence artifact. If no key exists, use the currently available anonymous allowance without bypassing its cap—do not interrupt the user for credentials.
3. If `ctlogs.dev` is unavailable, incomplete, capped, or still reports `has_next=true`, use SSLMate Cert Spotter's current CT Search API and other available CT sources where available:

   ```text
   GET https://api.certspotter.com/v1/issuances?domain=<url-encoded-domain>&include_subdomains=true
   ```

   Follow its `after=<last issuance id>` pagination until an empty page. Record that this source covers its current unexpired-issuance view rather than full history. Use only existing credentials/allowances and current documentation.
4. If those sources are unavailable, use another already authorized CT/EASM/certificate-inventory integration and record its identity and coverage. If every CT source fails, record `ct_error`, preserve the last cursor and next eligible retry time, retry later only within existing authorized monitoring, and continue DNS, repository, cloud, and other discovery. Never invent results or repeatedly prompt the user.

For every provider, record request time, endpoint (without credentials), response hash, pagination completion, result count, rate-limit/errors, and coverage window. Use at least two independent passive sources when available, including a non-CT source; using only one source makes coverage partial unless no other source exists and that limitation is explicit. A capped source triggers additional sources, not a conclusion that no more subdomains exist. Reconcile providers by normalized hostname and, for certificates, SHA-256 fingerprint; preserve all source provenance. Different provider results are complementary evidence, not automatic conflicts. CT entries remain ownership/existence candidates, not proof of a live or authorized endpoint.

Normalize internationalized names to IDNA, lowercase, remove a trailing root dot, and preserve sources. Deduplicate hostname/port without losing attribution. Include non-443 ports found in authoritative configuration. Wildcards cannot be connected and do not enumerate concrete hosts.

### Inventory-to-validation reconciliation

Never bulk-exclude exact-suffix names merely because they are not the apex or came from CT. Create a discovery record and scope decision for each candidate. Repository-configured exact-suffix hosts such as an application API endpoint must enter the same queue and must not be excluded solely because the user originally named the parent domain. Perform DNS reconciliation for confirmed candidates, then apply resolved-infrastructure authorization before each TLS handshake. Use bounded sharded validation for large inventories.

Before finalizing, reconcile `candidates`, `confirmed`, `excluded`, `dns_attempted`, `tls_attempted`, `verified`, `partial`, `failed`, `errored`, and `needs_validation` counts with per-item reasons. If hundreds of exact-suffix candidates exist but only the apex was validated, investigate the exclusion/ownership logic instead of reporting a successful domain audit. Every unvalidated in-scope candidate creates or joins an explicit validation work item, and the run remains `partial` until coverage is complete or each gap has documented authorization/access rationale.

Write the current run's `evidence/infrastructure/tls/endpoints.json` with one entry per unique endpoint. In standard mode, retain any required local tracking copy as `<run-dir>/pqc/evidence/tls/endpoints.json` outside the target repository; never publish an evidence/finding PR. Assessment-only likewise uses only external run artifacts:

```json
{
  "schema_version": "1.0.0",
  "captured_at": "<UTC timestamp>",
  "sources": ["dns-zone:example.com", "helm:partner-api"],
  "limitations": ["No authorized export for the internal partner DNS zone."],
  "endpoints": [
    {"host": "api.example.com", "port": 443, "transport": "tls_tcp", "source": ["dns-zone:example.com", "helm:partner-api"]},
    {"host": "mail.example.com", "port": 25, "transport": "starttls", "source": ["terraform:prod/mail"]}
  ],
  "excluded": [
    {"name": "*.example.com", "reason": "Wildcard only; no concrete hostname."},
    {"name": "third-party.example.net", "reason": "Ownership and active-scan authorization not confirmed."}
  ]
}
```

Record exclusions and blind spots; never silently drop candidates.

## Current TLS guidance

Read this skill's `../assets/cryptographic-profiles.md`, `../assets/pqc-guidance.md`, `../assets/pqc-finding.schema.json`, and `../assets/pqc-tls-results.schema.json`, then current linked standards when available. Asset paths are relative to this playbook; disclose the guidance snapshot date offline.

- NCSC's October 2026 guidance recommends planning TLS 1.2 migration to TLS 1.3 for PQC. Do not describe a configured TLS 1.2 connection as post-quantum merely because its symmetric cipher is strong.
- RFC 10024 finalizes `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024` for TLS 1.3. Use exact final labels when supported and policy-compliant; NIST IR 8547's general default is ML-KEM-768 when practical.
- RFC 10024 obsoletes `X25519Kyber768Draft00` and `SecP256r1Kyber768Draft00`. Record pre-standard Kyber and other experimental groups explicitly; never normalize them to final ML-KEM labels.
- Standalone `MLKEM768`/`MLKEM1024` TLS support remains an IETF draft in this snapshot, even though NCSC considers it acceptable and implementations exist. Preserve that distinction in recommendation standards and confidence rather than calling it a final RFC.
- Key exchange and authentication are separate. A final hybrid group with an RSA/ECDSA certificate protects establishment with PQ/T hybrid cryptography but leaves a quantum-vulnerable certificate/signature migration finding. Public WebPKI and private PKI have different readiness constraints.
- For STARTTLS/mail, record whether negotiation failure permits unencrypted fallback; this needs protocol-specific testing and cannot be inferred from a web TLS probe. For all other transports, verify their own current standards rather than reusing TLS 1.3 assumptions.

## 2. Test every authorized endpoint

Model the complete connection path before interpreting results. Map client-to-CDN/WAF, CDN-to-origin, load-balancer-to-ingress, ingress-to-service and service-to-database legs independently, including private mTLS. Each termination is a distinct observation/finding scope with its own product, endpoint, region, configuration, peer population and revision. A hybrid edge connection says nothing about the origin or any other leg. Record authorized managed-service support by exact product, endpoint, region, client OS/SDK and configuration rather than propagating a provider-wide claim.

Use an existing authorized TLS/network integration that supports the endpoint's transport, SNI where applicable, and reports protocol, cipher, actual key-exchange group where available, and every available certificate's public-key/signature algorithms and validity. Test every in-scope endpoint and every address returned by the authorized resolver at that time. Record each address attempt separately. If no suitable integration is available, mark the endpoint `unsupported` and report a coverage gap; do not install a scanner or claim testing occurred.

Classify transport as `tls_tcp`, `starttls`, `dtls`, or `quic`. An HTTPS/TCP probe does not cover STARTTLS, DTLS, or QUIC. Never test credentials or bypass mutual-TLS authorization to make a probe succeed. Outbound-only clients may have no listening domain and require repository discovery instead.

If OpenSSL is already available and authorized, the AI may use this per-endpoint pattern (replace placeholders; never run it literally):

```sh
openssl s_client -connect '<host-or-address>:<port>' -servername '<host>' -showcerts </dev/null
```

For IPv6, use the client's supported bracketed address syntax. Use conservative timeouts and the existing tool's version. Save sanitized output metadata, not application data or raw session logs. Capture sanitized failures too. The command is optional, not a skill dependency; an equivalent existing integration is preferable when available.

Write the current run's `evidence/infrastructure/tls/results.json` conforming to `../assets/pqc-tls-results.schema.json`, using the same external-run/local-tracking boundary as the endpoint inventory. Each endpoint includes `success`, `partial`, `error`, `dns_error`, or `unsupported`; each address attempt records actual observations and the available certificate chain. Missing group/certificate fields are null, not guessed. DNS errors, timeouts, mixed address results, and unsupported transports/options are coverage gaps, not proof of absence or insecurity. Rescan transient failures when authorized and remember DNS answers can change between runs.

Never infer key exchange from a TLS 1.3 cipher suite: the cipher identifies bulk protection, not the negotiated group. Record `unknown` when the integration does not expose the group. Distinguish `classical`, `hybrid`, and `pqc` only from authoritative negotiation metadata. Certificate expiry/hostname/trust failures are recorded as verification facts, not automatically PQC vulnerabilities.

For endpoints that negotiate a hybrid group, also test an explicitly classical-only X25519 offer when authorized and supported by the client. A successful classical-only connection proves retained fallback exposure, not failure of the hybrid path; record it as a separate key-establishment migration unit and never describe the endpoint as fully migrated based only on a hybrid success. RSA/ECDSA certificate authentication remains independent of both results. If no classical-only attempt was made, report that coverage gap rather than claiming fallback was absent.

A baseline scan cannot prove support for PQC groups the client did not offer. After confirming local tool and organizational support for approved groups, run a separately labelled probe using the existing tool's group-offer capability. For an existing compatible OpenSSL client, its option is typically `-groups '<approved colon-separated list>'`; verify the actual installed version's documentation first. Record offered groups in the report. Failed PQC probes remain inconclusive until client support, DNS/network, and server configuration are distinguished. Never equate experimental names with standardized ML-KEM without authoritative protocol evidence. Prefer a supported RFC 10024 group by default rather than asking the user to choose; record alternatives only when policy, validation, peer support, or performance materially changes the selection.

### Negotiated-traffic telemetry

Where authorized read-only provider, load-balancer, service-mesh, application or network telemetry exists, collect actual negotiated key-establishment groups, certificate authentication where exposed, classical-only fallback, connection counts and observation window for each mapped leg. Segment by endpoint, region, client/peer population and deployed configuration where supported. A successful PQ probe proves capability, not that real clients use it; telemetry from actual connections supplies a different evidence type and does not prove every unobserved connection.

Reconcile total observed connections to hybrid/PQ, classical-only and unknown buckets. Calculate percentages only from a known nonzero denominator for the same leg, population and time window; otherwise report `unknown`. Preserve telemetry gaps and do not infer client populations, data sensitivity or end-to-end protection from a network scan. Link redacted metrics/query evidence separately from handshake results so readiness metrics never confuse capability with actual use.

## 3. Convert results into tracked findings

1. Preserve and hash endpoint inventory, result JSON, source summaries, exclusions, and tool versions using existing tools. Link these redacted artifacts from evidence.
2. Review every result and every certificate chain entry. Classical key exchange or a quantum-vulnerable public-key/signature algorithm is a migration candidate. Unknowns, verification failures, and handshake failures need follow-up, not automatic vulnerability claims. If no live/configured cryptographic path or certificate/group metadata was observed, keep the endpoint only in TLS results, unresolved-endpoint tracking, and coverage reports; do not create a PQC finding. A certificate verification failure with an observed chain may still be a finding because the algorithms are known. Leaf and chain migration can have different owners.
3. Create or update individual findings using `discovery.md` and the finding schema. Group endpoints only when one independently owned migration unit; otherwise one finding per endpoint/configuration. Separate certificate/signature migration from key establishment when owners or changes differ. Use titles such as `Migrate TLS certificate authentication for api.example.com` or `Migrate TLS certificate authentication for api.example.com and 2 other endpoints`, not an opaque certificate-hash prefix. Keep the complete certificate fingerprint and endpoint list in the asset/evidence fields.
4. Include host/port, inventory snapshot, observed protocol/cipher/group, certificate algorithm, sources, offered groups, and limitations in evidence. Use `unknown` for unresolved fields.
5. A shared scan artifact may support multiple findings, but every finding gets its own `PQC-...json` and history. Existing findings receive new evidence instead of duplicates.
6. Analyze confirmed candidates with `analysis.md`. Keep unsupported peer/server cases `deferred` with review dates and unblock conditions.

Finish by validating all JSON contracts, evidence links/hashes, finding states and history. Report input coverage, successful/partial/failed/DNS/unsupported counts, actionable finding IDs, exclusions, rescans needed, and external local tracking artifact paths; do not create evidence/ledger PRs.

## Assessment-only boundary

In `Mode: assessment-only`, perform the authorized inventory and TLS probes, produce noncanonical candidate discovery JSON and evidence, then invoke `analysis.md` in the same session to assess every candidate and recommend fixes. Stop after analysis/recommendations. Do not update local tracking findings/reports, invoke planning/migration/verification, create branches/PRs, start PR monitoring, or post Slack messages. Label candidate IDs proposed/not canonical, include recommendations in the noncanonical report, render Slack text as `ASSESSMENT ONLY — NOT POSTED`, and report coverage, evidence, analysis, unknowns, exclusions, and blind spots. DNS resolution and TLS handshakes remain allowed for confirmed in-scope infrastructure without separate approval; all other scope and safety limits apply.
