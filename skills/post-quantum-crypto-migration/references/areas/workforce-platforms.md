# Workforce platform discovery

**Scope:** Outside the software-factory default scope. Retained for backward-compatible reference only; do not schedule this lane for a software-factory run.

Use for employee SSO, email, devices/MDM, password managers, chat, documents/drive, issue tracking, HR, office/remote-access networks and other workforce SaaS. These systems often hold organization-wide trust roots even when no repository exists.

## Procedure

1. Build the system list from identity-provider application catalogs, MDM inventory, procurement records, onboarding documentation and public DNS where authorized. Record unavailable sources in coverage output.
2. For SSO, identify SAML/OIDC signing keys, token encryption, application verifiers, device credentials and every dependent application. Follow password-reset and recovery trust paths.
3. For email, inventory sending domains/selectors and DKIM public keys, S/MIME/PGP use, certificate issuance and mail transport. Do not invent PQ targets for DKIM, S/MIME or XML Signature without current standards and product support.
4. For laptops/MDM/security agents, identify enrollment/device certificates, accepted update/configuration signatures and management TLS. Symmetric disk encryption itself is not a Shor-vulnerable finding; inspect asymmetric recovery-key wrapping and attestation.
5. For password managers and workforce SaaS, identify SSO, vault-key sharing/wrapping, customer-managed keys, signed webhooks, exports/backups and retention. Do not read vault entries, messages, documents or personnel records.
6. For every shared signing key/root, record dependent and isolated systems in `analysis.trust_impact`. Link provider-controlled work to `external-providers.md`.
7. Use existing read-only connectors and metadata only. Never sign in as another person, try credentials, or open content to classify cryptography.
8. Partition independent business systems, IdP tenants, mail domains and MDM fleets into bounded background tasks under `../resilience.md`. Share IdP catalogs, procurement inventories and cached public metadata rather than repeating organization-wide enumeration.
9. Stream external-provider products, email/network endpoints, retained exports, device/firmware constraints and signing trust paths to the applicable lane immediately. Do not contact a vendor, probe a third-party hostname or read user content to complete a handoff.
10. Checkpoint system-owner mapping, unavailable catalogs, unverified applications/devices and provider evidence status. Missing HR, mailbox or content access is not required for crypto classification and must not become a pretext to collect it.
11. Include recovery and administrative trust paths: break-glass accounts, recovery certificates/keys, delegated administrators, device re-enrollment and backup/restore verifiers. Record public metadata and ownership without inspecting personal recovery material.

## Validation gate

- Label runtime observation, configuration review, provider documentation and external attestation accurately; workforce runbooks and screenshots are not runtime proof.
- Name the accountable IT/security/mail/device administrator for each verification gap.
- A system without verifiable cryptographic usage remains a coverage unit, not a finding.
- No secrets, recovery keys, mailbox/chat/document/vault contents or HR records are collected.
- Reconcile catalogued, assessed and unresolved systems per owner; an IdP catalog alone is not proof that every listed integration actually uses the observed algorithm.
- Every provider, network, data, device or identity handoff names the exact workforce system, source and accountable administrator.
