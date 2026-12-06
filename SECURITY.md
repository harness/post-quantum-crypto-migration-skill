# Security Policy

## Supported Versions

Security fixes are applied to the current `main` branch and included in subsequent releases. Use the latest release or the current `main` branch when evaluating a fix.

## Reporting a Vulnerability

Report suspected vulnerabilities in this skill, its helper scripts, installation and packaging scripts, or GitHub workflows to **security@harness.io**. Harness's published responsible-disclosure guidance says reports receive a response within 24 hours.

Please avoid public disclosure until the maintainers have had an opportunity to investigate and address the issue.

Include the following information when available:

- Affected commit, release, and file or workflow name.
- Security impact and the conditions required to trigger it.
- A minimal reproduction using test data you own or are authorized to use.
- Any proposed mitigation or relevant logs, with secrets removed.

## Protect Sensitive Information

Do **not** include credentials, private keys, tokens, plaintext secrets, customer data, unredacted cryptographic inventories, or raw TLS/session logs in a report. Use `[REDACTED]` in place of secret values and provide only the minimum public metadata needed to reproduce the issue. See [`skills/post-quantum-crypto-migration/assets/secret-handling.md`](skills/post-quantum-crypto-migration/assets/secret-handling.md).

Vulnerabilities discovered in an audited third-party system should be reported to that system's owner. Do not send their proprietary source, configurations, inventories, or data to this project without authorization.

## Review Process

Maintainers will assess the report, reproduce the issue where possible, determine scope and severity, and coordinate any fix and disclosure timeline. Test only systems and data you own or are explicitly authorized to assess.
