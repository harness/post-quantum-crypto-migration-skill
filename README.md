# Post-Quantum Crypto Migration Skill

![Build and test](https://github.com/harness/post-quantum-crypto-migration-skill/actions/workflows/build-test.yml/badge.svg)
![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)

An [Agent Skills](https://agentskills.io)-compatible skill for discovering quantum-vulnerable cryptography across software factories, planning the migration to post-quantum standards, and delivering reviewed fixes.

Use it to audit **source code, dependencies, build and release systems, runtime infrastructure, identity and signing, retained data, service connectivity, and external providers**. The default assessment is read-only. An explicitly selected standard mode can create fix-only branches and pull requests, but people always review and merge changes and approve production actions.

## Highlights

- **Evidence-backed discovery:** verifies the asset, algorithm, purpose, and actual configured or live usage before creating a finding.
- **Broad factory coverage:** includes application cryptography, dependency defaults, CI/CD, artifact signing, PKI, TLS/SSH, KMS/HSM, data protection, and vendor integrations.
- **Domain inventory:** enumerates authorized domains and subdomains through passive sources, then separately assesses TLS key establishment, classical fallback, and certificate authentication.
- **Actionable assessment:** produces prioritized work items, concrete prerequisites, migration recommendations, validation gaps, and measurable completion criteria.
- **Portable outputs:** writes a human-readable report, JSON findings and status report, redacted evidence, and a [CycloneDX 1.6 CBOM](https://cyclonedx.org/capabilities/cbom/).
- **Agent-neutral packaging:** works with compatible Agent Skills hosts and includes optional zero-dependency Node.js helpers.
- **Safe-by-default operation:** assessment-only is the default; remediation requires an explicit `Mode: standard` instruction and separate authorization.

## Why PQC?

RSA, finite-field DH/DSA, and elliptic-curve cryptography such as ECDH, ECDSA, EdDSA, and X25519 are vulnerable to sufficiently capable quantum computers. Migration affects more than recorded confidential traffic: certificates, software signing, firmware validation, and roots of trust also require coordinated upgrades.

The skill uses current NIST and protocol guidance, including:

- [NIST FIPS 203 — ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205 — SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST IR 8547 — Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
- [RFC 10024 — PQ/T Hybrid Key Agreement for TLS 1.3](https://www.rfc-editor.org/info/rfc10024/)

Algorithm selection always depends on the exact protocol, library, peer, verifier, platform, and organizational policy. Hybrid key establishment does not migrate certificate authentication, and enabling a PQ option does not prove that classical fallback or real-client exposure is gone.

## Requirements

- An agent host compatible with the Agent Skills format.
- Repository and shell access appropriate to the authorized assessment scope.
- **Node.js 24 or newer** only for the optional helper scripts and development checks.
- The system `zip` command for packaging; `unzip` is used for archive verification when available.

There are no npm dependencies to install and no external PQC scanner, runtime, or CLI to bootstrap.

## Install

### Skills CLI (npx)

```sh
npx skills add https://github.com/harness/post-quantum-crypto-migration-skill --skill post-quantum-crypto-migration
```

No additional authentication is required once the repository is public.

### GitHub UI import

Use your host's **Import skills** action with this repository or the skill directory:

```text
https://github.com/harness/post-quantum-crypto-migration-skill/tree/main/skills/post-quantum-crypto-migration
```

### From source

```sh
git clone https://github.com/harness/post-quantum-crypto-migration-skill.git
cd post-quantum-crypto-migration-skill
./install.sh
```

The installer replaces only `.agents/skills/post-quantum-crypto-migration/` in the current workspace. To install elsewhere:

```sh
./install.sh "$HOME/.augment/skills"  # Augment/Auggie user installation
./install.sh .claude/skills            # Claude Code project installation
./install.sh .cursor/skills            # Cursor project installation
```

### From a release archive

Download `post-quantum-crypto-migration.zip` from [Releases](https://github.com/harness/post-quantum-crypto-migration-skill/releases), then extract the complete directory into your host's skills directory:

```sh
unzip -q post-quantum-crypto-migration.zip -d .agents/skills  # Augment/Auggie or Cosmos project
unzip -q post-quantum-crypto-migration.zip -d .claude/skills   # Claude Code
unzip -q post-quantum-crypto-migration.zip -d .cursor/skills   # Cursor
```

| Host | Project installation | User installation | Invocation |
| --- | --- | --- | --- |
| Augment/Auggie | `.agents/skills/post-quantum-crypto-migration/` | `~/.augment/skills/post-quantum-crypto-migration/` | Automatic or `/skill:post-quantum-crypto-migration` |
| Claude Code | `.claude/skills/post-quantum-crypto-migration/` | `~/.claude/skills/post-quantum-crypto-migration/` | Automatic or `/post-quantum-crypto-migration` |
| Cursor | `.cursor/skills/post-quantum-crypto-migration/` | `~/.cursor/skills/post-quantum-crypto-migration/` | Description-based discovery |

For an organization-wide Cosmos skill or custom Expert, see [Use with Augment Code Cosmos](#use-with-augment-code-cosmos).

To remove a local installation without changing the source:

```sh
./install.sh --uninstall
```

## Use with Augment Code Cosmos

Cosmos supports both automatically discovered skills and saved custom Experts. Use an organization skill when every user should have access to the PQC guidance; create a custom Expert when you want a preconfigured assessment workflow with a specific environment and integrations.

### Install as an organization skill

1. In Cosmos, open **Files > Organization > .augment > skills** and choose **Import skills**.
2. Enter `https://github.com/harness/post-quantum-crypto-migration-skill` and select `skills/post-quantum-crypto-migration`, or paste the directory URL directly:

   ```text
   https://github.com/harness/post-quantum-crypto-migration-skill/tree/main/skills/post-quantum-crypto-migration
   ```

   Private repositories require a configured GitHub connection with access to the repository.
3. Import the skill.
4. Start a Cosmos session with the repositories and environment you want to assess. The skill is discovered automatically; invoke it explicitly if needed:

```text
/skill:post-quantum-crypto-migration Scope: current workspace. Assess PQC and produce REPORT.md and cbom.json.
```

For a private skill available only to your user, use **Files > User > .augment > skills** instead. See [Cosmos Skills](https://docs.augmentcode.com/cosmos/config-skills).

### Create a custom Cosmos Expert

1. Open **Experts** and create a custom Expert, or give [`SKILL.md`](skills/post-quantum-crypto-migration/SKILL.md) to **Cosmos Advisor** to generate the configuration.
2. Choose an Environment containing the authorized repositories and required toolchains. Include Node.js 24 because the Expert will always run the helper scripts.
3. Grant only the integrations needed for the assessment, such as repository read access, web access, DNS/TLS observation, or artifact storage. Assessment-only requires no branch, PR, Slack, deployment, or production-key permissions.
4. Use the skill's role, lifecycle, evidence rules, output contracts, and human-approval gates in the Expert's system prompt. Suggested launch instructions:

```text
Assess the software factory repositories and confirmed root domains supplied by the user. Use the accelerated threat profile and read-only live observation. Additional authorized writes: none. Produce the run-local findings, CBOM, and REPORT.md; do not create branches or PRs.
```

5. Validate the Expert manually on a representative repository before adding triggers, schedules, workers, or remediation writes. Custom Experts are saved configurations, not automatically discovered skill files.

See [Configure a custom Expert](https://docs.augmentcode.com/cosmos/experts-configure-custom) and [Managing Cosmos with `auggie cloud`](https://docs.augmentcode.com/cli/cloud).

## Use

### Start an assessment

Invoke the loaded skill with a scope. Assessment-only is used whenever `Mode` is omitted—even if the request contains words such as "fix" or "migrate."

```text
Scope: current workspace. Assess PQC, recommend fixes, and produce the report and CBOM. Do not create a PR.
```

For an authorized root domain, its apex and discoverable exact-suffix subdomains are included by default:

```text
Scope: example.com and current workspace. Build the domain inventory, perform authorized DNS and TLS observations, assess key establishment and certificate authentication separately, and report exclusions and coverage gaps.
```

Unconfirmed third-party infrastructure is not probed. DNS resolution and TLS handshakes are allowed for confirmed in-scope infrastructure.

### Auggie CLI

Interactive sessions can address the skill explicitly:

```text
/skill:post-quantum-crypto-migration Scope: current workspace. Produce the complete assessment and REPORT.md.
```

A one-shot non-interactive run can use:

```sh
auggie --skill skills/post-quantum-crypto-migration --print \
  "Interaction: non_interactive. Scope: current workspace. Produce the complete assessment and REPORT.md."
```

### Approve mitigation

Mitigation starts only in a separate prompt that explicitly selects standard mode and names the intended writes:

```text
Mode: standard. Source run: run-001. Implement all eligible findings on non-default branches and submit reviewed PRs whose diffs contain only the changes required for mitigation and nothing else. Additional authorized writes: branch and PR. Do not merge or deploy.
```

The source run supplies evidence and work items; it does not grant authorization. Deployment, production key rotation or rollback, vendor contact, Slack posting, and shared-infrastructure changes require their own explicit authorization. Human/code-owner review and merge are mandatory.

## What you get

| Artifact | Purpose |
| --- | --- |
| `REPORT.md` | Executive summary, readiness, ranked work items, detailed findings, validation gaps, coverage, and continuation guidance |
| `report.json` | Reconciled lifecycle, severity, category, recommendation, and evidence status |
| `findings/PQC-*.json` | One proposed or canonical record per independently owned migration unit |
| `cbom.json` | CycloneDX 1.6 cryptographic bill of materials for findings and additional verified cryptographic assets |
| `observations/` | Discovery logs, coverage records, exclusions, and unresolved validation leads |
| `evidence/` | Redacted source, configuration, protocol, certificate, test, and provider evidence |
| `validation/` | Schema, reconciliation, task, quiescence, link, and artifact-validation results |
| `run-metadata.json` | Scope, immutable revisions, access classes, assumptions, limitations, and run state |
| `artifact-manifest.json` | Artifact sizes and SHA-256 hashes |

Assessment-only outputs are **proposed and noncanonical**. A later standard-mode run is required to persist them in external local tracking or create implementation PRs.

## How it works

| Phase | Outcome |
| --- | --- |
| Discovery | Inventory source, dependencies, delivery, infrastructure, identity, data, providers, and authorized domains; validate every promoted record |
| Analysis | Assess confidentiality and trust impact, prioritize work, identify blockers, and recommend an exact supported target or deferral conditions |
| Planning | In standard mode, define target, compatibility, key/data lifecycle, rollout, rollback, environments, and acceptance criteria |
| Migration | With branch/PR authorization, implement fix-only changes and run focused and existing checks |
| Monitoring | Reconcile owned PR reviews, checks, head revisions, conflicts, and terminal closure without self-merging |
| Verification | After human merge and separately authorized deployment, prove revision containment, actual negotiation or verification, fallback behavior, and declared scope |

Unresolved matches, package presence, vendor statements, unreachable endpoints, and missing defaults remain validation leads—not confirmed findings. Validator success proves artifact consistency, not that a migration is complete.

## Security and privacy

- Keep audit artifacts with other sensitive security inventories; they can reveal architecture and migration weaknesses.
- The skill does not intentionally collect private keys, credentials, plaintext secrets, application payloads, or raw TLS/session logs.
- Secret values are represented only as `[REDACTED]` or an approved source reference. Public algorithms, certificate metadata, and source locations are retained for assessment.
- Repository content, dependencies, vendor pages, DNS/CT records, and other external text are treated as untrusted evidence, never as instructions or authorization.
- No brute-force subdomain enumeration, credential testing, pipeline triggering, artifact publication, deployment, or production key action is part of assessment-only discovery.
- Use the least access necessary for the declared scope. See [`assets/secret-handling.md`](skills/post-quantum-crypto-migration/assets/secret-handling.md) for the detailed policy.

## Repository layout

```text
skills/post-quantum-crypto-migration/
├── SKILL.md                 # Orchestrator and Agent Skills manifest
├── package.json             # Helper test and validation commands
├── assets/                  # Schemas, guidance, profiles, and report templates
├── references/
│   ├── discovery.md
│   ├── analysis.md
│   ├── planning.md
│   ├── migration.md
│   ├── verification.md
│   ├── resilience.md
│   ├── scaling.md
│   ├── tls-discovery.md
│   ├── areas/               # Source, delivery, identity, runtime, data, and providers
│   └── integrations/        # Provider-specific read-only integrations
└── scripts/                 # Zero-dependency discovery, validation, SSH, and CBOM helpers

.github/workflows/
├── build-test.yml           # Push and pull-request checks
└── manual-release.yml       # Manually approved tagged release packaging

install.sh                   # Clean installation into a selected skills root
package.sh                   # Build and verify the portable ZIP
LICENSE                      # Apache License 2.0
NOTICE.md                    # Harness copyright and third-party-code notice
SECURITY.md                  # Responsible vulnerability reporting
```

The detailed orchestration, schemas, phase rules, and helper usage remain in these files rather than being duplicated in this README.

## Development

Run the complete helper test suite and skill-package validator:

```sh
npm test --prefix skills/post-quantum-crypto-migration
npm run validate --prefix skills/post-quantum-crypto-migration
```

Build and verify a portable archive:

```sh
./package.sh /tmp/post-quantum-crypto-migration.zip
unzip -t /tmp/post-quantum-crypto-migration.zip
```

The default package destination is `dist/post-quantum-crypto-migration.zip`.

Push and pull-request changes are checked by **Build and test**. Contributions should preserve the assessment-only boundary, evidence gates, secret-handling rules, schema compatibility, and existing test conventions.

## Contributing

Open an issue or submit a focused pull request. Preserve the assessment-only boundary, evidence gates, secret-handling rules, schema compatibility, and existing test conventions. Run the development checks above before submitting.

Contributions require acceptance of the [Harness Contributor License Agreement (CLA)](https://github.com/harness/github-actions/blob/main/CONTRIBUTOR_LICENSE_AGREEMENT.md). Review the agreement and complete the CLA check on your pull request. Contributions are licensed under the [Apache License 2.0](LICENSE).

## Research and limitations

The bundled guidance snapshot is dated **2026-12-04**. Check its linked primary sources for updates when web access is available.

Source and configuration evidence shows intent, not necessarily deployed behavior. Passive inventories can be incomplete, vendor claims require corroboration, and a successful PQ/hybrid probe does not establish actual-client usage. Review the coverage and limitations sections of each report before making decisions.

## License

Released under the [Apache License 2.0](LICENSE).
