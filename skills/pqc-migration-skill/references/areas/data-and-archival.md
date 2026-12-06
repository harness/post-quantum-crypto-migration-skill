# Data, storage and archival discovery

**Category:** Data and artifact protection.

Use for software-factory source/artifact archives, build caches, registries, release metadata, application databases, backups, snapshots, exports, deployment state and retained ciphertext. This lane owns persisted-data confidentiality and reader/writer compatibility; runtime infrastructure retains ownership of the underlying cloud/resource configuration, while identity and trust retains ownership of signing trust paths. Read `../../assets/cryptographic-profiles.md` and the finding schema.

## Procedure

1. Inventory data stores, backup/archive products, exports and replication/ETL paths from authorized catalogs and configuration. Record region, residency, retention/legal hold, oldest retained copy, third-party exposure and restoration requirements without opening payloads.
2. Distinguish symmetric bulk encryption from quantum-vulnerable public-key operations. AES/provider-managed symmetric encryption alone is not a Shor-vulnerable finding; identify RSA/ECC/ECDH wrapping, envelope encryption, sealed boxes, PGP/age/JWE, key hierarchy and the exact wrapping key consumer.
3. Cover application/client-side encryption, database/TDE integrations, object-store bucket/key policy, snapshot and backup export, portable media, offline archives and disaster-recovery copies. A live primary store may be migrated while retained exports remain exposed.
4. For signed dumps, manifests, audit logs and archives, identify signer, verifier, key distribution, archival-verification lifetime and every oldest deployed reader. Coordinate with `identity-and-trust.md` rather than creating a duplicate signature finding.
5. Record serialized algorithm identifiers, key IDs, ciphertext/signature formats, fixed-size fields, compression/container constraints and all readers/writers. Determine whether existing ciphertext can remain readable during rollout and whether rewrapping is possible without payload re-encryption.
6. Assess harvest-now-decrypt-later from actual exposure and confidentiality lifetime. Record unknown retention or access history explicitly; do not assume a managed KMS makes retained client-side ciphertext safe.
7. Produce a migration unit for each compatible reader/writer/key-hierarchy boundary. Planning must cover dual-read/write where supported, rewrap/re-encryption batches, restore drills, garbage collection of old keys/ciphertext and verification that no required historical copy became unreadable.
8. Prefer rewrapping over bulk re-encryption only when the old DEK is available inside the trusted key boundary and the format can represent the new standardized wrapper. Re-encrypt when the data cipher is weak, keys are compromised or the format requires it. Never retire old wrapping keys until every required backup, replica, export, disaster-recovery and rollback copy is readable under the new hierarchy; retaining every old wrapper leaves residual exposure.
9. Record irreversible residual exposure explicitly: migration cannot recall ciphertext, public keys, signatures or backups an adversary already copied. Retention reduction and verified deletion can reduce future collection/exposure but cannot make an attacker's existing copy safe.

Partition independent data platforms, regions, backup products and retention classes into bounded tasks under `../resilience.md`. Stream key-hierarchy, network, identity and vendor candidates in checkpoints with completed/remaining store counts; inaccessible stores or unsupported formats remain scoped gaps while other datasets continue.

## Validation gate

- Cite the exact store/dataset class, key hierarchy, algorithm/purpose and live/configured usage; a KMS key or encrypted-volume setting alone does not prove public-key wrapping.
- Never read plaintext datasets, private keys, recovered secrets, backup contents or sensitive rows/objects merely to classify cryptography.
- Unknown retention, reader or restore coverage remains a discovery/coverage lead with an accountable data owner.
- Share the resource and signing evidence with infrastructure/identity lanes, but keep one primary tracking record and no duplicate findings.
