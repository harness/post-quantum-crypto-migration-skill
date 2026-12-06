'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');

const script = path.join(__dirname, 'find-crypto-mention.cjs');

test('crypto mention CLI help prints usage without scanning', () => {
  for (const flag of ['--help', '-h']) {
    const result = spawnSync(process.execPath, [script, flag], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /^Usage: node find-crypto-mention\.cjs <source-root>/);
  }
});

test('crypto mention scanner covers pattern families and libraries without exposing secrets', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-crypto-mentions-'));
  const output = path.join(root, 'mentions.json');
  try {
    fs.mkdirSync(path.join(root, 'src'), { recursive: true });
    fs.mkdirSync(path.join(root, 'node_modules'), { recursive: true });
    fs.mkdirSync(path.join(root, 'vendor'), { recursive: true });
    fs.mkdirSync(path.join(root, 'dist'), { recursive: true });
    fs.writeFileSync(path.join(root, 'vendor/pqc.go'), 'var group = "X25519"\n');
    fs.writeFileSync(path.join(root, 'dist/bundle.js'), 'const algorithm = "RSA";\n');
    fs.mkdirSync(path.join(root, 'keys'), { recursive: true });
    fs.writeFileSync(path.join(root, 'src/mentions.txt'), [
      'RSA-2048',
      'ECDSA P-256',
      'X25519',
      'Ed25519',
      'Diffie-Hellman',
      'ssh-dss',
      'TLSv1.2',
      'KexAlgorithms',
      'jwt.sign(payload)',
      'SAML rsa-sha256',
      'cert-manager',
      'RSA_2048',
      'cosign sign-blob',
      'IKEv2',
      'id-token: write',
      "require('axios')",
      'DKIM',
      'ML-KEM',
      'SHA-1',
      'generateKeyPair',
      'KeyPairGenerator.getInstance',
      'Signature.getInstance',
      'RSA-OAEP',
      'publicKeyPins',
      'HPKE',
      'secp256k1 wallet',
      'SecureRandom'
    ].join('\n') + '\n');
    fs.writeFileSync(path.join(root, 'package.json'), '{"dependencies":{"jsonwebtoken":"1.0.0","@noble/curves":"1.0.0"}}\n');
    fs.writeFileSync(path.join(root, 'requirements-dev.txt'), 'cryptography\npyjwt\n');
    fs.writeFileSync(path.join(root, 'app.csproj'), '<Project><PackageReference Include="System.Security.Cryptography" /></Project>');
    fs.writeFileSync(path.join(root, 'settings.yaml'), 'api_key: supersecretvalue # TLSv1.2\n');
    fs.writeFileSync(path.join(root, 'src/secrets.js'), 'const api_key = "supersecretvalue"; // RSA\nconst note = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; // RSA\n');
    fs.writeFileSync(path.join(root, 'src/endpoints.js'), 'fetch("https://app.harness.io:443/v1");\nfetch("https://app.harness.io:443/v1");\nconst issuer = "https://login.example.com";\n');
    fs.writeFileSync(path.join(root, '.env'), 'PRIVATE_KEY=do-not-read\n');
    for (const name of ['.aws/credentials', '.docker/config.json', '.config/gh/hosts.yml', '.kube/config', '.git-credentials', '.pgpass', 'service-account-prod.json']) {
      fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
      fs.writeFileSync(path.join(root, name), `do-not-read-${name}\n`);
    }
    fs.writeFileSync(path.join(root, 'keys/id_rsa'), 'do-not-open\n');
    fs.writeFileSync(path.join(root, 'keys/cert.pem'), 'do-not-open\n');
    for (const name of ['server.p7b', 'private.p8', 'legacy.jceks', 'id_ed25519_sk', 'database.kdbx', 'token.keytab', 'client.ppk', 'public.asc']) {
      fs.writeFileSync(path.join(root, 'keys', name), `do-not-open-${name}\n`);
    }
    fs.writeFileSync(path.join(root, 'src/embedded.txt'), '-----BEGIN PRIVATE KEY-----\ndo-not-scan-RSA\n-----END PRIVATE KEY-----\n');
    fs.writeFileSync(path.join(root, 'node_modules/ignored.js'), 'RSA\n');

    const result = spawnSync(process.execPath, [script, root, '--out', output], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    const report = JSON.parse(fs.readFileSync(output, 'utf8'));
    const ids = new Set(report.mentions.map(mention => mention.pattern_id));
    for (const id of [
      'rsa', 'ecdsa', 'ecdh', 'eddsa', 'dh', 'dsa', 'tls-config', 'ssh-config',
      'token-signing', 'saml-xmlsig', 'certificates', 'kms-hsm', 'code-signing',
      'vpn', 'release-and-identity', 'network-client', 'corporate-systems',
      'post-quantum', 'symmetric-hash-review', 'crypto-api', 'key-lifecycle',
      'signature-verification', 'key-wrapping', 'pki-trust', 'key-agreement-hpke',
      'blockchain-wallet', 'password-randomness'
    ]) assert.ok(ids.has(id), `missing ${id}`);

    assert.ok(report.libraries.some(item => item.ecosystem === 'npm' && item.name === 'jsonwebtoken'));
    assert.ok(report.libraries.some(item => item.ecosystem === 'npm' && item.name === '@noble/curves'));
    assert.ok(report.libraries.some(item => item.ecosystem === 'pypi' && item.path === 'requirements-dev.txt' && item.name === 'cryptography'));
    assert.ok(report.libraries.some(item => item.ecosystem === 'nuget' && item.path === 'app.csproj' && item.name === 'System.Security.Cryptography'));
    assert.ok(report.mentions.some(item => item.path === 'vendor/pqc.go'));
    assert.ok(!report.mentions.some(item => item.path === 'dist/bundle.js'));
    assert.ok(report.key_files.some(item => item.path === 'keys/id_rsa' && item.status === 'not_opened'));
    assert.ok(report.key_files.some(item => item.path === 'keys/cert.pem' && item.status === 'not_opened'));
    for (const name of ['server.p7b', 'private.p8', 'legacy.jceks', 'id_ed25519_sk', 'database.kdbx', 'token.keytab', 'client.ppk', 'public.asc']) {
      assert.ok(report.key_files.some(item => item.path === `keys/${name}` && item.status === 'not_opened'), `missing key/certificate inventory: ${name}`);
    }
    assert.ok(report.key_files.some(item => item.path === 'src/embedded.txt' && item.status === 'private_key_marker_not_scanned'));
    assert.ok(report.skipped_files.some(item => item.path === '.env'));
    for (const name of ['.aws/credentials', '.docker/config.json', '.config/gh/hosts.yml', '.kube/config', '.git-credentials', '.pgpass', 'service-account-prod.json']) {
      assert.ok(report.skipped_files.some(item => item.path === name && item.reason === 'Secret-bearing filename; not opened.'), `missing secret-file exclusion: ${name}`);
    }
    assert.ok(!report.mentions.some(item => item.path.includes('node_modules') || item.path === 'src/embedded.txt'));

    const serialized = JSON.stringify(report) + result.stdout + result.stderr;
    assert.ok(!serialized.includes('supersecretvalue'));
    assert.ok(!serialized.includes('do-not-read'));
    assert.ok(!serialized.includes('do-not-open'));
    assert.ok(!serialized.includes('do-not-read-'));
    assert.ok(!serialized.includes('do-not-scan-RSA'));
    assert.ok(!serialized.includes('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'));
    assert.ok(report.mentions.some(item => item.path === 'settings.yaml' && item.excerpt.includes('[REDACTED]')));
    assert.ok(report.mentions.every(item => item.excerpt.length <= 200));
    const firstMention = report.mentions[0];
    assert.match(firstMention.mention_id, /^[0-9a-f]{16}$/);
    assert.match(firstMention.source_sha256, /^[0-9a-f]{64}$/);
    assert.ok(['source', 'documentation', 'test_fixture', 'vendored', 'generated'].includes(firstMention.context));
    assert.equal(report.mentions.find(item => item.path === 'vendor/pqc.go').context, 'vendored');
    assert.equal(report.mentions.find(item => item.path === 'src/mentions.txt').context, 'documentation');
    assert.equal(report.mentions.find(item => item.path === 'vendor/pqc.go').source_sha256, crypto.createHash('sha256').update('var group = "X25519"\n').digest('hex'));
    const appDomain = report.domains.find(item => item.hostname === 'app.harness.io');
    assert.equal(appDomain.port, 443);
    assert.equal(appDomain.status, 'needs_validation');
    assert.equal(appDomain.ownership, 'unknown');
    assert.equal(appDomain.sources.length, 2);
    assert.ok(report.domains.some(item => item.hostname === 'login.example.com'));
    assert.equal(report.metrics.domain_candidate_count, 2);
    assert.ok(report.metrics.files_read > 0);
    assert.ok(report.metrics.files_scanned > 0);
    assert.ok(report.metrics.files_with_mentions > 0);
    assert.ok(report.metrics.pattern_counts.rsa > 0);

    const generatedOutput = path.join(root, 'generated-mentions.json');
    const generatedResult = spawnSync(process.execPath, [script, root, '--out', generatedOutput, '--include-generated'], { encoding: 'utf8' });
    assert.equal(generatedResult.status, 0, generatedResult.stderr);
    const generatedReport = JSON.parse(fs.readFileSync(generatedOutput, 'utf8'));
    assert.equal(generatedReport.options.include_generated, true);
    assert.ok(generatedReport.mentions.some(item => item.path === 'dist/bundle.js'));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('crypto mention scanner suppresses additional private-key formats while retaining public key and certificate leads', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-private-material-formats-'));
  const output = path.join(root, 'mentions.json');
  try {
    fs.writeFileSync(path.join(root, 'pgp.txt'), '-----BEGIN PGP PRIVATE KEY BLOCK-----\nsecret-pgp-material\n-----END PGP PRIVATE KEY BLOCK-----\n');
    fs.writeFileSync(path.join(root, 'putty.txt'), 'PuTTY-User-Key-File-3: ssh-ed25519\nsecret-putty-material\n');
    fs.writeFileSync(path.join(root, 'xml.txt'), '<RSAKeyValue><D>secret-xml-material</D></RSAKeyValue>\n');
    fs.writeFileSync(path.join(root, 'private-jwk.json'), '{"kty":"RSA","d":"secret-jwk-material","alg":"RS256"}\n');
    fs.writeFileSync(path.join(root, 'public-jwk.json'), '{"kty":"EC","crv":"P-256","x":"public-coordinate"}\n');
    fs.writeFileSync(path.join(root, 'public.crt'), 'public-certificate-not-opened\n');
    const result = spawnSync(process.execPath, [script, root, '--out', output], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    const report = JSON.parse(fs.readFileSync(output, 'utf8'));
    for (const file of ['pgp.txt', 'putty.txt', 'xml.txt', 'private-jwk.json']) {
      assert.ok(report.key_files.some(item => item.path === file && item.status === 'private_key_marker_not_scanned'), `missing private-material suppression: ${file}`);
      assert.ok(!report.mentions.some(item => item.path === file), `private-material mention leaked: ${file}`);
    }
    assert.ok(report.mentions.some(item => item.path === 'public-jwk.json' && item.excerpt.includes('public-coordinate')));
    assert.ok(report.key_files.some(item => item.path === 'public.crt' && item.status === 'not_opened'));
    const serialized = JSON.stringify(report) + result.stdout + result.stderr;
    for (const secret of ['secret-pgp-material', 'secret-putty-material', 'secret-xml-material', 'secret-jwk-material', 'public-certificate-not-opened']) assert.ok(!serialized.includes(secret));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('crypto mention scanner covers additional algorithm, protocol, trust and data-plane scenarios', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-expanded-crypto-mentions-'));
  const output = path.join(root, 'mentions.json');
  try {
    fs.writeFileSync(path.join(root, 'scenarios.txt'), [
      'ElGamal',
      'EC_GROUP brainpoolP256r1',
      'diffie-hellman-group14-sha256',
      'rsa.GenerateKey',
      'DTLS QUIC mTLS STARTTLS EAP-TLS',
      'BEGIN PUBLIC KEY "crv": "P-256" sk-ssh-ed25519@openssh.com',
      'CMS SignedData PAdES RFC3161',
      'DNSKEY RRSIG',
      'Secure Boot UEFI firmware signing',
      'TPM2 remote attestation',
      'SPIFFE Envoy',
      'WebAuthn passkey',
      'OCSP crlDistributionPoints',
      'OPAQUE SPAKE2',
      'NTRU FrodoKEM Classic McEliece',
      'ChaCha20-Poly1305 Streebog',
      'getRandomValues RAND_bytes yescrypt',
      'security.protocol ssl.truststore sslmode'
    ].join('\n') + '\n');
    const result = spawnSync(process.execPath, [script, root, '--out', output], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    const report = JSON.parse(fs.readFileSync(output, 'utf8'));
    const ids = new Set(report.mentions.map(mention => mention.pattern_id));
    for (const id of [
      'elgamal', 'ecc-api', 'dh-groups', 'key-generation', 'transport-protocols',
      'public-key-formats', 'document-signing', 'dnssec', 'firmware-trust',
      'hardware-trust', 'service-mesh', 'user-authentication', 'pki-revocation',
      'pake', 'pq-additional', 'symmetric-additional', 'randomness-additional',
      'messaging-data-plane'
    ]) {
      assert.ok(ids.has(id), `missing expanded scenario ${id}`);
      assert.ok(report.metrics.pattern_counts[id] > 0, `missing expanded scenario metric ${id}`);
    }
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('crypto mention scanner preserves regex escapes for standalone names and API calls', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-regex-escapes-'));
  const output = path.join(root, 'mentions.json');
  try {
    fs.writeFileSync(path.join(root, 'standalone.txt'), [
      'ECC',
      'rsa.GenerateKey',
      '"crv": "P-256"',
      'CMS',
      'AVB',
      'TPM2',
      'CRL',
      'PAKE',
      'NTRU',
      'SIKE',
      'SM4'
    ].join('\n') + '\n');
    const result = spawnSync(process.execPath, [script, root, '--out', output], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    const report = JSON.parse(fs.readFileSync(output, 'utf8'));
    const expected = ['ecc-api', 'key-generation', 'public-key-formats', 'document-signing', 'firmware-trust', 'hardware-trust', 'pki-revocation', 'pake', 'pq-additional', 'pq-additional', 'symmetric-additional'];
    for (const [index, patternId] of expected.entries()) {
      assert.ok(report.mentions.some(mention => mention.path === 'standalone.txt' && mention.line === index + 1 && mention.pattern_id === patternId), `missing ${patternId} at standalone line ${index + 1}`);
    }
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('crypto mention scanner does not apply NSS policy flags without NSS scope', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-advisory-flags-'));
  const output = path.join(root, 'mentions.json');
  try {
    fs.writeFileSync(path.join(root, 'algorithms.txt'), [
      'RSA-2048',
      'RSA-3072',
      'ECDSA P-256',
      'ECDSA P-384',
      'ECDSA P-521',
      'Ed25519',
      'diffie-hellman-group1-sha1',
      'ffdhe2048',
      'modp1024',
      'RSA modulusLength: 2048',
      'RSA with unspecified modulusLength'
    ].join('\n') + '\n');
    const result = spawnSync(process.execPath, [script, root, '--out', output], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    const report = JSON.parse(fs.readFileSync(output, 'utf8'));
    assert.ok(report.mentions.length > 0);
    assert.ok(report.mentions.every(item => !item.advisory_flags));
    assert.ok(!JSON.stringify(report).includes('advisory_weak_'));

    const { advisoryFlags } = require('./advisory-flags.cjs');
    assert.deepEqual(advisoryFlags('RSA-2048 P-256 Ed25519 diffie-hellman-group1-sha1'), []);
    assert.deepEqual(advisoryFlags('RSA-4096 P-384 P-521 ffdhe3072', { nss: true }), []);
    assert.deepEqual(advisoryFlags('RSA with unknown size', { nss: true }), []);
    const scopedCodes = new Set(advisoryFlags('RSA-2048 P-256 Ed25519 diffie-hellman-group1-sha1', { nss: true }).map(flag => flag.code));
    assert.deepEqual(scopedCodes, new Set(['nss_policy_rsa_key', 'nss_policy_curve', 'nss_policy_eddsa', 'nss_policy_dh_group']));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('crypto mention scanner filters domain candidates by hostname and TLD', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-domain-filter-'));
  const output = path.join(root, 'mentions.json');
  const script = path.join(__dirname, 'find-crypto-mention.cjs');
  try {
    fs.writeFileSync(path.join(root, 'endpoints.js'), [
      'fetch("https://app.harness.io/v1");',
      'fetch("https://other.example.com/v1");',
      'fetch("http://192.168.1.10/status");',
      'fetch("https://app.harness.io.evil.com/v1");',
      'fetch("https://service.invalidtld/v1");'
    ].join('\n'));
    const result = spawnSync(process.execPath, [script, root, '--out', output, '--tld', 'harness.io'], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    const report = JSON.parse(fs.readFileSync(output, 'utf8'));
    assert.deepEqual(report.domains.map(item => item.hostname), ['app.harness.io']);
    assert.deepEqual(report.options.tlds, ['harness.io']);
    assert.equal(report.metrics.domain_candidate_count, 1);
    assert.equal(report.metrics.domain_candidate_evaluated_count, 5);
    assert.equal(report.metrics.domain_candidate_excluded_count, 4);
    assert.ok(report.excluded_domains.some(item => item.hostname === 'other.example.com' && item.reason === 'outside_tld_filter'));
    assert.ok(report.excluded_domains.some(item => item.hostname === 'app.harness.io.evil.com' && item.reason === 'outside_tld_filter'));
    assert.ok(report.excluded_domains.some(item => item.hostname === '192.168.1.10' && item.reason === 'not_a_domain_name'));
    assert.ok(report.excluded_domains.some(item => item.hostname === 'service.invalidtld' && item.reason === 'not_a_domain_name'));

    const unfilteredOutput = path.join(root, 'unfiltered.json');
    assert.equal(spawnSync(process.execPath, [script, root, '--out', unfilteredOutput], { encoding: 'utf8' }).status, 0);
    const unfiltered = JSON.parse(fs.readFileSync(unfilteredOutput, 'utf8'));
    assert.ok(unfiltered.domains.some(item => item.hostname === 'other.example.com'));
    assert.ok(!unfiltered.domains.some(item => item.hostname === '192.168.1.10'));
    assert.ok(!unfiltered.excluded_domains.some(item => item.reason === 'outside_tld_filter'));

    const multiOutput = path.join(root, 'multi.json');
    assert.equal(spawnSync(process.execPath, [script, root, '--out', multiOutput, '--tld', 'example.com', '--tld', 'harness.io'], { encoding: 'utf8' }).status, 0);
    assert.equal(JSON.parse(fs.readFileSync(multiOutput, 'utf8')).domains.length, 2);
    const invalid = spawnSync(process.execPath, [script, root, '--out', output, '--tld', 'https://user:secret-domain-password@invalid'], { encoding: 'utf8' });
    assert.notEqual(invalid.status, 0);
    assert.ok(!invalid.stderr.includes('secret-domain-password'));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('crypto mention scanner infers domains only from repository package identity', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-reverse-package-'));
  const output = path.join(root, 'mentions.json');
  const script = path.join(__dirname, 'find-crypto-mention.cjs');
  try {
    fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({ name: 'io.harness.pqc' }));
    fs.writeFileSync(path.join(root, 'Reverse.java'), [
      'package io.harness.pqc;',
      'import com.github.example.Library;',
      'class Reverse {}'
    ].join('\n'));
    fs.writeFileSync(path.join(root, 'Apache.java'), 'package org.apache.commons;\n');
    fs.writeFileSync(path.join(root, 'pom.xml'), '<project><groupId>org.eclipse.jetty</groupId></project>');
    fs.writeFileSync(path.join(root, 'build.gradle'), "group = 'org.springframework.boot'\n");
    fs.mkdirSync(path.join(root, 'vendor'));
    fs.writeFileSync(path.join(root, 'vendor/Vendor.java'), 'package com.github.vendor;\n');
    const result = spawnSync(process.execPath, [script, root, '--out', output], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    const report = JSON.parse(fs.readFileSync(output, 'utf8'));
    for (const hostname of ['harness.io', 'apache.org', 'eclipse.org', 'springframework.org']) {
      assert.ok(report.domains.some(item => item.hostname === hostname), `missing inferred ${hostname}`);
    }
    assert.ok(!report.domains.some(item => item.hostname === 'github.io'));
    assert.ok(!report.excluded_domains.some(item => item.reason === 'hosted_package_namespace'));
    const harness = report.domains.find(item => item.hostname === 'harness.io');
    assert.ok(harness.sources.some(item => item.extraction === 'reverse_package' && item.path === 'Reverse.java'));
    assert.ok(harness.sources.some(item => item.extraction === 'package_name' && item.path === 'package.json'));
    const apache = report.domains.find(item => item.hostname === 'apache.org');
    assert.ok(apache.sources.some(item => item.extraction === 'reverse_package' && item.path === 'Apache.java'));

    const filteredOutput = path.join(root, 'filtered.json');
    assert.equal(spawnSync(process.execPath, [script, root, '--out', filteredOutput, '--tld', 'harness.io'], { encoding: 'utf8' }).status, 0);
    const filtered = JSON.parse(fs.readFileSync(filteredOutput, 'utf8'));
    assert.deepEqual(filtered.domains.map(item => item.hostname), ['harness.io']);
    assert.ok(filtered.excluded_domains.some(item => item.hostname === 'apache.org' && item.reason === 'outside_tld_filter'));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('crypto mention scanner preserves JSON escaping after redacting quoted Go errors', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-crypto-mentions-json-'));
  const output = path.join(root, 'nested/mentions.json');
  try {
    fs.writeFileSync(path.join(root, 'public.go'), [
      'package public',
      'var ErrNotECPrivateKey = errors.New("Key is not a valid ECDSA private key")',
      'func parse(key any) {',
      ' switch key.(type) {',
      ' case *ecdsa.PrivateKey:',
      '  println("public type switch")',
      ' }',
      '}'
    ].join('\n') + '\n');
    const result = spawnSync(process.execPath, [script, root, '--out', output], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    const report = JSON.parse(fs.readFileSync(output, 'utf8'));
    assert.equal(report.mentions.length, 2);
    assert.ok(report.mentions.some(item => item.excerpt.includes('ErrNotECPrivateKey')));
    assert.ok(report.mentions.some(item => item.excerpt.includes('case *ecdsa.PrivateKey:')));
    assert.ok(report.mentions.every(item => !item.excerpt.includes('supersecretvalue')));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('crypto mention scanner records directory-entry budget truncation', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-crypto-mentions-limit-'));
  const output = path.join(root, 'mentions.json');
  try {
    fs.writeFileSync(path.join(root, 'one.js'), 'RSA\n');
    fs.writeFileSync(path.join(root, 'two.js'), 'ECDSA\n');
    const result = spawnSync(process.execPath, [script, root, '--out', output, '--max-files', '1'], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    const report = JSON.parse(fs.readFileSync(output, 'utf8'));
    assert.ok(report.limitations.some(item => item.includes('Stopped after 1')));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('crypto mention scanner skips vendored and untracked files when requested', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-path-controls-'));
  const script = path.join(__dirname, 'find-crypto-mention.cjs');
  try {
    fs.mkdirSync(path.join(root, 'src'), { recursive: true });
    fs.mkdirSync(path.join(root, 'vendor'), { recursive: true });
    fs.mkdirSync(path.join(root, 'dist'), { recursive: true });
    fs.writeFileSync(path.join(root, 'src/app.js'), 'RSA\n');
    fs.writeFileSync(path.join(root, 'src/untracked.js'), 'Ed25519\n');
    fs.writeFileSync(path.join(root, 'vendor/lib.js'), 'X25519\n');
    fs.writeFileSync(path.join(root, 'dist/generated.js'), 'ECDSA\n');
    assert.equal(spawnSync('git', ['init', '--quiet', root], { encoding: 'utf8' }).status, 0);
    assert.equal(spawnSync('git', ['-C', root, 'add', 'src/app.js', 'vendor/lib.js', 'dist/generated.js'], { encoding: 'utf8' }).status, 0);

    const output = path.join(root, 'mentions.json');
    const result = spawnSync(process.execPath, [script, root, '--out', output, '--skip-vendored', '--tracked-only'], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    const report = JSON.parse(fs.readFileSync(output, 'utf8'));
    assert.deepEqual(report.mentions.map(item => item.path), ['src/app.js']);
    assert.equal(report.options.skip_vendored, true);
    assert.equal(report.options.tracked_only, true);
    assert.ok(report.skipped_files.some(item => item.path === 'vendor/' && item.reason.includes('--skip-vendored')));
    assert.ok(report.skipped_files.some(item => item.path === 'src/untracked.js' && item.reason.includes('--tracked-only')));

    const generatedOutput = path.join(root, 'generated.json');
    assert.equal(spawnSync(process.execPath, [script, root, '--out', generatedOutput, '--skip-vendored', '--tracked-only', '--include-generated'], { encoding: 'utf8' }).status, 0);
    const generated = JSON.parse(fs.readFileSync(generatedOutput, 'utf8'));
    assert.ok(generated.mentions.some(item => item.path === 'dist/generated.js'));
    assert.ok(!generated.mentions.some(item => item.path === 'src/untracked.js' || item.path === 'vendor/lib.js'));

    const untrackedOutput = path.join(root, 'untracked-allowed.json');
    assert.equal(spawnSync(process.execPath, [script, root, '--out', untrackedOutput, '--skip-vendored'], { encoding: 'utf8' }).status, 0);
    assert.ok(JSON.parse(fs.readFileSync(untrackedOutput, 'utf8')).mentions.some(item => item.path === 'src/untracked.js'));

    const nonGit = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-not-git-'));
    try {
      fs.writeFileSync(path.join(nonGit, 'app.js'), 'RSA\n');
      const rejected = spawnSync(process.execPath, [script, nonGit, '--out', path.join(nonGit, 'out.json'), '--tracked-only'], { encoding: 'utf8' });
      assert.notEqual(rejected.status, 0);
      assert.match(rejected.stderr, /requires an available Git checkout/);
    } finally { fs.rmSync(nonGit, { recursive: true, force: true }); }
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('crypto mention scanner rejects a missing source directory', () => {
  const result = spawnSync(process.execPath, [script, '/nonexistent', '--out', '/tmp/unused-mentions.json'], { encoding: 'utf8' });
  assert.notEqual(result.status, 0);
});
