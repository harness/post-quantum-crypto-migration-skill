'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { createBundle } = require('./test-helpers.cjs');

test('CBOM export uses CycloneDX cryptographic assets without private material', () => {
  const bundle = createBundle();
  try {
    bundle.finding.asset.owner = 'API platform owner';
    bundle.finding.asset.vendor = 'Example CA';
    bundle.finding.asset.expected_lifetime = 'Leaf valid 90 days';
    bundle.finding.cryptography.library = 'OpenSSL';
    bundle.finding.cryptography.library_version = '3.0';
    bundle.finding.recommendation.target = 'ML-DSA-44';
    bundle.finding.recommendation.approach = 'wait_for_ecosystem';
    fs.writeFileSync(bundle.file, JSON.stringify(bundle.finding));
    const output = path.join(bundle.root, 'cbom.json');
    const result = spawnSync(process.execPath, [path.join(__dirname, 'export-cbom.cjs'), bundle.findingsDir, '--artifact-root', bundle.root, '--out', output, '--name', 'example.test'], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    const bom = JSON.parse(fs.readFileSync(output, 'utf8'));
    assert.equal(bom.bomFormat, 'CycloneDX');
    assert.equal(bom.specVersion, '1.6');
    assert.equal(bom.components.length, 1);
    const component = bom.components[0];
    assert.equal(component.type, 'cryptographic-asset');
    assert.equal(component.name, bundle.finding.display_name);
    assert.equal(component.properties.find(p => p.name === 'pqc:finding:reference_id').value, bundle.finding.reference_id);
    assert.deepEqual(JSON.parse(component.properties.find(p => p.name === 'pqc:finding:record').value), bundle.finding);
    assert.equal(component.properties.find(p => p.name === 'pqc:crypto:algorithm').value, 'RSA-2048');
    assert.equal(component.cryptoProperties.assetType, 'algorithm');
    assert.equal(component.cryptoProperties.algorithmProperties.primitive, 'signature');
    assert.deepEqual(component.cryptoProperties.algorithmProperties.cryptoFunctions, ['keygen', 'sign', 'verify']);
    assert.equal(component.properties.find(p => p.name === 'pqc:finding:id').value, bundle.finding.id);
    assert.equal(component.properties.find(p => p.name === 'pqc:finding:confidence').value, bundle.finding.confidence);
    assert.equal(component.properties.find(p => p.name === 'pqc:finding:severity').value, bundle.finding.analysis.severity.band);
    assert.equal(component.properties.find(p => p.name === 'pqc:work_item:id').value, bundle.finding.analysis.work_item.id);
    assert.equal(component.properties.find(p => p.name === 'pqc:asset:category').value, bundle.finding.asset.category);
    const properties = Object.fromEntries(component.properties.map(property => [property.name, property.value]));
    assert.equal(properties['pqc:crypto:parameter_set'], 'RSA-2048');
    assert.equal(properties['pqc:crypto:purpose'], 'digital_signature');
    assert.equal(properties['pqc:crypto:library'], 'OpenSSL');
    assert.equal(properties['pqc:crypto:module'], 'OpenSSL');
    assert.equal(properties['pqc:crypto:protocol'], 'TLS 1.3');
    assert.equal(properties['pqc:asset:owner'], 'API platform owner');
    assert.equal(properties['pqc:asset:vendor'], 'Example CA');
    assert.equal(properties['pqc:asset:environment'], 'production_assumed');
    assert.ok(properties['pqc:asset:environment_basis'].includes('conservative'));
    assert.equal(properties['pqc:lifetime:data'], undefined);
    assert.equal(properties['pqc:lifetime:signature_trust'], '1 year');
    assert.equal(properties['pqc:lifetime:certificate'], 'Leaf valid 90 days');
    assert.equal(properties['pqc:lifetime:key'], 'Leaf valid 90 days');
    assert.equal(properties['pqc:replacement:target'], 'ML-DSA-44');
    assert.equal(properties['pqc:replacement:approach'], 'wait_for_ecosystem');
    assert.equal(properties['pqc:replacement:path'], 'Verify CA and client support.');
    assert.equal(properties['pqc:hndl'], undefined);
    assert.equal(properties['pqc:hndl:rationale'], undefined);
    assert.ok(!JSON.stringify(bom).includes('PRIVATE KEY'));
  } finally { fs.rmSync(bundle.root, { recursive: true, force: true }); }
});

test('CBOM lifetime metadata follows encrypted-data and short-lived-token usage', () => {
  for (const scenario of [
    { display: 'Archive encryption key wrapping (RSA-OAEP)', algorithm: 'RSA-OAEP', purpose: 'public_key_encryption', type: 'data_store', expected: 'Archive retained 7 years', confidentiality: 7, trust: null, data: '7 years', key: 'Archive retained 7 years' },
    { display: '15-minute JWT signing key', algorithm: 'RS256', purpose: 'digital_signature', type: 'key', expected: '15 minutes', confidentiality: null, trust: null, data: undefined, key: '15 minutes' }
  ]) {
    const bundle = createBundle();
    try {
      bundle.finding.display_name = scenario.display;
      bundle.finding.asset.type = scenario.type;
      bundle.finding.asset.expected_lifetime = scenario.expected;
      bundle.finding.cryptography.algorithm = scenario.algorithm;
      bundle.finding.cryptography.purpose = scenario.purpose;
      bundle.finding.analysis.measurements.confidentiality_years = scenario.confidentiality;
      bundle.finding.analysis.measurements.signature_trust_years = scenario.trust;
      bundle.finding.cryptography.harvest_now_decrypt_later = scenario.purpose === 'public_key_encryption' ? 'yes' : 'not_applicable';
      fs.writeFileSync(bundle.file, JSON.stringify(bundle.finding));
      const output = path.join(bundle.root, 'cbom.json');
      const result = spawnSync(process.execPath, [path.join(__dirname, 'export-cbom.cjs'), bundle.findingsDir, '--artifact-root', bundle.root, '--out', output], { encoding: 'utf8' });
      assert.equal(result.status, 0, result.stderr);
      const bom = JSON.parse(fs.readFileSync(output, 'utf8'));
      const properties = Object.fromEntries(bom.components[0].properties.map(property => [property.name, property.value]));
      assert.equal(properties['pqc:lifetime:data'], scenario.data);
      assert.equal(properties['pqc:lifetime:key'], scenario.key);
      assert.equal(properties['pqc:lifetime:certificate'], undefined);
      if (scenario.purpose === 'public_key_encryption') assert.ok(properties['pqc:hndl:rationale'].includes('Recorded classical'));
      assert.ok(!bom.components[0].properties.some(property => property.name !== 'pqc:finding:record' && property.value === 'not_applicable'));
      if (scenario.purpose === 'digital_signature') assert.equal(properties['pqc:lifetime:signature_trust'], '15 minutes');
    } finally { fs.rmSync(bundle.root, { recursive: true, force: true }); }
  }
});

test('CBOM derives ephemeral keys and certificate expiry from referenced evidence', () => {
  const bundle = createBundle();
  try {
    bundle.finding.cryptography.purpose = 'key_establishment';
    bundle.finding.cryptography.protocol = 'TLSv1.3';
    bundle.finding.display_name = 'api.example.test classical-only fallback';
    bundle.finding.asset.type = 'protocol';
    bundle.finding.asset.locations = ['api.example.test:443'];
    const evidence = path.join(bundle.root, 'tls.json');
    fs.writeFileSync(evidence, JSON.stringify({ results: [{ host: 'api.example.test', certificates: [{ role: 'leaf', not_after: '2027-03-01T00:00:00.000Z' }] }] }));
    bundle.finding.evidence[0].artifacts = [{ path: 'tls.json', sha256: crypto.createHash('sha256').update(fs.readFileSync(evidence)).digest('hex') }];
    fs.writeFileSync(bundle.file, JSON.stringify(bundle.finding));
    const output = path.join(bundle.root, 'cbom.json');
    const result = spawnSync(process.execPath, [path.join(__dirname, 'export-cbom.cjs'), bundle.findingsDir, '--artifact-root', bundle.root, '--out', output], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    const properties = Object.fromEntries(JSON.parse(fs.readFileSync(output, 'utf8')).components[0].properties.map(property => [property.name, property.value]));
    assert.equal(properties['pqc:lifetime:key'], 'ephemeral');
    assert.equal(properties['pqc:lifetime:certificate'], '2027-03-01T00:00:00.000Z');
    assert.equal(properties['pqc:lifetime:data'], 'unknown');
    assert.ok(properties['pqc:lifetime:basis'].includes('protocol-defined ephemeral'));
  } finally { fs.rmSync(bundle.root, { recursive: true, force: true }); }
});

test('CBOM records production, non-production, and explicit environment metadata', () => {
  for (const scenario of [
    { host: 'api.example.com', expected: 'production_assumed' },
    { host: 'staging.example.com', expected: 'non_production' },
    { host: 'staging.example.com', expected: 'production', explicit: true }
  ]) {
    const bundle = createBundle();
    try {
      bundle.finding.asset.locations = [`${scenario.host}:443`];
      bundle.finding.display_name = `${scenario.host} TLS certificate`;
      if (scenario.explicit) {
        bundle.finding.asset.environment = 'production';
        bundle.finding.asset.environment_basis = 'Owner inventory';
      }
      fs.writeFileSync(bundle.file, JSON.stringify(bundle.finding));
      const output = path.join(bundle.root, 'cbom.json');
      const result = spawnSync(process.execPath, [path.join(__dirname, 'export-cbom.cjs'), bundle.findingsDir, '--artifact-root', bundle.root, '--out', output], { encoding: 'utf8' });
      assert.equal(result.status, 0, result.stderr);
      const bom = JSON.parse(fs.readFileSync(output, 'utf8'));
      const properties = Object.fromEntries(bom.components[0].properties.map(property => [property.name, property.value]));
      assert.equal(properties['pqc:asset:environment'], scenario.expected);
      assert.equal(properties['pqc:asset:environment_basis'], scenario.explicit ? 'Owner inventory' : properties['pqc:asset:environment_basis']);
    } finally { fs.rmSync(bundle.root, { recursive: true, force: true }); }
  }
});

test('CBOM export merges additional cryptographic inventory independently of PQC findings', () => {
  const bundle = createBundle();
  try {
    const inventory = path.join(bundle.root, 'inventory.json');
    const output = path.join(bundle.root, 'expanded-cbom.json');
    const script = path.join(__dirname, 'export-cbom.cjs');
    const additional = { id: 'mlkem-768', type: 'cryptographic-asset', name: 'Existing ML-KEM-768', cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'kem', cryptoFunctions: ['keygen', 'encapsulate', 'decapsulate'] } }, properties: [{ name: 'api_key', value: 'do-not-output' }] };
    fs.writeFileSync(inventory, JSON.stringify([additional]));
    const result = spawnSync(process.execPath, [script, bundle.findingsDir, '--artifact-root', bundle.root, '--out', output, '--inventory', inventory], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    const bom = JSON.parse(fs.readFileSync(output, 'utf8'));
    assert.equal(bom.components.length, 2);
    const extra = bom.components.find(component => component.name === 'Existing ML-KEM-768');
    assert.equal(extra['bom-ref'], 'urn:pqc:inventory:mlkem-768');
    assert.equal(extra.properties.find(property => property.name === 'api_key').value, '[REDACTED]');
    assert.equal(extra.properties.find(property => property.name === 'pqc:crypto:parameter_set').value, 'unknown');
    assert.equal(extra.properties.find(property => property.name === 'pqc:lifetime:data').value, 'unknown');
    assert.equal(extra.properties.find(property => property.name === 'pqc:lifetime:certificate').value, 'unknown');
    assert.equal(extra.properties.find(property => property.name === 'pqc:replacement:path').value, 'unresolved');
    assert.equal(new Set(extra.properties.map(property => property.name)).size, extra.properties.length);
    assert.ok(!extra.properties.some(property => property.name === 'pqc:finding:id'));
    assert.ok(!JSON.stringify(bom).includes('do-not-output'));

    const duplicate = path.join(bundle.root, 'duplicate-inventory.json');
    fs.writeFileSync(duplicate, JSON.stringify([additional, additional]));
    assert.notEqual(spawnSync(process.execPath, [script, bundle.findingsDir, '--artifact-root', bundle.root, '--out', output, '--inventory', duplicate], { encoding: 'utf8' }).status, 0);
  } finally { fs.rmSync(bundle.root, { recursive: true, force: true }); }
});

test('CBOM inventory references use redacted content and survive redaction-only collisions', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-cbom-redacted-refs-'));
  const script = path.join(__dirname, 'export-cbom.cjs');
  const inventory = path.join(root, 'inventory.json');
  const output = path.join(root, 'cbom.json');
  const secretA = 'a'.repeat(48);
  const secretB = 'b'.repeat(48);
  const base = {
    type: 'cryptographic-asset',
    name: 'Inventory redaction collision',
    description: secretA,
    cryptoProperties: { assetType: 'algorithm' },
    properties: [{ name: 'token', value: secretA }]
  };
  const hashReference = (component, position) => `urn:pqc:inventory:${crypto.createHash('sha256').update(JSON.stringify(component) + (position === undefined ? '' : `\0${position}`)).digest('hex')}`;
  try {
    fs.writeFileSync(inventory, JSON.stringify([
      base,
      { ...base, properties: [{ name: 'token', value: secretB }] },
      { ...base, id: secretB, description: 'public description' },
      { ...base, 'bom-ref': `urn:example:${secretA}`, description: 'another public description' }
    ]));
    const result = spawnSync(process.execPath, [script, root, '--out', output, '--allow-empty', '--inventory', inventory], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    const bom = JSON.parse(fs.readFileSync(output, 'utf8'));
    assert.equal(bom.components.length, 4);
    const redactedBase = { ...base, description: '[REDACTED]', properties: [{ name: 'token', value: '[REDACTED]' }] };
    assert.equal(bom.components[0]['bom-ref'], hashReference(redactedBase));
    assert.equal(bom.components[1]['bom-ref'], hashReference(redactedBase, 1));
    assert.equal(new Set(bom.components.map(component => component['bom-ref'])).size, 4);
    for (const component of bom.components) assert.match(component['bom-ref'], /^urn:pqc:inventory:[a-f0-9]{64}$/);
    assert.equal(bom.components[2]['bom-ref'], hashReference({ ...redactedBase, description: 'public description', id: '[REDACTED]' }));
    assert.equal(bom.components[3]['bom-ref'], hashReference({ ...redactedBase, description: 'another public description' }));
    assert.equal(bom.components[2].id, '[REDACTED]');
    assert.equal(bom.components[0].description, '[REDACTED]');
    assert.equal(bom.components[1].properties[0].value, '[REDACTED]');
    assert.ok(!JSON.stringify(bom).includes(secretA));
    assert.ok(!JSON.stringify(bom).includes(secretB));

    fs.writeFileSync(inventory, JSON.stringify([base, base]));
    const duplicate = spawnSync(process.execPath, [script, root, '--out', output, '--allow-empty', '--inventory', inventory], { encoding: 'utf8' });
    assert.notEqual(duplicate.status, 0);
    assert.match(duplicate.stderr, /Duplicate CBOM bom-ref/);

    fs.writeFileSync(inventory, JSON.stringify([
      { ...base, id: 'shared-final-id', description: 'first distinct component' },
      { ...base, id: 'shared-final-id', description: 'second distinct component' }
    ]));
    const duplicateFinalId = spawnSync(process.execPath, [script, root, '--out', output, '--allow-empty', '--inventory', inventory], { encoding: 'utf8' });
    assert.notEqual(duplicateFinalId.status, 0);
    assert.match(duplicateFinalId.stderr, /Duplicate CBOM bom-ref: urn:pqc:inventory:shared-final-id/);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('CBOM export requires explicit approval for an empty findings ledger', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-cbom-empty-'));
  try {
    const output = path.join(root, 'cbom.json');
    const script = path.join(__dirname, 'export-cbom.cjs');
    const rejected = spawnSync(process.execPath, [script, root, '--out', output], { encoding: 'utf8' });
    assert.notEqual(rejected.status, 0);
    assert.equal(fs.existsSync(output), false);

    const result = spawnSync(process.execPath, [script, root, '--out', output, '--name', 'empty.example', '--allow-empty'], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    const bom = JSON.parse(fs.readFileSync(output, 'utf8'));
    assert.equal(bom.bomFormat, 'CycloneDX');
    assert.equal(bom.specVersion, '1.6');
    assert.deepEqual(bom.components, []);
    assert.equal(bom.metadata.properties.find(p => p.name === 'pqc:scope').value, 'empty.example');
    const inventory = path.join(root, 'inventory.json');
    fs.writeFileSync(inventory, JSON.stringify({ components: [{ type: 'cryptographic-asset', name: 'Inventory-only certificate', cryptoProperties: { assetType: 'certificate' } }] }));
    const expanded = spawnSync(process.execPath, [script, root, '--out', output, '--allow-empty', '--inventory', inventory], { encoding: 'utf8' });
    assert.equal(expanded.status, 0, expanded.stderr);
    assert.equal(JSON.parse(fs.readFileSync(output, 'utf8')).components.length, 1);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('CBOM export help prints usage and exits successfully', () => {
  const script = path.join(__dirname, 'export-cbom.cjs');
  for (const flag of ['--help', '-h']) {
    const result = spawnSync(process.execPath, [script, flag], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /^Usage: node export-cbom\.cjs <findings-dir>/);
  }
});

test('CBOM export rejects invalid finding input', () => {
  const script = path.join(__dirname, 'export-cbom.cjs');
  const result = spawnSync(process.execPath, [script, '/nonexistent', '--out', '/tmp/unused-cbom.json'], { encoding: 'utf8' });
  assert.notEqual(result.status, 0);
  const emptyResult = spawnSync(process.execPath, [script, '/nonexistent', '--out', '/tmp/unused-cbom.json', '--allow-empty'], { encoding: 'utf8' });
  assert.notEqual(emptyResult.status, 0);
});
