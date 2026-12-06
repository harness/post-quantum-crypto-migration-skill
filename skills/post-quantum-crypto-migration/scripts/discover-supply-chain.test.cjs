'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { validateDiscoveryLogFile } = require('./pqc-lib.cjs');

test('supply-chain CLI help prints usage without scanning', () => {
  const cli = path.join(__dirname, 'discover-supply-chain.cjs');
  for (const flag of ['--help', '-h']) {
    const result = spawnSync(process.execPath, [cli, flag], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /^Usage: node discover-supply-chain\.cjs <source-root>/);
  }
});

test('local supply-chain inventory finds ecosystems, images, SBOMs and Harness config without secrets', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-supply-chain-'));
  const output = path.join(root, 'discovery.json');
  try {
    fs.mkdirSync(path.join(root, 'services/api'), { recursive: true });
    fs.mkdirSync(path.join(root, 'node_modules/ignored'), { recursive: true });
    fs.writeFileSync(path.join(root, 'services/api/package.json'), '{"name":"api"}\n');
    fs.writeFileSync(path.join(root, 'services/api/package-lock.json'), '{}\n');
    fs.writeFileSync(path.join(root, 'services/api/uv.lock'), '');
    fs.writeFileSync(path.join(root, 'Dockerfile'), 'FROM cgr.dev/example/runtime@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nFROM https://user:secret-image-password@example.com/team/runtime:1?token=secret-image-token\n');
    fs.writeFileSync(path.join(root, 'app.cdx.json'), '{"bomFormat":"CycloneDX","components":[]}\n');
    fs.writeFileSync(path.join(root, 'catalog.spdx.json'), '{"spdxVersion":"SPDX-2.3","packages":[]}\n');
    fs.writeFileSync(path.join(root, 'pipeline.yaml'), 'step:\n  type: SBOM Orchestration\n');
    fs.writeFileSync(path.join(root, '.env'), 'TOP_SECRET_DO_NOT_COPY=secret-value\n');
    fs.writeFileSync(path.join(root, 'node_modules/ignored/package.json'), '{"name":"ignored"}\n');
    const result = spawnSync(process.execPath, [path.join(__dirname, 'discover-supply-chain.cjs'), root, '--out', output], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    const log = JSON.parse(fs.readFileSync(output, 'utf8'));
    assert.deepEqual(validateDiscoveryLogFile(output).errors, []);
    const ids = log.records.map(r => r.tracking_id);
    assert.ok(ids.some(id => id.startsWith('dependency/npm/')));
    assert.ok(ids.some(id => id.startsWith('dependency/python/')));
    assert.ok(ids.some(id => id.startsWith('container-image/')));
    assert.ok(ids.some(id => id.startsWith('sbom/')));
    assert.ok(ids.some(id => id.startsWith('harness-pipeline/')));
    assert.equal(log.records.filter(r => r.subject_type === 'dependency' && r.name.startsWith('CycloneDX')).length, 1);
    assert.equal(log.records.filter(r => r.subject_type === 'dependency' && r.name.startsWith('SPDX')).length, 1);
    const serialized = JSON.stringify(log) + result.stdout + result.stderr;
    assert.ok(!serialized.includes('secret-value'));
    assert.ok(!serialized.includes('node_modules/ignored'));
    assert.ok(serialized.includes('cgr.dev/example/runtime@sha256:'));
    assert.ok(!serialized.includes('secret-image-password'));
    assert.ok(!serialized.includes('secret-image-token'));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('local supply-chain inventory records file-budget truncation', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-supply-limit-'));
  try {
    fs.writeFileSync(path.join(root, 'package.json'), '{}\n');
    fs.writeFileSync(path.join(root, 'package-lock.json'), '{}\n');
    const output = path.join(root, 'discovery.json');
    const result = spawnSync(process.execPath, [path.join(__dirname, 'discover-supply-chain.cjs'), root, '--out', output, '--max-files', '1'], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    const log = JSON.parse(fs.readFileSync(output, 'utf8'));
    assert.ok(log.limitations.some(x => x.includes('Stopped after 1'))); 
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
