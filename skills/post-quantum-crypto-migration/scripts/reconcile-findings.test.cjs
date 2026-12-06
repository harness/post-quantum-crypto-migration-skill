'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { createBundle, validDiscoveryLog } = require('./test-helpers.cjs');
const { reconcileFindings, shardFor } = require('./reconcile-findings.cjs');

test('reconciler help prints usage without scanning a run directory', () => {
  const cli = path.join(__dirname, 'reconcile-findings.cjs');
  for (const flag of ['--help', '-h']) {
    const result = spawnSync(process.execPath, [cli, flag], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /^Usage: node reconcile-findings\.cjs <run-dir>/);
    assert.doesNotMatch(result.stderr, /no PQC finding JSON files found/);
  }
});

test('reconciler validates finding and monolithic discovery link', async () => {
  const bundle = createBundle();
  try {
    const dir = path.join(bundle.root, 'observations/infrastructure');
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'discovery-log.json'), JSON.stringify(validDiscoveryLog()));
    const result = await reconcileFindings(bundle.root, { artifactRoot: bundle.root });
    assert.equal(result.findings, 1);
    assert.deepEqual(result.errors, []);
    assert.equal(result.reconciled, 1);
    const cli = path.join(__dirname, 'reconcile-findings.cjs');
    const cliResult = spawnSync(process.execPath, [cli, bundle.root, '--artifact-root', bundle.root], { encoding: 'utf8' });
    assert.equal(cliResult.status, 0, cliResult.stderr);
  } finally { fs.rmSync(bundle.root, { recursive: true, force: true }); }
});

test('reconciler rejects duplicate tracking IDs across area logs and ignores worker staging', async () => {
  const bundle = createBundle();
  try {
    for (const category of ['infrastructure', 'repository']) {
      const dir = path.join(bundle.root, 'observations', category);
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, 'discovery-log.json'), JSON.stringify(validDiscoveryLog()));
    }
    const staging = path.join(bundle.root, 'work-products/task-a/observations');
    fs.mkdirSync(staging, { recursive: true });
    fs.writeFileSync(path.join(staging, 'discovery-log.json'), JSON.stringify(validDiscoveryLog()));
    const result = await reconcileFindings(bundle.root, { artifactRoot: bundle.root });
    assert.match(result.errors.join('\n'), /duplicate tracking_id endpoint\/api.example.test\/443/);
    assert.equal(result.errors.filter(error => error.includes('duplicate tracking_id')).length, 1);
  } finally { fs.rmSync(bundle.root, { recursive: true, force: true }); }
});

test('reconciler rejects records duplicated across sharded and monolithic layouts', async () => {
  const bundle = createBundle();
  try {
    const id = shardFor(bundle.finding.discovery_tracking_id);
    const shard = path.join(bundle.root, 'discovery', id);
    fs.mkdirSync(shard, { recursive: true });
    fs.writeFileSync(path.join(shard, 'records.jsonl'), JSON.stringify(validDiscoveryLog().records[0]) + '\n');
    fs.writeFileSync(path.join(bundle.root, 'workflow-manifest.json'), JSON.stringify({ shards: [{ shard_id: id, path: `discovery/${id}/records.jsonl` }] }));
    const observations = path.join(bundle.root, 'observations/infrastructure');
    fs.mkdirSync(observations, { recursive: true });
    fs.writeFileSync(path.join(observations, 'discovery-log.json'), JSON.stringify(validDiscoveryLog()));
    const result = await reconcileFindings(bundle.root, { artifactRoot: bundle.root });
    assert.match(result.errors.join('\n'), /appears in both .*records.jsonl and .*discovery-log.json/);
  } finally { fs.rmSync(bundle.root, { recursive: true, force: true }); }
});

test('reconciler resolves deterministic discovery shards and rejects stale revision', async () => {
  const bundle = createBundle();
  try {
    const id = shardFor(bundle.finding.discovery_tracking_id);
    const dir = path.join(bundle.root, 'discovery', id);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'records.jsonl'), JSON.stringify(validDiscoveryLog().records[0]) + '\n');
    fs.writeFileSync(path.join(bundle.root, 'workflow-manifest.json'), JSON.stringify({ shards: [{ shard_id: id, path: `discovery/${id}/records.jsonl` }] }));
    let result = await reconcileFindings(bundle.root, { artifactRoot: bundle.root });
    assert.deepEqual(result.errors, []);
    const finding = structuredClone(bundle.finding);
    finding.discovery_revision = 1;
    fs.writeFileSync(bundle.file, JSON.stringify(finding));
    result = await reconcileFindings(bundle.root, { artifactRoot: bundle.root });
    assert.match(result.errors.join('\n'), /discovery revision 1 differs from record revision 2/);
  } finally { fs.rmSync(bundle.root, { recursive: true, force: true }); }
});
