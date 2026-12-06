'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { validDiscoveryLog } = require('./test-helpers.cjs');

const script = path.join(__dirname, 'validate-workflow.cjs');
const event = {
  event_id: 'evt-1', tracking_id: 'endpoint/api.example.test/443', shard_id: 'shard-1234abcd', sequence: 1,
  at: '2026-12-04T00:00:00Z', actor: 'lead', from_status: 'planned', to_status: 'in_progress',
  revision: 2, reason: 'Assigned for validation', evidence_ids: [], lease_expires_at: null
};

function manifest(recordCount, shards) {
  return {
    schema_version: '1.0.0', run_id: 'run-001', state: 'verified', updated_at: '2026-12-04T00:00:03Z',
    record_count: recordCount,
    status_counts: { queued: 0, planned: 0, in_progress: 0, inspecting: 0, verified: recordCount, partially_verified: 0, blocked: 0, failed: 0, errored: 0, deferred: 0, excluded: 0, not_applicable: 0, unverified: 0 },
    shards, checkpoint: { completed_shards: shards.length, updated_at: '2026-12-04T00:00:03Z' }
  };
}

function shard(id, count) {
  return { shard_id: id, path: `discovery/${id}/records.jsonl`, record_count: count, revision: 1, state: 'verified', updated_at: '2026-12-04T00:00:03Z' };
}

test('workflow CLI help prints usage without reading run state', () => {
  for (const flag of ['--help', '-h']) {
    const result = spawnSync(process.execPath, [script, flag], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /^Usage: node validate-workflow\.cjs <run-dir>/);
  }
});

test('workflow validator checks records, events and manifest with deterministic output', () => {
  const run = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-workflow-valid-'));
  try {
    fs.mkdirSync(path.join(run, 'discovery/shard-1234abcd'), { recursive: true });
    fs.mkdirSync(path.join(run, 'events/shard-1234abcd'), { recursive: true });
    fs.writeFileSync(path.join(run, 'discovery/shard-1234abcd/records.jsonl'), JSON.stringify(validDiscoveryLog().records[0]) + '\n');
    fs.writeFileSync(path.join(run, 'events/shard-1234abcd/transitions.jsonl'), JSON.stringify(event) + '\n');
    fs.writeFileSync(path.join(run, 'workflow-manifest.json'), JSON.stringify(manifest(1, [shard('shard-1234abcd', 1)])));
    const result = spawnSync(process.execPath, [script, run, '--jobs', '2'], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /files=2 records=2 failed_files=0 manifest_errors=0/);
    assert.match(result.stdout, /PASS: workflow manifest \(1 records\)/);
  } finally { fs.rmSync(run, { recursive: true, force: true }); }
});

test('workflow validator fails invalid shards and manifest drift without usage spam', () => {
  const run = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-workflow-invalid-'));
  try {
    for (const id of ['shard-1234abcd', 'shard-abcd1234']) {
      fs.mkdirSync(path.join(run, `discovery/${id}`), { recursive: true });
      const record = JSON.stringify(validDiscoveryLog().records[0]);
      fs.writeFileSync(path.join(run, `discovery/${id}/records.jsonl`), record + '\n' + record + '\n');
    }
    fs.mkdirSync(path.join(run, 'events/shard-1234abcd'), { recursive: true });
    fs.writeFileSync(path.join(run, 'events/shard-1234abcd/transitions.jsonl'), JSON.stringify(event) + '\n');
    fs.writeFileSync(path.join(run, 'workflow-manifest.json'), JSON.stringify(manifest(2, [shard('shard-1234abcd', 1), shard('shard-abcd1234', 1)])));
    const result = spawnSync(process.execPath, [script, run, '--jobs', '2'], { encoding: 'utf8' });
    assert.notEqual(result.status, 0);
    assert.match(result.stdout, /failed_files=2/);
    assert.ok(!result.stderr.includes('Usage: node validate-jsonl.cjs'));
  } finally { fs.rmSync(run, { recursive: true, force: true }); }
});
