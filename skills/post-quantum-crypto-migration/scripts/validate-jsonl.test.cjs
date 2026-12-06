'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { validDiscoveryLog } = require('./test-helpers.cjs');

const script = path.join(__dirname, 'validate-jsonl.cjs');
const event = {
  event_id: 'evt-1', tracking_id: 'endpoint/api.example.test/443', shard_id: 'shard-1234abcd', sequence: 1,
  at: '2026-12-04T00:00:00Z', actor: 'lead', from_status: 'planned', to_status: 'in_progress',
  revision: 2, reason: 'Assigned for validation', evidence_ids: [], lease_expires_at: null
};

test('JSONL CLI help prints usage without reading input', () => {
  for (const flag of ['--help', '-h']) {
    const result = spawnSync(process.execPath, [script, flag], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /^Usage: node validate-jsonl\.cjs/);
  }
});

test('streaming JSONL validation accepts schema-valid discovery and event shards', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-jsonl-valid-'));
  try {
    const records = path.join(root, 'records.jsonl');
    const events = path.join(root, 'events.jsonl');
    fs.writeFileSync(records, JSON.stringify(validDiscoveryLog().records[0]) + '\n');
    fs.writeFileSync(events, JSON.stringify(event) + '\n');
    const recordResult = spawnSync(process.execPath, [script, records, '--schema', 'discovery-record'], { encoding: 'utf8' });
    assert.equal(recordResult.status, 0, recordResult.stderr);
    const eventResult = spawnSync(process.execPath, [script, events, '--schema', 'work-event'], { encoding: 'utf8' });
    assert.equal(eventResult.status, 0, eventResult.stderr);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('streaming JSONL validation rejects duplicate records and event sequence gaps', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-jsonl-invalid-'));
  try {
    const records = path.join(root, 'records.jsonl');
    const events = path.join(root, 'events.jsonl');
    const record = JSON.stringify(validDiscoveryLog().records[0]);
    fs.writeFileSync(records, record + '\n' + record + '\n');
    fs.writeFileSync(events, JSON.stringify({ ...event, sequence: 2 }) + '\n');
    const recordResult = spawnSync(process.execPath, [script, records, '--schema', 'discovery-record'], { encoding: 'utf8' });
    assert.notEqual(recordResult.status, 0);
    assert.match(recordResult.stderr, /strictly ascending/);
    const eventResult = spawnSync(process.execPath, [script, events, '--schema', 'work-event'], { encoding: 'utf8' });
    assert.notEqual(eventResult.status, 0);
    assert.match(eventResult.stderr, /expected sequence 1/);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
