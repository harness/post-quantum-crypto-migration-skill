'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { validRunMetadata } = require('./test-helpers.cjs');

const script = path.join(__dirname, 'validate-quiescence.cjs');

function task() {
  return {
    task_id: 'application-code', agent_id: 'agent-1', host_state: 'completed', host_checked_at: '2026-12-04T00:00:02Z',
    state: 'succeeded', terminal_state: 'completed',
    notification_received_at: '2026-12-04T00:00:01Z', collected_at: '2026-12-04T00:00:02Z',
    accepted_at: '2026-12-04T00:00:03Z', lease: null
  };
}

function write(run, relative, value) {
  const file = path.join(run, relative);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, typeof value === 'string' ? value : JSON.stringify(value));
}

test('quiescence CLI help prints usage without reading run state', () => {
  const cli = path.join(__dirname, 'validate-quiescence.cjs');
  for (const flag of ['--help', '-h']) {
    const result = spawnSync(process.execPath, [cli, flag], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /^Usage: node validate-quiescence\.cjs <run-dir>/);
  }
});

test('quiescence CLI gates final reports on terminal collected accepted work', () => {
  const run = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-quiescence-'));
  const cli = (expected = 0) => {
    const result = spawnSync(process.execPath, [script, run], { encoding: 'utf8' });
    assert.equal(result.status, expected, result.stderr || result.stdout);
    return result;
  };
  try {
    const metadata = validRunMetadata();
    metadata.state = 'running';
    metadata.completed_at = null;
    write(run, 'run-metadata.json', metadata);
    write(run, 'validation/task-manifest.json', { run_id: 'run-001', coordination_state: 'closing', tasks: [task()] });
    assert.match(cli().stdout, /PASS: quiescence \(1 registered tasks/);

    const manifestPath = path.join(run, 'validation/task-manifest.json');
    const manifest = () => JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    const save = value => fs.writeFileSync(manifestPath, JSON.stringify(value));

    let changed = manifest();
    changed.tasks[0].state = 'running';
    changed.tasks[0].terminal_state = null;
    save(changed);
    assert.match(cli(1).stderr, /task application-code is not terminal/);

    changed = manifest();
    changed.tasks[0] = task();
    delete changed.tasks[0].host_state;
    save(changed);
    assert.match(cli(1).stderr, /lacks host-confirmed terminal state/);

    changed = manifest();
    changed.tasks[0] = task();
    delete changed.tasks[0].host_checked_at;
    save(changed);
    assert.match(cli(1).stderr, /lacks host_checked_at/);

    changed = manifest();
    changed.tasks[0] = task();
    delete changed.tasks[0].notification_received_at;
    save(changed);
    assert.match(cli(1).stderr, /completion notification was not consumed/);

    changed = manifest();
    changed.tasks[0] = task();
    delete changed.tasks[0].collected_at;
    save(changed);
    assert.match(cli(1).stderr, /result was not collected/);

    changed = manifest();
    changed.tasks[0] = task();
    delete changed.tasks[0].accepted_at;
    save(changed);
    assert.match(cli(1).stderr, /result was not accepted\/reconciled/);

    changed = manifest();
    changed.tasks[0] = { ...task(), lease: { expires_at: '2999-01-01T00:00:00Z' } };
    save(changed);
    assert.match(cli(1).stderr, /active lease/);

    changed = manifest();
    changed.tasks[0] = { ...task(), notification_pending: true };
    save(changed);
    assert.match(cli(1).stderr, /pending completion notification/);

    save({ run_id: 'run-001', coordination_state: 'closing', tasks: [task()] });
    write(run, 'REPORT.md', '# Premature report\n');
    assert.match(cli(1).stderr, /final report exists while run metadata is running/);
  } finally { fs.rmSync(run, { recursive: true, force: true }); }
});

test('quiescence CLI rejects non-closing coordination and allows sequential runs', () => {
  const run = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-quiescence-coordination-'));
  try {
    write(run, 'validation/task-manifest.json', { run_id: 'run-001', coordination_state: 'running', tasks: [] });
    assert.match(spawnSync(process.execPath, [script, run], { encoding: 'utf8' }).stderr, /coordination_state must be closing/);
    fs.rmSync(path.join(run, 'validation/task-manifest.json'));
    const result = spawnSync(process.execPath, [script, run], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /NOTE: no task manifest/);
  } finally { fs.rmSync(run, { recursive: true, force: true }); }
});
