'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { scanSsh, parseTarget, classifyKex, classifyHostKey } = require('./scan-ssh.cjs');
const { validateSshFile } = require('./pqc-lib.cjs');

function executable(root, name, body) {
  const file = path.join(root, name);
  fs.writeFileSync(file, `#!/bin/sh\n${body}\n`, { mode: 0o755 });
  return file;
}

function successBinaries(root) {
  return {
    sshCommand: executable(root, 'ssh', `if [ "$1" = "-V" ]; then echo 'OpenSSH_10.0p1, OpenSSL 3.5.0' >&2; exit 0; fi
cat >&2 <<'EOF'
debug1: Remote protocol version: 2.0, remote software version OpenSSH_10.0
debug2: local client KEXINIT proposal
debug2: KEX algorithms: curve25519-sha256
debug2: host key algorithms: ssh-ed25519
debug2: peer server KEXINIT proposal
debug2: KEX algorithms: mlkem768x25519-sha256,curve25519-sha256
debug2: host key algorithms: ssh-rsa,ssh-ed25519
debug1: kex: algorithm: mlkem768x25519-sha256
debug1: kex: host key algorithm: ssh-rsa
debug1: Connecting to example.com [192.0.2.1] port 22.
debug1: Permission denied (publickey).
EOF
exit 255`),
    keyscanCommand: executable(root, 'ssh-keyscan', `echo 'example.com ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7fake'
exit 0`)
  };
}

test('SSH CLI help prints usage without invoking SSH tools', () => {
  const cli = path.join(__dirname, 'scan-ssh.cjs');
  for (const flag of ['--help', '-h']) {
    const result = spawnSync(process.execPath, [cli, flag], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /^Usage: node scan-ssh\.cjs/);
  }
});

test('SSH helper captures hybrid KEX and public host-key metadata without credentials or raw logs', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-ssh-success-'));
  try {
    const result = await scanSsh('example.com', { ...successBinaries(root), retryBaseDelayMs: 0 });
    assert.equal(result.status, 'success');
    assert.equal(result.negotiation.key_exchange, 'mlkem768x25519-sha256');
    assert.equal(result.negotiation.key_exchange_observation, 'hybrid');
    assert.equal(result.negotiation.host_key_algorithm, 'ssh-rsa');
    assert.equal(result.negotiation.host_key_quantum_risk, 'vulnerable');
    assert.deepEqual(result.negotiation.offered_key_exchanges, ['mlkem768x25519-sha256', 'curve25519-sha256']);
    assert.deepEqual(result.negotiation.offered_host_key_algorithms, ['ssh-rsa', 'ssh-ed25519']);
    assert.equal(result.negotiation.authentication_attempted, false);
    assert.equal(result.negotiation.authentication_outcome, 'not_attempted');
    assert.equal(result.target.address, '192.0.2.1');
    assert.equal(result.host_keys.length, 1);
    assert.match(result.host_keys[0].fingerprint, /^SHA256:[A-Za-z0-9+/]{43}$/);
    assert.ok(!JSON.stringify(result).includes('debug1:'));
    assert.ok(!JSON.stringify(result).includes('AAAAB3Nza'));
    const output = path.join(root, 'ssh-results.json');
    fs.writeFileSync(output, JSON.stringify(result));
    assert.deepEqual(validateSshFile(output).errors, []);
    const validation = spawnSync(process.execPath, [path.join(__dirname, 'validate-artifacts.cjs'), 'ssh', output], { encoding: 'utf8' });
    assert.equal(validation.status, 0, validation.stderr);
    const cli = path.join(__dirname, 'scan-ssh.cjs');
    const cliResult = spawnSync(process.execPath, [cli, 'example.com', '--ssh-command', result.tool.name === 'OpenSSH' ? path.join(root, 'ssh') : 'ssh', '--keyscan-command', path.join(root, 'ssh-keyscan'), '--out', output, '--retries', '0'], { encoding: 'utf8' });
    assert.equal(cliResult.status, 0, cliResult.stderr);
    assert.deepEqual(validateSshFile(output).errors, []);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('SSH retries transient timeouts with bounded attempts', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-ssh-timeout-'));
  try {
    const options = {
      sshCommand: executable(root, 'ssh', `if [ "$1" = "-V" ]; then echo 'OpenSSH_10.0p1' >&2; exit 0; fi
echo 'Connection timed out' >&2
exit 255`),
      keyscanCommand: executable(root, 'ssh-keyscan', `echo 'Connection timed out' >&2
exit 1`),
      retries: 1,
      retryBaseDelayMs: 0
    };
    const result = await scanSsh('example.com', options);
    assert.equal(result.status, 'error');
    assert.equal(result.attempts.negotiation, 2);
    assert.equal(result.attempts.host_key_scan, 2);
    assert.equal(result.negotiation.success, false);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('SSH missing tools fail as unsupported without retries', async () => {
  const result = await scanSsh('example.com', { sshCommand: '/nonexistent/ssh', keyscanCommand: '/nonexistent/ssh-keyscan', retries: 4 });
  assert.equal(result.status, 'unsupported');
  assert.equal(result.attempts.negotiation, 1);
  assert.equal(result.attempts.host_key_scan, 1);
});

test('SSH target parsing and algorithm classification remain explicit', () => {
  assert.deepEqual(parseTarget('example.com:2222'), { host: 'example.com', port: 2222, address: null });
  assert.deepEqual(parseTarget('[2001:db8::1]:2222'), { host: '2001:db8::1', port: 2222, address: null });
  assert.equal(parseTarget('example.com', '192.0.2.1').address, '192.0.2.1');
  assert.equal(classifyKex('mlkem768x25519-sha256'), 'hybrid');
  assert.equal(classifyKex('mlkem768nistp256-sha256'), 'hybrid');
  assert.equal(classifyKex('mlkem1024nistp384-sha384'), 'hybrid');
  assert.equal(classifyKex('sntrup761x25519-sha512'), 'hybrid');
  assert.equal(classifyKex('sntrup761x25519-sha512@openssh.com'), 'hybrid');
  assert.equal(classifyKex('curve25519-sha256'), 'classical');
  assert.equal(classifyHostKey('ssh-ed25519'), 'vulnerable');
});
