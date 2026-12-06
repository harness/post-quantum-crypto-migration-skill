'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');
const { parseDomainInput, isExactDomainOrSubdomain, candidateDecision } = require('./domain-scope.cjs');

test('domain-scope CLI help prints usage without parsing a domain', () => {
  const cli = path.join(__dirname, 'domain-scope.cjs');
  for (const flag of ['--help', '-h']) {
    const result = spawnSync(process.execPath, [cli, flag], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /^Usage: node domain-scope\.cjs/);
  }
});

test('domain input includes subdomains even with a port unless apex-only is explicit', () => {
  assert.deepEqual(parseDomainInput('harness.io:443'), { root: 'harness.io', port: 443, includeSubdomains: true });
  assert.deepEqual(parseDomainInput('https://harness.io:443/path'), { root: 'harness.io', port: 443, includeSubdomains: true });
  assert.deepEqual(parseDomainInput('harness.io', { apexOnly: true }), { root: 'harness.io', port: null, includeSubdomains: false });
});

test('exact-suffix matching excludes lookalikes and supports scoped candidate decisions', () => {
  assert.equal(isExactDomainOrSubdomain('harness.io', 'app.harness.io'), true);
  assert.equal(isExactDomainOrSubdomain('harness.io', 'harness.io.attacker.test'), false);
  assert.equal(candidateDecision('harness.io', 'app.harness.io', { ownership: 'confirmed', authorizedInfrastructure: true }).decision, 'validate');
  assert.equal(candidateDecision('harness.io', '*.harness.io', { ownership: 'confirmed', authorizedInfrastructure: true }).decision, 'excluded');
  assert.equal(candidateDecision('harness.io', 'unknown.harness.io').decision, 'needs_validation');
});

test('invalid domain errors do not echo URL credentials', () => {
  const result = spawnSync(process.execPath, [path.join(__dirname, 'domain-scope.cjs'), 'https://user:secret-domain-password@invalid'], { encoding: 'utf8' });
  assert.notEqual(result.status, 0);
  assert.ok(!result.stderr.includes('secret-domain-password'));
});

test('public CLI reports domain scope without narrowing it to apex', () => {
  const result = spawnSync(process.execPath, [path.join(__dirname, 'domain-scope.cjs'), 'harness.io:443'], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).includeSubdomains, true);
});
