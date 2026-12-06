'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { IANA_TLD_VERSION, IANA_TLDS, isKnownTld } = require('./tlds.cjs');

test('hardcoded IANA registry covers all known TLDs without network access', () => {
  assert.equal(IANA_TLD_VERSION, '2026120500');
  assert.equal(IANA_TLDS.size, 1435);
  const values = [...IANA_TLDS];
  assert.deepEqual(values, [...values].sort());
  for (const hostname of ['example.com', 'app.harness.io', 'cloud-cdn.questionable.services', 'xn--11b4c3d']) {
    assert.equal(isKnownTld(hostname), true, hostname);
  }
  for (const hostname of ['service.invalidtld', '192.168.1.1', 'not-a-domain']) {
    assert.equal(isKnownTld(hostname), false, hostname);
  }
});
