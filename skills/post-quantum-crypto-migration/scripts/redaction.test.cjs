'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { redactString, redactValue, urlReference } = require('./redaction.cjs');

test('secret values become redacted references while public evidence remains usable', () => {
  const input = {
    token: 'secret-token-value',
    nested: {
      api_key: 'secret-api-key',
      public_key: 'public-key-material',
      algorithm: 'RSA-2048',
      endpoint: 'https://user:password@example.com/path?token=secret-query&suite=TLS_AES_128_GCM_SHA256'
    },
    authorization: 'Bearer secret-authorization',
    certificate: 'public-certificate',
    properties: [{ name: 'api_key', value: 'do-not-output' }, { name: 'algorithm', value: 'RSA-2048' }]
  };
  const result = redactValue(input);
  assert.equal(result.token, '[REDACTED]');
  assert.equal(result.nested.api_key, '[REDACTED]');
  assert.equal(result.nested.public_key, 'public-key-material');
  assert.equal(result.nested.algorithm, 'RSA-2048');
  assert.equal(result.certificate, 'public-certificate');
  assert.equal(result.properties[0].value, '[REDACTED]');
  assert.equal(result.properties[1].value, 'RSA-2048');
  assert.ok(!JSON.stringify(result).includes('do-not-output'));
  assert.ok(!JSON.stringify(result).includes('secret-token-value'));
  assert.ok(!JSON.stringify(result).includes('secret-api-key'));
  assert.ok(!JSON.stringify(result).includes('secret-authorization'));
  assert.ok(!result.nested.endpoint.includes('password'));
  assert.ok(!result.nested.endpoint.includes('secret-query'));
  assert.ok(result.nested.endpoint.includes('suite=TLS_AES_128_GCM_SHA256'));
});

test('strings redact private keys, credentials and tokens without redacting algorithm metadata', () => {
  const privateKey = '-----BEGIN PRIVATE KEY-----\nsecret-private-material\n-----END PRIVATE KEY-----';
  const input = `RSA-2048 ${privateKey} api_key=secret-bare Bearer secret-bearer eyJabcd.defgh.ijkl`;
  const result = redactString(input);
  assert.ok(result.includes('RSA-2048'));
  assert.ok(result.includes('[REDACTED_PRIVATE_KEY]'));
  assert.ok(result.includes('Bearer [REDACTED]'));
  assert.ok(result.includes('[REDACTED_JWT]'));
  for (const secret of ['secret-private-material', 'secret-bare', 'secret-bearer', 'eyJabcd.defgh.ijkl']) assert.ok(!result.includes(secret));
});

test('additional credential stores, JWK fields, provider tokens and PGP material are redacted', () => {
  const value = redactValue({
    signing_key: 'secret-signing-key',
    connection_string: 'Server=db;Password=secret-password',
    jwk: { kty: 'RSA', d: 'secret-jwk-private', x: 'public-jwk-coordinate' },
    certificate: 'public-certificate'
  });
  assert.equal(value.signing_key, '[REDACTED]');
  assert.equal(value.connection_string, '[REDACTED]');
  assert.equal(value.jwk.d, '[REDACTED]');
  assert.equal(value.jwk.x, 'public-jwk-coordinate');
  assert.equal(value.certificate, 'public-certificate');
  const secrets = ['AKIAABCDEFGHIJKLMNOP', 'ghp_abcdefghijklmnopqrstuvwxyz1234', 'xoxb-secret-token-value', 'AIzaabcdefghijklmnopqrstuvwxyz1234', 'sk-abcdefghijklmnopqrst'];
  const text = `signing_key=secret-assignment client_assertion="secret-assertion" ${secrets.join(' ')} -----BEGIN PGP PRIVATE KEY BLOCK-----\nsecret-pgp-material\n-----END PGP PRIVATE KEY BLOCK-----`;
  const result = redactString(text);
  for (const secret of [...secrets, 'secret-assignment', 'secret-assertion', 'secret-pgp-material']) assert.ok(!result.includes(secret));
  assert.ok(result.includes('[REDACTED_PROVIDER_TOKEN]'));
  assert.ok(result.includes('[REDACTED_PRIVATE_KEY]'));
});

test('redaction preserves public cryptographic strength metadata while removing private values', () => {
  const publicMaterial = 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789';
  const publicJwk = `{"kty":"EC","crv":"P-256","x":"${publicMaterial}","d":"secret-jwk-private"}`;
  const result = redactString(publicJwk);
  assert.ok(result.includes(publicMaterial));
  assert.ok(result.includes('P-256'));
  assert.ok(!result.includes('secret-jwk-private'));
  const publicPem = `-----BEGIN CERTIFICATE-----\n${publicMaterial}\n-----END CERTIFICATE-----`;
  assert.ok(redactString(publicPem).includes(publicMaterial));
  const sshPublicMaterial = publicMaterial.replace(/-/g, '+');
  assert.ok(redactString(`ssh-rsa ${sshPublicMaterial}`).includes(sshPublicMaterial));
  const value = redactValue({
    public_key: publicMaterial,
    certificate: publicMaterial,
    fingerprint: publicMaterial,
    private_key: publicMaterial,
    algorithm: 'RSA-2048',
    curve: 'P-256',
    key_size: 2048,
    not_after: '2027-03-01T00:00:00Z'
  });
  assert.equal(value.public_key, publicMaterial);
  assert.equal(value.certificate, publicMaterial);
  assert.equal(value.fingerprint, publicMaterial);
  assert.equal(value.private_key, '[REDACTED]');
  assert.equal(value.algorithm, 'RSA-2048');
  assert.equal(value.curve, 'P-256');
  assert.equal(value.key_size, 2048);
  assert.equal(value.not_after, '2027-03-01T00:00:00Z');
});

test('URL references remove credentials, query and fragment but retain the public endpoint', () => {
  const result = urlReference('https://user:password@example.com/path?token=secret#private');
  assert.equal(result, 'https://example.com/path');
});
