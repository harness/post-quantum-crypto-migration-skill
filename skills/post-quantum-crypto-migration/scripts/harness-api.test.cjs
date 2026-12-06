'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { harnessRequest, sanitizeResponseData } = require('./harness-api.cjs');

async function withServer(handler, run) {
  const requests = [];
  const server = http.createServer((req, res) => {
    requests.push({ method: req.method, url: req.url, headers: req.headers });
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => handler(req, res, body, requests));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const old = { ...process.env };
  process.env.HARNESS_API_BASE_URL = `http://127.0.0.1:${server.address().port}`;
  process.env.HARNESS_API_KEY = 'unit-test-not-a-real-token';
  process.env.HARNESS_ACCOUNT_ID = 'test-account';
  try { await run(requests); }
  finally { process.env = old; await new Promise(resolve => server.close(resolve)); }
}

test('Harness CLI help prints usage without credentials or network access', () => {
  const cli = path.join(__dirname, 'harness-api.cjs');
  const oldToken = process.env.HARNESS_API_KEY;
  delete process.env.HARNESS_API_KEY;
  try {
    for (const flag of ['--help', '-h']) {
      const result = spawnSync(process.execPath, [cli, flag], { encoding: 'utf8', env: process.env });
      assert.equal(result.status, 0, result.stderr);
      assert.match(result.stdout, /^Usage:/);
      assert.doesNotMatch(result.stderr, /HARNESS_API_KEY is required/);
    }
  } finally {
    if (oldToken === undefined) delete process.env.HARNESS_API_KEY;
    else process.env.HARNESS_API_KEY = oldToken;
  }
});

test('Harness GET uses authenticated read-only route and account headers', async () => {
  await withServer((req, res) => {
    res.setHeader('content-type', 'application/json'); res.end('[{"identifier":"repo-a"}]');
  }, async requests => {
    const result = await harnessRequest('GET', 'code', '/repos', { params: { accountIdentifier: 'account-a' } });
    assert.equal(result[0].identifier, 'repo-a');
    assert.equal(requests.length, 1);
    assert.equal(requests[0].method, 'GET');
    assert.equal(requests[0].headers['x-api-key'], 'unit-test-not-a-real-token');
    assert.equal(requests[0].headers.authorization, 'Bearer unit-test-not-a-real-token');
    assert.equal(requests[0].headers['harness-account'], 'test-account');
    assert.ok(requests[0].url.includes('accountIdentifier=account-a'));
  });
});

test('Harness read-only POST retries transient failures with the same body and extracts the SBOM', async () => {
  await withServer((req, res, body, requests) => {
    assert.equal(JSON.parse(body).spec.type, 'IMAGE');
    if (requests.length === 1) { res.statusCode = 503; res.end('temporary-sensitive-detail'); return; }
    res.setHeader('content-type', 'application/json'); res.end('{"sbom":"{\\"bomFormat\\":\\"CycloneDX\\",\\"components\\":[]}"}');
  }, async requests => {
    const result = await harnessRequest('POST', 'ssca', '/v1/orgs/org-a/projects/project-a/sbom-download', {
      body: { spec: { type: 'IMAGE' } }, retryBaseDelayMs: 0
    });
    assert.equal(result.sbom, '{"bomFormat":"CycloneDX","components":[]}');
    assert.equal(requests.length, 2);
    assert.equal(requests[0].method, 'POST');
    assert.equal(requests[1].method, 'POST');
  });
});

test('Harness rejects non-allowlisted and non-read-only endpoints', async () => {
  await withServer((req, res) => { res.end('should-not-be-returned'); }, async () => {
    await assert.rejects(harnessRequest('POST', 'code', '/repos', { body: {} }), /not allowlisted/);
    await assert.rejects(harnessRequest('GET', 'sto', '/api/v2/exemptions'), /not allowlisted/);
    await assert.rejects(harnessRequest('GET', 'code', '/../secrets'), /absolute API path/);
  });
});

test('Harness error responses do not expose response bodies or retry permanent HTTP failures', async () => {
  await withServer((req, res) => {
    const status = Number(new URL(req.url, 'http://localhost').searchParams.get('status'));
    res.statusCode = status; res.end('sensitive-backend-detail');
  }, async requests => {
    for (const status of [400, 401, 403, 404, 409, 410, 422, 501]) {
      await assert.rejects(harnessRequest('GET', 'code', '/repos', { params: { status } }), error => {
        assert.match(error.message, new RegExp(`HTTP ${status}`));
        assert.equal(error.status, status);
        assert.equal(error.retryable, false);
        assert.equal(error.attempts, 1);
        assert.ok(!error.message.includes('sensitive-backend-detail'));
        return true;
      });
    }
    assert.equal(requests.length, 8);
  });
});

test('Harness retries transient HTTP failures and exhausts the default budget', async () => {
  await withServer((req, res) => { res.statusCode = 503; res.end('sensitive-backend-detail'); }, async requests => {
    const delays = [];
    await assert.rejects(harnessRequest('GET', 'code', '/repos', {
      random: () => 0.5, sleep: async ms => { delays.push(ms); }
    }), error => {
      assert.equal(error.status, 503);
      assert.equal(error.code, 'TRANSIENT');
      assert.equal(error.attempts, 4);
      assert.ok(!error.message.includes('sensitive-backend-detail'));
      return true;
    });
    assert.equal(requests.length, 4);
    assert.deepEqual(delays, [500, 1000, 2000]);
  });
});

test('Harness retries every supported transient HTTP status', async () => {
  const requestsSeen = new Set();
  await withServer((req, res) => {
    const status = Number(new URL(req.url, 'http://localhost').searchParams.get('status'));
    if (status && !requestsSeen.has(status)) {
      requestsSeen.add(status); res.statusCode = status; res.end(); return;
    }
    res.setHeader('content-type', 'application/json'); res.end('[]');
  }, async requests => {
    for (const status of [408, 429, 500, 502, 503, 504]) {
      const result = await harnessRequest('GET', 'code', '/repos', { params: { status }, retries: 1, retryBaseDelayMs: 0 });
      assert.deepEqual(result, []);
    }
    assert.equal(requests.length, 12);
  });
});

test('Harness honors delta-seconds and HTTP-date Retry-After values', async () => {
  await withServer((req, res, body, requests) => {
    if (requests.length === 1) {
      res.statusCode = 429; res.setHeader('retry-after', '1'); res.end(); return;
    }
    if (requests.length === 2) {
      res.statusCode = 503; res.setHeader('retry-after', new Date(Date.now() + 2000).toUTCString()); res.end(); return;
    }
    res.setHeader('content-type', 'application/json'); res.end('[]');
  }, async requests => {
    const delays = [];
    const result = await harnessRequest('GET', 'code', '/repos', {
      random: () => 0, sleep: async ms => { delays.push(ms); }
    });
    assert.deepEqual(result, []);
    assert.equal(requests.length, 3);
    assert.equal(delays[0], 1000);
    assert.ok(delays[1] > 0 && delays[1] <= 2000);
  });
});

test('Harness defers rather than truncating a Retry-After wait beyond its limit', async () => {
  await withServer((req, res) => {
    res.statusCode = 429; res.setHeader('retry-after', '120'); res.end('sensitive-backend-detail');
  }, async requests => {
    await assert.rejects(harnessRequest('GET', 'code', '/repos', {
      maxRetryWaitMs: 1000, sleep: async () => { assert.fail('must not sleep beyond the wait limit'); }
    }), error => {
      assert.equal(error.code, 'RETRY_DEFERRED');
      assert.equal(error.retryAfterMs, 120000);
      assert.equal(error.attempts, 1);
      assert.ok(!error.message.includes('sensitive-backend-detail'));
      return true;
    });
    assert.equal(requests.length, 1);
  });
});

test('Harness retries connection failures without repeating successful requests', async () => {
  await withServer((req, res, body, requests) => {
    if (requests.length < 3) { req.socket.destroy(); return; }
    res.setHeader('content-type', 'application/json'); res.end('[{"identifier":"recovered"}]');
  }, async requests => {
    const result = await harnessRequest('GET', 'code', '/repos', { retryBaseDelayMs: 0 });
    assert.equal(result[0].identifier, 'recovered');
    assert.equal(requests.length, 3);
  });
});

test('Harness retries a timed-out request within its budget', async t => {
  const oldToken = process.env.HARNESS_API_KEY;
  process.env.HARNESS_API_KEY = '[redacted]]';
  const originalFetch = globalThis.fetch;
  let requests = 0;
  globalThis.fetch = async (url, init) => {
    requests++;
    assert.equal(init.method, 'GET');
    assert.ok(init.signal instanceof AbortSignal);
    if (requests === 1) {
      const error = new Error('simulated timeout');
      error.name = 'TimeoutError';
      throw error;
    }
    return new Response('[{"identifier":"after-timeout"}]', { headers: { 'content-type': 'application/json' } });
  };
  t.after(() => {
    globalThis.fetch = originalFetch;
    if (oldToken === undefined) delete process.env.HARNESS_API_KEY;
    else process.env.HARNESS_API_KEY = oldToken;
  });
  const result = await harnessRequest('GET', 'code', '/repos', { timeoutMs: 5, retries: 1, retryBaseDelayMs: 0 });
  assert.equal(result[0].identifier, 'after-timeout');
  assert.equal(requests, 2);
});

test('Harness validates retry and timeout settings before sending a request', async () => {
  await withServer((req, res) => { res.end('[]'); }, async requests => {
    for (const options of [{ retries: -1 }, { retries: 1.5 }, { retries: 11 }, { timeoutMs: 0 }, { timeoutMs: NaN }, { retryBaseDelayMs: -1 }, { maxRetryWaitMs: -1 }]) {
      await assert.rejects(harnessRequest('GET', 'code', '/repos', options), /must be an integer between/);
    }
    assert.equal(requests.length, 0);
  });
});

test('Harness CLI honors retry options and rejects invalid values', async () => {
  await withServer((req, res) => { res.statusCode = 503; res.end('sensitive-backend-detail'); }, async requests => {
    const run = args => new Promise((resolve, reject) => {
      const child = require('node:child_process').spawn(process.execPath, [path.join(__dirname, 'harness-api.cjs'), 'GET', 'code', '/repos', ...args], { env: process.env });
      let stdout = '', stderr = '';
      child.stdout.on('data', chunk => { stdout += chunk; });
      child.stderr.on('data', chunk => { stderr += chunk; });
      child.on('error', reject);
      child.on('close', status => resolve({ status, stdout, stderr }));
    });
    const disabled = await run(['--retries', '0']);
    assert.equal(disabled.status, 1);
    assert.match(disabled.stderr, /HTTP 503/);
    assert.ok(!disabled.stderr.includes('sensitive-backend-detail'));
    assert.equal(requests.length, 1);
    const invalid = await run(['--retries', 'not-a-number']);
    assert.equal(invalid.status, 1);
    assert.match(invalid.stderr, /retries must be an integer between 0 and 10/);
    assert.equal(requests.length, 1);
  });
});

test('Harness output sanitizes secret fields and preserves public metadata', () => {
  const result = sanitizeResponseData({
    identifier: 'repo-a', token: 'secret-token', nested: { password: 'secret-password', algorithm: 'ML-KEM-768' }
  });
  assert.equal(result.identifier, 'repo-a');
  assert.equal(result.token, '[REDACTED]');
  assert.equal(result.nested.password, '[REDACTED]');
  assert.equal(result.nested.algorithm, 'ML-KEM-768');
  assert.ok(!JSON.stringify(result).includes('secret-token'));
  assert.ok(!JSON.stringify(result).includes('secret-password'));
});

test('Harness CLI does not print secret response values', async () => {
  await withServer((req, res) => {
    res.setHeader('content-type', 'application/json');
    res.end('{"identifier":"repo-a","token":"secret-cli-token","nested":{"password":"secret-cli-password","algorithm":"ML-KEM-768"}}');
  }, async () => {
    const result = await new Promise((resolve, reject) => {
      const child = require('node:child_process').spawn(process.execPath, [path.join(__dirname, 'harness-api.cjs'), 'GET', 'code', '/repos', '--retries', '0'], { env: process.env });
      let stdout = '', stderr = '';
      child.stdout.on('data', chunk => { stdout += chunk; });
      child.stderr.on('data', chunk => { stderr += chunk; });
      child.on('error', reject);
      child.on('close', status => resolve({ status, stdout, stderr }));
    });
    assert.equal(result.status, 0, result.stderr);
    const output = JSON.parse(result.stdout);
    assert.equal(output.identifier, 'repo-a');
    assert.equal(output.token, '[REDACTED]');
    assert.equal(output.nested.password, '[REDACTED]');
    assert.equal(output.nested.algorithm, 'ML-KEM-768');
    assert.ok(!result.stdout.includes('secret-cli-token'));
    assert.ok(!result.stdout.includes('secret-cli-password'));
  });
});

test('Harness requires an existing API key', async () => {
  const old = process.env.HARNESS_API_KEY;
  delete process.env.HARNESS_API_KEY;
  try { await assert.rejects(harnessRequest('GET', 'code', '/repos'), /HARNESS_API_KEY is required/); }
  finally { if (old !== undefined) process.env.HARNESS_API_KEY = old; }
});
