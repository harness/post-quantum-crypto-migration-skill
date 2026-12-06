#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { redactValue } = require('./redaction.cjs');

const SERVICES = {
  code: { prefix: '/gateway/code/api/v1', get: [/^\/repos(?:\/|$)/, /^\/code-search(?:\/|$)/] },
  sto: { prefix: '/gateway/sto', get: [/^\/api\/v2\/(?:artifacts|scans|repositories|issues)(?:\/|$)/] },
  'artifact-registry': { prefix: '/har/api', get: [/^\/v1\/spaces\//, /^\/v1\/registry\//, /^\/v3\/(?:scans|signing-keys)(?:\/|$)/] },
  ssca: { prefix: '/gateway/ssca-manager', get: [], post: [/^\/v1\/orgs\/[^/]+\/projects\/[^/]+\/sbom-(?:download|score)$/] }
};
const MAX_RESPONSE_BYTES = 25 * 1024 * 1024;
const DEFAULT_RETRIES = 3;
const DEFAULT_TIMEOUT_MS = 30000;
const DEFAULT_RETRY_BASE_DELAY_MS = 1000;
const MAX_RETRY_DELAY_MS = 30000;
const DEFAULT_MAX_RETRY_WAIT_MS = 120000;
const RETRYABLE_STATUSES = new Set([408, 429, 500, 502, 503, 504]);

function boundedInteger(value, fallback, name, minimum, maximum) {
  const resolved = value === undefined ? fallback : value;
  if (!Number.isInteger(resolved) || resolved < minimum || resolved > maximum) {
    throw new Error(`${name} must be an integer between ${minimum} and ${maximum}`);
  }
  return resolved;
}

function retryAfterMs(value, now) {
  if (!value) return null;
  if (/^\d+$/.test(value.trim())) return Number(value) * 1000;
  const at = Date.parse(value);
  return Number.isFinite(at) ? Math.max(0, at - now) : null;
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function requestError(message, details = {}) {
  const error = new Error(message);
  Object.assign(error, details);
  return error;
}

function sanitizeResponseData(data) {
  return redactValue(data);
}

function usage() {
  console.log(`Usage:
  HARNESS_API_KEY=<existing-token> node harness-api.cjs GET <code|sto|artifact-registry> <path> [--param key=value ...] [--out <file>] [--retries 3] [--timeout-ms 30000]
  HARNESS_API_KEY=<existing-token> node harness-api.cjs POST ssca <path> --body <request-spec.json> --out <file> [--retries 3] [--timeout-ms 30000]

Examples:
  node harness-api.cjs GET code /repos --param accountIdentifier=ACCOUNT_ID
  node harness-api.cjs GET code /repos/REPO/code-search --param accountIdentifier=ACCOUNT_ID --param query=ML-KEM
  node harness-api.cjs GET sto /api/v2/artifacts --param accountId=ACCOUNT_ID --param orgId=ORG_ID --param projectId=PROJECT_ID
  node harness-api.cjs GET artifact-registry /v1/spaces/ACCOUNT/ORG/PROJECT/+/registries
  node harness-api.cjs POST ssca /v1/orgs/ORG/projects/PROJECT/sbom-download --body existing-step-spec.json --out sbom.json

Only allowlisted read-only routes are accepted. Transient HTTP/network failures use at most three retries with jittered exponential backoff and Retry-After handling. Secrets and error-response bodies are never logged.`);
}

async function harnessRequest(method, serviceName, endpoint, options = {}) {
  const service = SERVICES[serviceName];
  if (!service) throw new Error(`Unsupported Harness service: ${serviceName}`);
  if (!endpoint.startsWith('/') || endpoint.includes('..')) throw new Error('Endpoint must be an absolute API path without ..');
  const allowed = (method === 'GET' ? service.get : service.post || []).some(pattern => pattern.test(endpoint));
  if (!allowed) throw new Error(`Harness ${method} endpoint is not allowlisted: ${endpoint}`);
  const token = process.env.HARNESS_API_KEY;
  if (!token) throw new Error('HARNESS_API_KEY is required; use an existing read-only API token and never print it');
  const base = process.env.HARNESS_API_BASE_URL || 'https://app.harness.io';
  const url = new URL(service.prefix + endpoint, base);
  if (!['https:', 'http:'].includes(url.protocol)) throw new Error('Harness API base URL must use HTTP(S)');
  for (const [key, value] of Object.entries(options.params || {})) url.searchParams.append(key, String(value));
  const headers = {
    accept: 'application/json', authorization: `Bearer ${token}`, 'x-api-key': token,
    'user-agent': 'post-quantum-crypto-migration/1.0'
  };
  if (process.env.HARNESS_ACCOUNT_ID) headers['Harness-Account'] = process.env.HARNESS_ACCOUNT_ID;
  const retries = boundedInteger(options.retries, DEFAULT_RETRIES, 'retries', 0, 10);
  const timeoutMs = boundedInteger(options.timeoutMs, DEFAULT_TIMEOUT_MS, 'timeoutMs', 1, 300000);
  const baseDelayMs = boundedInteger(options.retryBaseDelayMs, DEFAULT_RETRY_BASE_DELAY_MS, 'retryBaseDelayMs', 0, MAX_RETRY_DELAY_MS);
  const maxWaitMs = boundedInteger(options.maxRetryWaitMs, DEFAULT_MAX_RETRY_WAIT_MS, 'maxRetryWaitMs', 0, 3600000);
  const random = options.random || Math.random;
  const wait = options.sleep || sleep;
  if (method === 'POST' && !options.body) throw new Error('POST requires --body with an existing read-only SBOM request specification');
  if (method === 'POST') headers['content-type'] = 'application/json';

  for (let attempt = 0; ; attempt++) {
    const init = { method, headers, signal: AbortSignal.timeout(timeoutMs) };
    if (method === 'POST') init.body = JSON.stringify(options.body);
    let response;
    try {
      response = await fetch(url, init);
    } catch (cause) {
      const cancelled = cause && cause.name === 'AbortError';
      const retryable = !cancelled;
      const error = requestError(`Harness ${method} ${serviceName} ${cancelled ? 'request was cancelled' : cause && cause.name === 'TimeoutError' ? 'request timed out' : 'network request failed'}; response body omitted`, {
        code: cancelled ? 'CANCELLED' : 'TRANSIENT', retryable, attempts: attempt + 1
      });
      if (!retryable || attempt >= retries) throw error;
      const cap = Math.min(MAX_RETRY_DELAY_MS, baseDelayMs * (2 ** attempt));
      const delay = Math.floor(random() * cap);
      if (delay > maxWaitMs) throw requestError(`Harness ${method} ${serviceName} retry delay exceeds the ${maxWaitMs} ms wait limit; no further request made`, { code: 'RETRY_DEFERRED', retryable: true, retryAfterMs: delay, attempts: attempt + 1 });
      await wait(delay);
      continue;
    }

    if (!response.ok) {
      const retryAfter = retryAfterMs(response.headers.get('retry-after'), Date.now());
      const retryable = RETRYABLE_STATUSES.has(response.status);
      if (response.body) await response.body.cancel().catch(() => {});
      const error = requestError(`Harness ${method} ${serviceName} request failed with HTTP ${response.status}; response body omitted`, {
        code: retryable ? response.status === 429 ? 'RATE_LIMITED' : 'TRANSIENT' : 'HTTP', retryable, status: response.status, retryAfterMs: retryAfter, attempts: attempt + 1
      });
      if (!retryable || attempt >= retries) throw error;
      const cap = Math.min(MAX_RETRY_DELAY_MS, baseDelayMs * (2 ** attempt));
      const backoff = Math.floor(random() * cap);
      const delay = retryAfter === null ? backoff : Math.max(backoff, retryAfter);
      if (delay > maxWaitMs) throw requestError(`Harness ${method} ${serviceName} retry required after ${delay} ms exceeds the ${maxWaitMs} ms wait limit; no further request made`, {
        code: 'RETRY_DEFERRED', retryable: true, status: response.status, retryAfterMs: delay, attempts: attempt + 1
      });
      await wait(delay);
      continue;
    }

    if (!response.body) return null;
    const reader = response.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > MAX_RESPONSE_BYTES) {
          await reader.cancel().catch(() => {});
          throw requestError('Harness response exceeded 25 MiB safety limit', { code: 'RESOURCE_LIMIT', retryable: false, attempts: attempt + 1 });
        }
        chunks.push(Buffer.from(value));
      }
    } catch (cause) {
      if (cause && cause.code === 'RESOURCE_LIMIT') throw cause;
      const cancelled = cause && cause.name === 'AbortError';
      const error = requestError(`Harness ${method} ${serviceName} ${cancelled ? 'response read was cancelled' : 'response read failed'}; response body omitted`, {
        code: cancelled ? 'CANCELLED' : 'TRANSIENT', retryable: !cancelled, attempts: attempt + 1
      });
      if (cancelled || attempt >= retries) throw error;
      const cap = Math.min(MAX_RETRY_DELAY_MS, baseDelayMs * (2 ** attempt));
      const delay = Math.floor(random() * cap);
      if (delay > maxWaitMs) throw requestError(`Harness ${method} ${serviceName} retry delay exceeds the ${maxWaitMs} ms wait limit; no further request made`, { code: 'RETRY_DEFERRED', retryable: true, retryAfterMs: delay, attempts: attempt + 1 });
      await wait(delay);
      continue;
    }
    const text = Buffer.concat(chunks).toString('utf8');
    if (!text) return null;
    try { return JSON.parse(text); } catch { return text; }
  }
}

function parseArguments(args) {
  const method = args.shift(), service = args.shift(), endpoint = args.shift();
  const options = { params: {} };
  let bodyFile, output;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--param') {
      const pair = args[++i], index = pair && pair.indexOf('=');
      if (!pair || index < 1) { console.error('--param requires key=value'); process.exit(2); }
      options.params[pair.slice(0, index)] = pair.slice(index + 1);
    } else if (args[i] === '--body') bodyFile = args[++i];
    else if (args[i] === '--out') output = args[++i];
    else if (args[i] === '--timeout-ms') options.timeoutMs = Number(args[++i]);
    else if (args[i] === '--retries') options.retries = Number(args[++i]);
    else { console.error(`Unknown option: ${args[i]}`); process.exit(2); }
  }
  return { method, service, endpoint, options, bodyFile, output };
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 1 && ['--help', '-h'].includes(args[0])) { usage(); return; }
  const { method, service, endpoint, options, bodyFile, output } = parseArguments(args);
  if (!['GET', 'POST'].includes(method) || !service || !endpoint) { usage(); process.exitCode = 2; return; }
  if (bodyFile) options.body = JSON.parse(fs.readFileSync(bodyFile, 'utf8'));
  const result = await harnessRequest(method, service, endpoint, options);
  const data = method === 'POST' && result && typeof result === 'object' && 'sbom' in result ? result.sbom : result;
  const sanitized = sanitizeResponseData(data);
  const serialized = typeof sanitized === 'string' ? sanitized : JSON.stringify(sanitized, null, 2) + '\n';
  if (output) { fs.mkdirSync(path.dirname(path.resolve(output)), { recursive: true }); fs.writeFileSync(output, serialized); }
  else process.stdout.write(serialized);
  console.error(`PASS: Harness ${method} ${service} read-only request completed${output ? `; wrote ${output}` : ''}`);
}

if (require.main === module) main().catch(error => { console.error(error.message); process.exitCode = 1; });

module.exports = { harnessRequest, sanitizeResponseData, SERVICES };
