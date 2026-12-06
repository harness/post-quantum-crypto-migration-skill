#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const { redactString, redactValue } = require('./redaction.cjs');

const DEFAULT_TIMEOUT_MS = 10000;
const DEFAULT_RETRIES = 3;
const MAX_OUTPUT_BYTES = 1024 * 1024;

function integer(value, fallback, name, minimum, maximum) {
  const resolved = value === undefined ? fallback : value;
  if (!Number.isInteger(resolved) || resolved < minimum || resolved > maximum) throw new Error(`${name} must be an integer between ${minimum} and ${maximum}`);
  return resolved;
}

function parseTarget(input, address) {
  let host = String(input || '').trim(), port = 22;
  if (host.startsWith('[') && host.includes(']')) {
    const close = host.indexOf(']');
    const remainder = host.slice(close + 1);
    if (remainder && !/^:\d+$/.test(remainder)) throw new Error('Invalid SSH target');
    if (remainder) port = Number(remainder.slice(1));
    host = host.slice(1, close);
  } else if (/^[^:]+:\d+$/.test(host)) {
    const index = host.lastIndexOf(':');
    port = Number(host.slice(index + 1));
    host = host.slice(0, index);
  }
  if (!host || /[\s\x00-\x1f\x7f]/.test(host) || host.startsWith('-')) throw new Error('Invalid SSH host');
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('SSH port must be between 1 and 65535');
  if (address && (/[\s\x00-\x1f\x7f]/.test(address) || address.startsWith('-'))) throw new Error('Invalid SSH address');
  return { host, port, address: address || null };
}

function runProcess(command, args, timeoutMs) {
  return new Promise(resolve => {
    let stdout = '', stderr = '', timedOut = false, settled = false;
    const child = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'], env: { PATH: process.env.PATH || '', LANG: 'C' } });
    const finish = result => { if (!settled) { settled = true; clearTimeout(timer); resolve(result); } };
    const timer = setTimeout(() => { timedOut = true; child.kill('SIGTERM'); }, timeoutMs);
    child.stdout.on('data', chunk => { if (Buffer.byteLength(stdout) < MAX_OUTPUT_BYTES) stdout += chunk.toString('utf8'); });
    child.stderr.on('data', chunk => { if (Buffer.byteLength(stderr) < MAX_OUTPUT_BYTES) stderr += chunk.toString('utf8'); });
    child.on('error', error => finish({ code: null, stdout, stderr, timedOut, error }));
    child.on('close', code => finish({ code, stdout, stderr, timedOut, error: null }));
  });
}

const HYBRID_KEX = new Set([
  'mlkem768x25519-sha256',
  'mlkem768nistp256-sha256',
  'mlkem1024nistp384-sha384',
  'sntrup761x25519-sha512',
  'sntrup761x25519-sha512@openssh.com'
]);
function classifyKex(value) {
  if (!value) return 'unknown';
  const normalized = String(value).toLowerCase();
  if (HYBRID_KEX.has(normalized)) return 'hybrid';
  if (/^(?:curve25519|ecdh-|diffie-|rsa-|dsa-|ecdsa-)/i.test(normalized)) return 'classical';
  return 'unknown';
}

function classifyHostKey(value) {
  if (!value) return 'unknown';
  if (/^(?:ssh-rsa|rsa-sha2-|ssh-dss|ecdsa-|sk-ecdsa-|ssh-ed25519|sk-ssh-ed25519)/i.test(value)) return 'vulnerable';
  if (/(?:ml-dsa|slh-dsa|sphincs|lms|xmss)/i.test(value)) return 'not_vulnerable';
  return 'unknown';
}

function errorKind(result) {
  if (result.error && result.error.code === 'ENOENT') return 'unsupported';
  if (result.timedOut || /timed out|Connection timeout/i.test(result.stderr)) return 'timeout';
  if (/Could not resolve hostname|Name or service not known|nodename nor servname provided|Temporary failure in name resolution/i.test(result.stderr)) return 'dns_error';
  if (/Connection refused|Connection reset|Network is unreachable|Connection closed|Broken pipe/i.test(result.stderr)) return 'transient';
  if (/invalid option|Bad configuration option|unsupported|no matching key exchange|no matching host key type|no matching cipher/i.test(result.stderr)) return 'unsupported';
  return 'error';
}

function sleep(ms) { return new Promise(resolve => setTimeout(resolve, ms)); }

async function retryTransient(operation, options = {}) {
  const retries = integer(options.retries, DEFAULT_RETRIES, 'retries', 0, 10);
  const baseDelayMs = integer(options.retryBaseDelayMs, 1000, 'retryBaseDelayMs', 0, 30000);
  const random = options.random || Math.random;
  const wait = options.sleep || sleep;
  for (let attempt = 0; ; attempt++) {
    const result = await operation();
    if (!['timeout', 'transient', 'dns_error'].includes(result.error_kind) || attempt >= retries) return { ...result, attempts: attempt + 1 };
    if (result.error_kind === 'dns_error' && !/Temporary failure|try again/i.test(result.error || '')) return { ...result, attempts: attempt + 1 };
    const cap = Math.min(30000, baseDelayMs * (2 ** attempt));
    await wait(Math.floor(random() * cap));
  }
}

function serverProposalList(stderr, field) {
  let inServerProposal = false;
  for (const line of stderr.split(/\r?\n/)) {
    if (/local client KEXINIT proposal/i.test(line)) { inServerProposal = false; continue; }
    if (/peer server KEXINIT proposal/i.test(line)) { inServerProposal = true; continue; }
    if (!inServerProposal) continue;
    if (/kex: algorithm:/i.test(line)) break;
    const match = line.match(new RegExp(`${field}:\\s*(\\S+)`, 'i'));
    if (match) return match[1].split(',');
  }
  return [];
}

async function negotiate(target, options) {
  const destination = target.address || target.host;
  const args = [
    '-F', '/dev/null', '-vv',
    '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none', '-o', 'IdentityFile=/dev/null',
    '-o', 'PasswordAuthentication=no', '-o', 'KbdInteractiveAuthentication=no', '-o', 'ChallengeResponseAuthentication=no',
    '-o', 'PreferredAuthentications=publickey', '-o', 'StrictHostKeyChecking=no',
    '-o', 'UserKnownHostsFile=/dev/null', '-o', 'GlobalKnownHostsFile=/dev/null',
    '-o', 'ConnectionAttempts=1', '-o', `ConnectTimeout=${Math.max(1, Math.ceil(options.timeoutMs / 1000))}`,
    '-p', String(target.port), destination
  ];
  const result = await runProcess(options.sshCommand || 'ssh', args, options.timeoutMs);
  const stderr = result.stderr;
  const keyExchange = stderr.match(/kex: algorithm:\s*(\S+)/i)?.[1] || null;
  const hostKeyAlgorithm = stderr.match(/kex: host key algorithm:\s*(\S+)/i)?.[1] || null;
  const remoteSoftware = stderr.match(/Remote protocol version:\s*(.+)/i)?.[1]?.trim() || null;
  const observedAddress = stderr.match(/Connecting to [^\s]+ \[([^\]]+)\]/i)?.[1] || target.address;
  const offeredKex = serverProposalList(stderr, 'KEX algorithms');
  const offeredHostKeys = serverProposalList(stderr, 'host key algorithms');
  const authenticationDenied = /Permission denied|no more authentication methods/i.test(stderr);
  const errorKindValue = keyExchange ? null : errorKind(result);
  return {
    success: Boolean(keyExchange), key_exchange: keyExchange,
    key_exchange_observation: classifyKex(keyExchange), host_key_algorithm: hostKeyAlgorithm,
    host_key_quantum_risk: classifyHostKey(hostKeyAlgorithm), remote_software: remoteSoftware,
    observed_address: observedAddress, offered_key_exchanges: offeredKex,
    offered_host_key_algorithms: offeredHostKeys, authentication_attempted: false,
    authentication_outcome: authenticationDenied ? 'not_attempted' : 'unknown',
    error: keyExchange ? null : redactString(stderr || result.error?.message || 'SSH negotiation failed'),
    error_kind: errorKindValue
  };
}

async function scanHostKeys(target, options) {
  const destination = target.address || target.host;
  const result = await runProcess(options.keyscanCommand || 'ssh-keyscan', ['-T', String(Math.max(1, Math.ceil(options.timeoutMs / 1000))), '-p', String(target.port), destination], options.timeoutMs);
  const keys = [];
  for (const line of result.stdout.split(/\r?\n/)) {
    if (!line.trim() || line.startsWith('#')) continue;
    const [, keyType, blob] = line.trim().split(/\s+/);
    if (!keyType || !blob) continue;
    keys.push({
      key_type: keyType,
      quantum_risk: classifyHostKey(keyType),
      fingerprint: `SHA256:${crypto.createHash('sha256').update(Buffer.from(blob, 'base64')).digest('base64').replace(/=+$/, '')}`
    });
  }
  return {
    host_keys: keys,
    error: keys.length ? null : redactString(result.stderr || result.error?.message || 'No SSH host keys observed'),
    error_kind: keys.length ? null : errorKind(result)
  };
}

async function scanSsh(input, options = {}) {
  const target = parseTarget(input, options.address);
  const timeoutMs = integer(options.timeoutMs, DEFAULT_TIMEOUT_MS, 'timeoutMs', 1, 300000);
  const settings = { ...options, timeoutMs };
  const startedAt = new Date().toISOString();
  const versionResult = await runProcess(options.sshCommand || 'ssh', ['-V'], Math.min(timeoutMs, 5000));
  const version = versionResult.stderr.split(/\r?\n/)[0]?.trim() || versionResult.stdout.split(/\r?\n/)[0]?.trim() || 'unknown';
  const negotiationResult = await retryTransient(() => negotiate(target, settings), settings);
  const keyscanResult = await retryTransient(() => scanHostKeys(target, settings), settings);
  const limitations = ['Authentication was not attempted; KEX and public host-key observations are independent.'];
  if (keyscanResult.error) limitations.push(`Host-key scan: ${keyscanResult.error}`);
  if (negotiationResult.error) limitations.push(`Negotiation: ${negotiationResult.error}`);
  if (version === 'unknown') limitations.push('OpenSSH version could not be determined.');
  let status = 'error';
  if (negotiationResult.success && keyscanResult.host_keys.length) status = 'success';
  else if (negotiationResult.success || keyscanResult.host_keys.length) status = 'partial';
  else if (negotiationResult.error_kind === 'unsupported' || keyscanResult.error_kind === 'unsupported') status = 'unsupported';
  else if (negotiationResult.error_kind === 'dns_error' || keyscanResult.error_kind === 'dns_error') status = 'dns_error';
  else if (negotiationResult.error_kind === 'timeout' || keyscanResult.error_kind === 'timeout') status = 'error';
  return {
    schema_version: '1.0.0', started_at: startedAt, completed_at: new Date().toISOString(),
    tool: { name: 'OpenSSH', version },
    target: { host: target.host, port: target.port, address: negotiationResult.observed_address },
    status,
    attempts: { negotiation: negotiationResult.attempts, host_key_scan: keyscanResult.attempts },
    negotiation: {
      success: negotiationResult.success,
      key_exchange: negotiationResult.key_exchange,
      key_exchange_observation: negotiationResult.key_exchange_observation,
      host_key_algorithm: negotiationResult.host_key_algorithm,
      host_key_quantum_risk: negotiationResult.host_key_quantum_risk,
      remote_software: negotiationResult.remote_software,
      offered_key_exchanges: negotiationResult.offered_key_exchanges,
      offered_host_key_algorithms: negotiationResult.offered_host_key_algorithms,
      authentication_attempted: false,
      authentication_outcome: negotiationResult.authentication_outcome,
      error: negotiationResult.error
    },
    host_keys: keyscanResult.host_keys,
    limitations,
    error: negotiationResult.error || keyscanResult.error || null
  };
}

function parseArguments() {
  const args = process.argv.slice(2);
  if (args.length === 1 && ['--help', '-h'].includes(args[0])) {
    console.log('Usage: node scan-ssh.cjs <host[:port]> [--address <ip>] [--out <file>] [--timeout-ms 10000] [--retries 3]');
    process.exit(0);
  }
  const input = args.shift();
  const options = {};
  let output;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--out') output = args[++i];
    else if (args[i] === '--timeout-ms') options.timeoutMs = Number(args[++i]);
    else if (args[i] === '--retries') options.retries = Number(args[++i]);
    else if (args[i] === '--address') options.address = args[++i];
    else if (args[i] === '--ssh-command') options.sshCommand = args[++i];
    else if (args[i] === '--keyscan-command') options.keyscanCommand = args[++i];
    else throw new Error(`Unknown option: ${args[i]}`);
  }
  if (!input) throw new Error('Usage: node scan-ssh.cjs <host[:port]> [--address <ip>] [--out <file>] [--timeout-ms 10000] [--retries 3]');
  return { input, options, output };
}

async function main() {
  const { input, options, output } = parseArguments();
  const result = await scanSsh(input, options);
  const serialized = JSON.stringify(redactValue(result), null, 2) + '\n';
  if (output) {
    const destination = path.resolve(output);
    fs.mkdirSync(path.dirname(destination), { recursive: true });
    const temporary = `${destination}.${process.pid}.tmp`;
    try {
      fs.writeFileSync(temporary, serialized, { mode: 0o600 });
      fs.renameSync(temporary, destination);
    } finally { if (fs.existsSync(temporary)) fs.unlinkSync(temporary); }
  } else process.stdout.write(serialized);
  console.error(`SSH scan ${result.status}: ${result.target.host}:${result.target.port}`);
  if (!['success', 'partial'].includes(result.status)) process.exitCode = 1;
}

if (require.main === module) main().catch(error => { console.error(error.message); process.exitCode = 1; });

module.exports = { scanSsh, parseTarget, classifyKex, classifyHostKey, retryTransient };
