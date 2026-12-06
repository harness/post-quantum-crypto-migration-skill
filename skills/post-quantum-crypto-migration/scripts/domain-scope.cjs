#!/usr/bin/env node
'use strict';

const { domainToASCII } = require('node:url');

function normalizeHostname(value) {
  return domainToASCII(String(value || '').trim().toLowerCase().replace(/\.+$/, ''));
}

function parseDomainInput(input, options = {}) {
  let value = String(input || '').trim();
  let port = null;
  if (value.includes('://')) {
    const explicitPort = value.match(/^[a-z][a-z0-9+.-]*:\/\/[^/]*:(\d+)(?:\/|$)/i)?.[1];
    const url = new URL(value);
    value = url.hostname;
    if (url.port) port = Number(url.port);
    else if (explicitPort) port = Number(explicitPort);
  } else {
    const match = value.match(/^(.*):([0-9]+)$/);
    if (match && !match[1].includes(']')) {
      value = match[1];
      port = Number(match[2]);
    }
    value = value.replace(/^\[|\]$/g, '').replace(/\/.*$/, '');
  }
  const root = normalizeHostname(value);
  if (!root || !root.includes('.') || /[^a-z0-9.-]/.test(root)) throw new Error('Invalid domain input');
  if (port !== null && (!Number.isInteger(port) || port < 1 || port > 65535)) throw new Error('Invalid port input');
  return { root, port, includeSubdomains: options.apexOnly !== true };
}

function isExactDomainOrSubdomain(root, candidate) {
  const normalizedRoot = normalizeHostname(root), normalizedCandidate = normalizeHostname(candidate);
  return normalizedCandidate === normalizedRoot || normalizedCandidate.endsWith('.' + normalizedRoot);
}

function candidateDecision(root, candidate, options = {}) {
  const normalized = normalizeHostname(candidate);
  if (normalized.startsWith('*.')) return { decision: 'excluded', reason: 'Wildcard name; discover concrete hostnames before validation.' };
  if (!isExactDomainOrSubdomain(root, normalized)) return { decision: 'out_of_scope', reason: 'Outside the exact supplied DNS suffix.' };
  if (options.ownership === 'third_party') return { decision: 'out_of_scope', reason: 'Unconfirmed third-party target.' };
  if (options.ownership !== 'confirmed') return { decision: 'needs_validation', reason: 'Domain/organization association is not established.' };
  if (options.authorizedInfrastructure !== true) return { decision: 'needs_validation', reason: 'Resolved infrastructure has not been authorized for active TLS probing.' };
  return { decision: 'validate', reason: 'Exact-suffix domain with confirmed ownership and authorized infrastructure.' };
}

if (require.main === module) {
  try {
    const args = process.argv.slice(2);
    if (args.length === 1 && ['--help', '-h'].includes(args[0])) {
      console.log('Usage: node domain-scope.cjs <domain[:port] | URL> [--apex-only]');
      return;
    }
    const input = args.shift();
    if (!input || args.some(arg => !['--apex-only'].includes(arg))) {
      console.error('Usage: node domain-scope.cjs <domain[:port] | URL> [--apex-only]');
      process.exit(2);
    }
    const result = parseDomainInput(input, { apexOnly: args.includes('--apex-only') });
    console.log(JSON.stringify(result, null, 2) + '\n');
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
}

module.exports = { normalizeHostname, parseDomainInput, isExactDomainOrSubdomain, candidateDecision };
