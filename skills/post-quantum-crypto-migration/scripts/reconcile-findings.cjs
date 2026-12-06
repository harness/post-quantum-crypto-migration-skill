#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const readline = require('node:readline');
const { validateFindingFile, validateDiscoveryLogFile } = require('./pqc-lib.cjs');

function findFiles(root, name) {
  const files = [];
  if (!fs.existsSync(root)) return files;
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue;
    const file = path.join(root, entry.name);
    if (entry.isDirectory()) files.push(...findFiles(file, name));
    else if (entry.isFile() && (!name || entry.name === name)) files.push(file);
  }
  return files.sort();
}

function shardFor(trackingId) {
  return `shard-${crypto.createHash('sha256').update(trackingId).digest('hex').slice(0, 8)}`;
}

async function recordInShard(file, trackingId) {
  const input = fs.createReadStream(file, { encoding: 'utf8' });
  const lines = readline.createInterface({ input, crlfDelay: Infinity });
  let line = 0;
  for await (const text of lines) {
    line++;
    if (!text.trim()) continue;
    const record = JSON.parse(text);
    if (record.tracking_id === trackingId) return { record, path: file, line };
    if (record.tracking_id > trackingId) break;
  }
  return null;
}

function linkError(finding, message) {
  return `${finding.id}: ${message}`;
}

function validateLink(finding, found) {
  if (!found) return linkError(finding, `references missing discovery record ${finding.discovery_tracking_id}`);
  const { record, path: file, line } = found;
  const location = `${file}:${line}`;
  if (record.status !== 'verified') return linkError(finding, `discovery record ${record.tracking_id} is not verified (${location})`);
  if (!record.agent_id) return linkError(finding, `discovery record ${record.tracking_id} has no assigned agent (${location})`);
  if (!record.validation || record.validation.result !== 'verified' || !record.validation.agent_id || !record.validation.skill) return linkError(finding, `discovery record ${record.tracking_id} lacks agent/skill validation (${location})`);
  if (finding.discovery_revision !== undefined && finding.discovery_revision !== record.revision) return linkError(finding, `discovery revision ${finding.discovery_revision} differs from record revision ${record.revision} (${location})`);
  return null;
}

async function reconcileFindings(runDir, options = {}) {
  const artifactRoot = path.resolve(options.artifactRoot || runDir);
  const errors = [];
  const logs = findFiles(path.join(runDir, 'observations'), 'discovery-log.json');
  const records = new Map();
  for (const log of logs) {
    const validated = validateDiscoveryLogFile(log);
    errors.push(...validated.errors);
    for (const record of validated.discoveryLog.records || []) {
      const previous = records.get(record.tracking_id);
      if (previous) errors.push(`${log}: duplicate tracking_id ${record.tracking_id}; first declared in ${previous.path}`);
      else records.set(record.tracking_id, { record, path: log, line: null });
    }
  }
  const manifestPath = path.join(runDir, 'workflow-manifest.json');
  const shards = fs.existsSync(manifestPath) ? JSON.parse(fs.readFileSync(manifestPath, 'utf8')).shards || [] : [];
  const shardPaths = new Map(shards.map(shard => [shard.shard_id, path.resolve(runDir, shard.path)]));
  const findingFiles = findFiles(path.join(runDir, 'findings'), '').filter(file => /^PQC-.*\.json$/.test(path.basename(file)));
  if (!findingFiles.length) errors.push(`${runDir}/findings: no PQC finding JSON files found`);
  let reconciled = 0;
  for (const file of findingFiles) {
    const validated = validateFindingFile(file, { artifactRoot });
    errors.push(...validated.errors);
    const finding = validated.finding;
    let found;
    const expectedShard = shardFor(finding.discovery_tracking_id);
    if (shardPaths.has(expectedShard)) found = await recordInShard(shardPaths.get(expectedShard), finding.discovery_tracking_id);
    const monolithic = records.get(finding.discovery_tracking_id);
    if (found && monolithic) errors.push(linkError(finding, `discovery record ${finding.discovery_tracking_id} appears in both ${found.path} and ${monolithic.path}`));
    if (!found && monolithic) found = monolithic;
    const error = validateLink(finding, found);
    if (error) errors.push(error);
    else reconciled++;
  }
  return { findings: findingFiles.length, reconciled, errors };
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 1 && ['--help', '-h'].includes(args[0])) {
    console.log('Usage: node reconcile-findings.cjs <run-dir> [--artifact-root <dir>]');
    return;
  }
  const runArg = args.shift();
  let artifactRoot;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--artifact-root') artifactRoot = args[++i];
    else {
      console.error('Usage: node reconcile-findings.cjs <run-dir> [--artifact-root <dir>]');
      process.exit(2);
    }
  }
  if (!runArg) {
    console.error('Usage: node reconcile-findings.cjs <run-dir> [--artifact-root <dir>]');
    process.exit(2);
  }
  const result = await reconcileFindings(path.resolve(runArg), { artifactRoot });
  if (result.errors.length) {
    console.error(result.errors.join('\n'));
    console.error(`FAIL: reconciled ${result.reconciled}/${result.findings} findings`);
    process.exit(1);
  }
  console.log(`PASS: reconciled ${result.reconciled}/${result.findings} findings with verified agent-backed discovery records`);
}

if (require.main === module) main().catch(error => { console.error(error.message); process.exit(1); });

module.exports = { reconcileFindings, shardFor };
