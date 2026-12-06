#!/usr/bin/env node
'use strict';

const path = require('node:path');
const { validateFindingFile, validateFindingsDir, validateReportFile, validateTlsFile, validateSshFile, validateDiscoveryLogFile, validateWorkflowManifestFile, validateRunMetadataFile, validateSkill } = require('./pqc-lib.cjs');

function usage() {
  console.log(`Usage:
  node validate-artifacts.cjs skill [skill-dir]
  node validate-artifacts.cjs finding <finding.json> [--artifact-root <dir>]
  node validate-artifacts.cjs findings <findings-dir> [--artifact-root <dir>]
  node validate-artifacts.cjs report <report.json> [--findings-dir <dir>] [--artifact-root <dir>]
  node validate-artifacts.cjs tls <tls-results.json>
  node validate-artifacts.cjs ssh <ssh-results.json>
  node validate-artifacts.cjs discovery-log <discovery-log.json> [--findings-dir <dir>] [--artifact-root <dir>]
  node validate-artifacts.cjs run-metadata <run-metadata.json>
  node validate-artifacts.cjs workflow-manifest <workflow-manifest.json>

Uses only Node.js built-ins and the packaged JSON schemas.`);
}

const args = process.argv.slice(2);
if (args.length === 1 && ['--help', '-h'].includes(args[0])) {
  usage();
  return;
}
const command = args.shift();
let findingsDir, artifactRoot;
const positional = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--findings-dir') findingsDir = args[++i];
  else if (args[i] === '--artifact-root') artifactRoot = args[++i];
  else if (args[i].startsWith('--')) { console.error(`Unknown option: ${args[i]}`); process.exit(2); }
  else positional.push(args[i]);
}
try {
  let errors, result;
  if (command === 'skill' && positional.length <= 1) {
    errors = validateSkill(path.resolve(positional[0] || path.join(__dirname, '..')));
    result = 'skill package';
  } else if (command === 'finding' && positional.length === 1) {
    const file = path.resolve(positional[0]);
    const validated = validateFindingFile(file, { artifactRoot: artifactRoot && path.resolve(artifactRoot) });
    errors = validated.errors;
    result = 'finding';
  } else if (command === 'findings' && positional.length === 1) {
    const dir = path.resolve(positional[0]);
    const validated = validateFindingsDir(dir, { artifactRoot: artifactRoot && path.resolve(artifactRoot) });
    errors = validated.errors;
    result = `${validated.findings.length} findings`;
  } else if (command === 'report' && positional.length === 1) {
    const file = path.resolve(positional[0]);
    const validated = validateReportFile(file, { findingsDir: findingsDir && path.resolve(findingsDir), artifactRoot: artifactRoot && path.resolve(artifactRoot) });
    errors = validated.errors;
    result = `${validated.report.findings.length} report findings`;
  } else if (command === 'tls' && positional.length === 1) {
    const file = path.resolve(positional[0]);
    const validated = validateTlsFile(file);
    errors = validated.errors;
    result = `${validated.result.results.length} TLS endpoint results`;
  } else if (command === 'ssh' && positional.length === 1) {
    const file = path.resolve(positional[0]);
    const validated = validateSshFile(file);
    errors = validated.errors;
    result = `${validated.result.status} SSH result`;
  } else if (command === 'workflow-manifest' && positional.length === 1) {
    const file = path.resolve(positional[0]);
    const validated = validateWorkflowManifestFile(file);
    errors = validated.errors;
    result = `${validated.manifest.record_count} workflow records`;
  } else if (command === 'run-metadata' && positional.length === 1) {
    const file = path.resolve(positional[0]);
    const validated = validateRunMetadataFile(file);
    errors = validated.errors;
    result = `run metadata (${validated.metadata.state})`;
  } else if (command === 'discovery-log' && positional.length === 1) {
    const file = path.resolve(positional[0]);
    const validated = validateDiscoveryLogFile(file, { findingsDir: findingsDir && path.resolve(findingsDir), artifactRoot: artifactRoot && path.resolve(artifactRoot) });
    errors = validated.errors;
    result = `${validated.discoveryLog.records.length} discovery-log records`;
  } else {
    usage();
    process.exitCode = 2;
    return;
  }
  if (errors.length) {
    console.error(errors.join('\n'));
    process.exitCode = 1;
  } else {
    console.log(`PASS: ${result}`);
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
