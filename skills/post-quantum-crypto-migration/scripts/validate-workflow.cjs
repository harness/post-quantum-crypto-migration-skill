#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { validateJsonlFile } = require('./validate-jsonl.cjs');
const { validateWorkflowManifestFile } = require('./pqc-lib.cjs');
const { reconcileFindings } = require('./reconcile-findings.cjs');

function usage(exitCode = 2) {
  (exitCode === 0 ? console.log : console.error)('Usage: node validate-workflow.cjs <run-dir> [--jobs 16] [--max-errors 100] [--artifact-root <dir>]');
  process.exit(exitCode);
}

function findFiles(root, name) {
  const files = [];
  if (!fs.existsSync(root)) return files;
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue;
    const file = path.join(root, entry.name);
    if (entry.isDirectory()) files.push(...findFiles(file, name));
    else if (entry.isFile() && entry.name === name) files.push(file);
  }
  return files.sort();
}

async function validateWorkflow(runDir, jobs = 16, maxErrors = 100) {
  const tasks = [
    ...findFiles(path.join(runDir, 'discovery'), 'records.jsonl').map(file => ({ file, schema: 'discovery-record' })),
    ...findFiles(path.join(runDir, 'events'), 'transitions.jsonl').map(file => ({ file, schema: 'work-event' }))
  ];
  const results = new Array(tasks.length);
  let next = 0;
  async function worker() {
    while (next < tasks.length) {
      const index = next++;
      const task = tasks[index];
      try { results[index] = await validateJsonlFile(task.file, task.schema, maxErrors); }
      catch (error) { results[index] = { file: task.file, records: 0, errors: [`${task.file}: ${error.message}`] }; }
    }
  }
  await Promise.all(Array.from({ length: Math.min(jobs, tasks.length) }, worker));
  return results;
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 1 && ['--help', '-h'].includes(args[0])) usage(0);
  const runArg = args.shift();
  let jobs = 16, maxErrors = 100, artifactRoot;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--jobs') jobs = Number(args[++i]);
    else if (args[i] === '--max-errors') maxErrors = Number(args[++i]);
    else if (args[i] === '--artifact-root') artifactRoot = args[++i];
    else usage();
  }
  if (!runArg || !Number.isInteger(jobs) || jobs < 1 || !Number.isInteger(maxErrors) || maxErrors < 1) usage();
  const runDir = path.resolve(runArg);
  if (!fs.existsSync(runDir) || !fs.statSync(runDir).isDirectory()) {
    console.error(`${runDir}: not a directory`);
    process.exit(1);
  }
  const results = await validateWorkflow(runDir, jobs, maxErrors);
  let records = 0, failedFiles = 0;
  for (const result of results) {
    const relative = path.relative(runDir, result.file);
    records += result.records;
    if (result.errors.length) {
      failedFiles++;
      console.error(`FAIL: ${relative} (${result.errors.length} errors)\n${result.errors.join('\n')}`);
    } else {
      console.log(`PASS: ${relative} (${result.records} records)`);
    }
  }
  const manifestPath = path.join(runDir, 'workflow-manifest.json');
  const manifest = validateWorkflowManifestFile(manifestPath);
  for (const error of manifest.errors) console.error(error);
  let reconciliation = { findings: 0, reconciled: 0, errors: [] };
  if (fs.existsSync(path.join(runDir, 'findings'))) reconciliation = await reconcileFindings(runDir, { artifactRoot });
  for (const error of reconciliation.errors) console.error(error);
  const reconciliationFailed = reconciliation.errors.length ? 1 : 0;
  const failures = failedFiles + (manifest.errors.length ? 1 : 0) + reconciliationFailed;
  console.log(`SUMMARY: files=${results.length} records=${records} failed_files=${failedFiles} manifest_errors=${manifest.errors.length} reconciliation_errors=${reconciliation.errors.length}`);
  if (failures) process.exit(1);
  console.log(`PASS: workflow manifest (${manifest.manifest.record_count} records)`);
  if (reconciliation.findings) console.log(`PASS: reconciled ${reconciliation.reconciled}/${reconciliation.findings} findings`);
}

if (require.main === module) main().catch(error => { console.error(error.message); process.exit(1); });

module.exports = { validateWorkflow };
