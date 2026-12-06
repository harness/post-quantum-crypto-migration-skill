#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const readline = require('node:readline');
const { validateSchema, readJson } = require('./pqc-lib.cjs');

async function validateJsonlFile(file, schemaName, maxErrors = 100) {
  if (!['discovery-record', 'work-event'].includes(schemaName) || !Number.isInteger(maxErrors) || maxErrors < 1) throw new Error('Invalid JSONL validation options');
  const schemaDir = path.join(__dirname, '..', 'assets');
  const schema = schemaName === 'discovery-record'
    ? readJson(path.join(schemaDir, 'pqc-discovery-log.schema.json')).properties.records.items
    : readJson(path.join(schemaDir, 'pqc-work-event.schema.json'));
  const input = fs.createReadStream(path.resolve(file), { encoding: 'utf8' });
  const lines = readline.createInterface({ input, crlfDelay: Infinity });
  const errors = [];
  let lineNumber = 0, records = 0, previousKey = null;
  const sequences = new Map();
  for await (const line of lines) {
    lineNumber++;
    if (!line.trim()) continue;
    let value;
    try { value = JSON.parse(line); }
    catch (error) {
      errors.push(`${file}:${lineNumber}: invalid JSON: ${error.message}`);
      if (errors.length >= maxErrors) break;
      continue;
    }
    const validationErrors = validateSchema(value, schema, `$:${lineNumber}`);
    if (schemaName === 'discovery-record') {
      if (previousKey && value.tracking_id <= previousKey) validationErrors.push(`$:${lineNumber}: tracking_id values must be strictly ascending for streaming duplicate detection`);
      previousKey = value.tracking_id;
    } else {
      const previous = sequences.get(value.shard_id) || 0;
      if (value.sequence !== previous + 1) validationErrors.push(`$:${lineNumber}: expected sequence ${previous + 1} for ${value.shard_id}`);
      sequences.set(value.shard_id, value.sequence);
    }
    errors.push(...validationErrors);
    if (errors.length >= maxErrors) break;
    records++;
  }
  return { file, records, errors };
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 1 && ['--help', '-h'].includes(args[0])) {
    console.log('Usage: node validate-jsonl.cjs <file.jsonl> --schema <discovery-record|work-event> [--max-errors 100]');
    return;
  }
  const file = args.shift();
  let schemaName, maxErrors = 100;
  const usage = () => {
    console.error('Usage: node validate-jsonl.cjs <file.jsonl> --schema <discovery-record|work-event> [--max-errors 100]');
    process.exit(2);
  };
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--schema') schemaName = args[++i];
    else if (args[i] === '--max-errors') maxErrors = Number(args[++i]);
    else usage();
  }
  if (!file || !['discovery-record', 'work-event'].includes(schemaName) || !Number.isInteger(maxErrors) || maxErrors < 1) usage();
  const result = await validateJsonlFile(file, schemaName, maxErrors);
  if (result.errors.length) {
    console.error(result.errors.join('\n'));
    console.error(`FAIL: ${result.errors.length} errors in ${result.records} parsed records`);
    process.exit(1);
  }
  console.log(`PASS: ${result.records} ${schemaName} JSONL records`);
}

if (require.main === module) main().catch(error => { console.error(error.message); process.exit(1); });

module.exports = { validateJsonlFile };
