#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { validateDiscoveryLogFile } = require('./pqc-lib.cjs');
const { redactString } = require('./redaction.cjs');

const ECOSYSTEMS = [
  ['npm', ['package.json'], ['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml']],
  ['python', ['pyproject.toml', 'requirements.txt', 'requirements.in', 'setup.py', 'setup.cfg', 'Pipfile'], ['requirements.lock', 'poetry.lock', 'Pipfile.lock', 'uv.lock', 'pdm.lock']],
  ['go', ['go.mod'], ['go.sum', 'go.work.sum']],
  ['rust', ['Cargo.toml'], ['Cargo.lock']],
  ['maven', ['pom.xml'], ['pom.lock', 'dependency-reduced-pom.xml']],
  ['gradle', ['build.gradle', 'build.gradle.kts', 'settings.gradle', 'settings.gradle.kts'], ['gradle.lockfile']],
  ['ruby', ['Gemfile'], ['Gemfile.lock']],
  ['php', ['composer.json'], ['composer.lock']],
  ['dotnet', ['packages.config', 'Directory.Packages.props'], ['packages.lock.json', 'paket.lock']],
  ['swift', ['Package.swift'], ['Package.resolved']],
  ['dart', ['pubspec.yaml'], ['pubspec.lock']]
];
const SKIP_DIRS = new Set(['.git', '.hg', '.svn', 'node_modules', '.venv', 'venv', '.terraform', '.idea', '.vscode', 'target', 'coverage']);
const SECRET_NAME = /(?:^\.env(?:\.|$)|\.tfvars(?:\.|$)|\.tfstate(?:\.|$)|\.(?:pem|key|p12|pfx|jks|keystore)$|secret|credential)/i;
const CONTAINER_NAME = /(?:^|\/)(?:Dockerfile|Containerfile)(?:\.|$)|(?:docker|container|compose|k8s|kube|helm|chart|deployment|pod|values)/i;
const HARNESS_NAME = /(?:^|\/)(?:\.harness|harness)(?:\/|$)|(?:pipeline|deployment|harness)/i;

function parseArgs() {
  const args = process.argv.slice(2);
  if (args.length === 1 && ['--help', '-h'].includes(args[0])) {
    console.log('Usage: node discover-supply-chain.cjs <source-root> --out <discovery-log.json> [--max-files 50000]');
    process.exit(0);
  }
  const root = args.shift();
  let output, maxFiles = 50000;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--out') output = args[++i];
    else if (args[i] === '--max-files') maxFiles = Number(args[++i]);
    else { console.error(`Unknown option: ${args[i]}`); process.exit(2); }
  }
  if (!root || !output || !Number.isInteger(maxFiles) || maxFiles < 1) {
    console.error('Usage: node discover-supply-chain.cjs <source-root> --out <discovery-log.json> [--max-files 50000]');
    process.exit(2);
  }
  return { root: path.resolve(root), output: path.resolve(output), maxFiles };
}

function readMetadata(file, maxBytes = 262144) {
  const stat = fs.statSync(file);
  if (stat.size > maxBytes) return '';
  return fs.readFileSync(file, 'utf8');
}
function imageReferences(file) {
  const text = readMetadata(file, 1048576), images = new Set();
  for (const line of text.split(/\r?\n/)) {
    let match = line.match(/^\s*FROM\s+(?:--\S+\s+)*([^\s]+)/i);
    if (!match) match = line.match(/^\s*image\s*:\s*["']?([^\s#"']+)["']?\s*(?:#.*)?$/i);
    if (match && !['scratch', '${BASE_IMAGE}', '$BASE_IMAGE'].includes(match[1])) images.add(redactString(match[1]));
  }
  return [...images];
}
function recordId(value) {
  return value.toLowerCase().replace(/[^a-z0-9._/-]+/g, '-').replace(/\/+$/g, '');
}
function baseRecord(id, subjectType, area, name, startingPoints, playbooks) {
  return {
    tracking_id: recordId(id), subject_type: subjectType, estate_area: area, name,
    status: 'planned', agent_id: null, revision: 1, updated_at: new Date().toISOString(), lease: null, prior_status: 'none', validation: null,
    evidence_starting_points: startingPoints.sort(), playbooks,
    open_questions: [{ reason: 'needs_validation: discovery input has not been assigned and validated.', next_action: 'Assign an agent to apply the listed playbooks and validate the discovery record.' }], related_findings: []
  };
}

function discoverSupplyChain(root, maxFiles = 50000) {
  const records = new Map(), limitations = [];
  let visited = 0, truncated = false;
  function add(id, record) { if (!records.has(id)) records.set(id, record); }
  function walk(dir) {
    if (truncated) return;
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (++visited > maxFiles) { truncated = true; limitations.push(`Stopped after ${maxFiles} directory entries; additional inputs may exist.`); return; }
      if (entry.isSymbolicLink()) continue;
      const absolute = path.join(dir, entry.name), relative = path.relative(root, absolute).split(path.sep).join('/');
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) walk(absolute);
        continue;
      }
      if (!entry.isFile() || SECRET_NAME.test(relative)) continue;
      const lower = entry.name.toLowerCase();
      if (/(?:^|\/)(?:sbom|bom|cdx|spdx)[^/]*\.json$|\.(?:cdx|spdx|sbom)\.json$/i.test(relative)) {
        const text = readMetadata(absolute);
        if (!text) { limitations.push(`${relative}: SBOM was not read because it exceeded 256 KiB.`); continue; }
        let format;
        if (/"bomFormat"\s*:\s*"CycloneDX"/.test(text)) format = 'CycloneDX';
        else if (/"spdxVersion"\s*:\s*"SPDX-/.test(text)) format = 'SPDX';
        else continue;
        add(`sbom/${relative}`, baseRecord(`sbom/${relative}`, 'dependency', 'delivery_pipeline', `${format} SBOM ${relative}`, [relative], ['software-supply-chain.md']));
        continue;
      }
      for (const [ecosystem, manifests, lockfiles] of ECOSYSTEMS) {
        const names = [...manifests, ...lockfiles].map(n => n.toLowerCase());
        const genericProjectFile = /(?:^|\.)(?:csproj|fsproj|vbproj)$/.test(lower);
        if (names.includes(lower) || (ecosystem === 'dotnet' && genericProjectFile)) {
          const id = `dependency/${ecosystem}/${path.dirname(relative)}`;
          const existing = records.get(id);
          if (existing) existing.evidence_starting_points = [...new Set([...existing.evidence_starting_points, relative])].sort();
          else add(id, baseRecord(id, 'dependency', 'delivery_pipeline', `${ecosystem} dependencies in ${path.dirname(relative)}`, [relative], ['software-supply-chain.md']));
        }
      }
      if (CONTAINER_NAME.test(relative) && /\.(?:dockerfile|yml|yaml|conf|json|template|txt)$/i.test(relative) || /(?:^|\/)(?:Dockerfile|Containerfile)(?:\.|$)/i.test(relative)) {
        const images = imageReferences(absolute);
        const id = `container-image/${relative}`;
        add(id, { ...baseRecord(id, 'dependency', 'delivery_pipeline', `Container definition ${relative}`, [relative, ...images.map(i => `image:${i}`)], ['software-supply-chain.md', 'runtime-infrastructure.md']) });
      }
      if ((HARNESS_NAME.test(relative) || lower === 'harness.yml' || lower === 'harness.yaml') && /\.(?:yml|yaml)$/i.test(relative)) {
        const text = readMetadata(absolute, 1048576);
        if (/SBOM Orchestration|HARNESS ARTIFACT SCAN PIPELINE|security scanning|SCS|STO/.test(text)) {
          const id = `harness-pipeline/${relative}`;
          add(id, baseRecord(id, 'runtime_system', 'delivery_pipeline', `Harness supply-chain configuration ${relative}`, [relative], ['../integrations/harness.md', 'software-supply-chain.md']));
        }
      }
    }
  }
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) throw new Error(`${root}: not a directory`);
  walk(root);
  return {
    schema_version: '1.0.0', captured_at: new Date().toISOString(), scope: root,
    summary: `Discovered ${records.size} supply-chain inventory starting points; these are not cryptographic findings.`,
    limitations, records: [...records.values()].sort((a, b) => a.tracking_id.localeCompare(b.tracking_id))
  };
}

const { root, output, maxFiles } = parseArgs();
try {
  const log = discoverSupplyChain(root, maxFiles);
  fs.mkdirSync(path.dirname(output), { recursive: true });
  fs.writeFileSync(output, JSON.stringify(log, null, 2) + '\n');
  const validationErrors = validateDiscoveryLogFile(output).errors;
  if (validationErrors.length) { console.error(validationErrors.join('\n')); process.exit(1); }
  console.log(`PASS: wrote ${log.records.length} discovery starting points to ${output}`);
} catch (error) { console.error(error.message); process.exit(1); }
