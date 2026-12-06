'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const STATES = ['discovered', 'assessed', 'ready', 'deferred', 'in_progress', 'implemented', 'verified', 'migrated'];
const TRANSITIONS = {
  discovered: ['assessed'], assessed: ['ready', 'deferred'], deferred: ['assessed'],
  ready: ['assessed', 'in_progress'], in_progress: ['assessed', 'implemented'],
  implemented: ['in_progress', 'verified'], verified: ['in_progress', 'migrated'], migrated: ['in_progress']
};

function stable(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(stable).join(',') + ']';
  return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + stable(value[k])).join(',') + '}';
}
function readJson(file) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); }
  catch (error) { throw new Error(`${file}: ${error.message}`); }
}
function sha256(file) { return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex'); }
function typeMatches(value, type) {
  if (type === 'null') return value === null;
  if (type === 'array') return Array.isArray(value);
  if (type === 'object') return value !== null && typeof value === 'object' && !Array.isArray(value);
  if (type === 'integer') return Number.isInteger(value);
  if (type === 'number') return typeof value === 'number' && Number.isFinite(value);
  return typeof value === type;
}
function validDate(value, dateOnly) {
  if (typeof value !== 'string') return false;
  const pattern = dateOnly ? /^(\d{4})-(\d{2})-(\d{2})$/ : /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;
  const match = value.match(pattern);
  if (!match || Number.isNaN(Date.parse(value))) return false;
  const [year, month, day] = value.slice(0, 10).split('-').map(Number);
  const check = new Date(Date.UTC(year, month - 1, day));
  return check.getUTCFullYear() === year && check.getUTCMonth() === month - 1 && check.getUTCDate() === day;
}

// Supports the JSON Schema keywords used by this skill's Draft 2020-12 contracts.
function validateSchema(value, schema, location = '$', errors = []) {
  if (!schema || typeof schema !== 'object') return errors;
  const fail = message => errors.push(`${location}: ${message}`);
  if ('const' in schema && stable(value) !== stable(schema.const)) fail(`expected ${stable(schema.const)}`);
  if (schema.enum && !schema.enum.some(v => stable(v) === stable(value))) fail(`expected one of ${schema.enum.map(stable).join(', ')}`);
  if (schema.type) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!types.some(type => typeMatches(value, type))) fail(`expected type ${types.join(' or ')}`);
  }
  if (typeof value === 'string') {
    if (schema.minLength !== undefined && [...value].length < schema.minLength) fail(`expected minimum length ${schema.minLength}`);
    if (schema.maxLength !== undefined && [...value].length > schema.maxLength) fail(`expected maximum length ${schema.maxLength}`);
    if (schema.pattern && !(new RegExp(schema.pattern).test(value))) fail(`does not match ${schema.pattern}`);
    if (schema.format === 'date' && !validDate(value, true)) fail('expected RFC 3339 full-date');
    if (schema.format === 'date-time' && !validDate(value, false)) fail('expected RFC 3339 date-time');
  }
  if (typeof value === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) fail(`expected value >= ${schema.minimum}`);
    if (schema.maximum !== undefined && value > schema.maximum) fail(`expected value <= ${schema.maximum}`);
  }
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    for (const key of schema.required || []) if (!(key in value)) fail(`missing required property ${key}`);
    const properties = schema.properties || {};
    for (const [key, child] of Object.entries(properties)) if (key in value) validateSchema(value[key], child, `${location}.${key}`, errors);
    if (schema.additionalProperties === false) {
      for (const key of Object.keys(value)) if (!(key in properties)) fail(`unexpected additional property ${key}`);
    }
  }
  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) fail(`expected at least ${schema.minItems} items`);
    if (schema.maxItems !== undefined && value.length > schema.maxItems) fail(`expected at most ${schema.maxItems} items`);
    if (schema.uniqueItems && new Set(value.map(stable)).size !== value.length) fail('expected unique items');
    if (schema.prefixItems) for (let i = 0; i < Math.min(value.length, schema.prefixItems.length); i++) validateSchema(value[i], schema.prefixItems[i], `${location}[${i}]`, errors);
    if (schema.items && typeof schema.items === 'object') for (let i = 0; i < value.length; i++) validateSchema(value[i], schema.items, `${location}[${i}]`, errors);
    if (schema.contains && !value.some((item, i) => validateSchema(item, schema.contains, `${location}[${i}]`, []).length === 0)) fail('does not contain a required item');
  }
  for (const [i, child] of (schema.allOf || []).entries()) validateSchema(value, child, `${location}.allOf[${i}]`, errors);
  if (schema.anyOf && !schema.anyOf.some((child, i) => validateSchema(value, child, `${location}.anyOf[${i}]`, []).length === 0)) fail('does not satisfy anyOf');
  if (schema.not && validateSchema(value, schema.not, `${location}.not`, []).length === 0) fail('must not satisfy the not schema');
  if (schema.if) {
    const branch = validateSchema(value, schema.if, `${location}.if`, []).length === 0 ? schema.then : schema.else;
    if (branch) validateSchema(value, branch, `${location}.${branch === schema.then ? 'then' : 'else'}`, errors);
  }
  return errors;
}

function classicalOnlyTarget(target) {
  if (typeof target !== 'string') return false;
  if (/(?:ML-?KEM|ML-?DSA|SLH-?DSA|FN-?DSA|Falcon|HQC|LMS|HSS|XMSS|SNTRUP|hybrid)/i.test(target)) return false;
  return /(?:\bRSA(?:[-_ ]?\d{3,5})?\b|\bECDSA\b|\bECDH\b|\bEdDSA\b|\bEd25519\b|\bEd448\b|\bX25519\b|\bX448\b|\bDH\b|\bDSA\b|\bElGamal\b|\b(?:ES(?:256K?|384|512)|PS(?:256|384|512)|RS(?:256|384|512))\b|\bffdhe\d+\b|\bmodp\d+\b|diffie-hellman-group\d+|dh-group\d+|P-(?:256|384|521)|secp256k1|X25519Kyber768Draft00|SecP256r1Kyber768Draft00)/i.test(target);
}

function validateFindingFile(file, options = {}) {
  const finding = readJson(file);
  const schemaDir = options.schemaDir || path.join(__dirname, '..', 'assets');
  const errors = validateSchema(finding, readJson(path.join(schemaDir, 'pqc-finding.schema.json')));
  if (path.basename(file) !== `${finding.id}.json`) errors.push(`${file}: filename does not match finding ID`);
  if (finding.cryptography && finding.cryptography.quantum_risk === 'unknown') errors.push(`${file}: unverified quantum_risk=unknown is not a new finding`);
  for (const target of [finding.recommendation && finding.recommendation.target, finding.plan && finding.plan.target]) {
    if (classicalOnlyTarget(target)) errors.push(`${file}: classical-only migration target is not a PQC target; use recommendation.stopgap for interim risk reduction`);
  }
  const measurements = finding.analysis && finding.analysis.measurements;
  if (measurements && measurements.observed_deployments !== null && measurements.observed_deployments !== undefined) {
    for (const key of ['default_enabled_deployments', 'runtime_verified_deployments']) {
      if (measurements[key] !== null && measurements[key] > measurements.observed_deployments) errors.push(`${file}: ${key} exceeds observed_deployments`);
    }
  }
  for (const key of ['reference_id', 'display_name', 'title']) {
    if (typeof finding[key] === 'string' && /^undefined(?:\b|-)/i.test(finding[key])) errors.push(`${file}: ${key} contains unresolved undefined placeholder`);
  }
  if (finding.asset && typeof finding.asset.name === 'string' && /^undefined\b/i.test(finding.asset.name)) errors.push(`${file}: asset.name contains unresolved undefined placeholder`);
  if (finding.cryptography && finding.cryptography.purpose === 'key_establishment' && typeof finding.display_name === 'string' && /certificate authentication/i.test(finding.display_name)) errors.push(`${file}: key_establishment finding is mislabeled as certificate authentication`);
  if (finding.title && /(?:^|\s)[0-9a-f]{12,64}$/.test(finding.title)) errors.push(`${file}: title ends in an opaque hash; use a concrete asset identity`);
  if (finding.evidence && !finding.evidence.some(e => e.type === 'observation' && e.result === 'observed')) errors.push(`${file}: no observed evidence verifies actual usage`);
  for (const pr of finding.change_prs || []) {
    if (pr.state !== 'merged' && (pr.merge_commit || pr.merged_at)) errors.push(`${file}: ${pr.url} has merge metadata while state is ${pr.state}`);
    if (pr.head_sha && pr.checks_head_sha && pr.head_sha !== pr.checks_head_sha) errors.push(`${file}: ${pr.url} checks cover ${pr.checks_head_sha}, not current head ${pr.head_sha}`);
    if (pr.head_sha && pr.reviewed_head_sha && pr.head_sha !== pr.reviewed_head_sha) errors.push(`${file}: ${pr.url} approval covers ${pr.reviewed_head_sha}, not current head ${pr.head_sha}`);
    if (pr.check_status === 'pass' && (!pr.head_sha || !pr.checks_head_sha)) errors.push(`${file}: ${pr.url} passing checks lack exact head/checks-head evidence`);
    if (pr.review_status === 'approved' && (!pr.head_sha || !pr.reviewed_head_sha)) errors.push(`${file}: ${pr.url} approval lacks exact head/reviewed-head evidence`);
  }
  const evidenceIds = new Set((finding.evidence || []).map(e => e.id));
  for (const event of finding.history || []) {
    for (const id of event.evidence_ids || []) if (!evidenceIds.has(id)) errors.push(`${file}: history references unknown evidence ${id}`);
  }
  if (finding.history && finding.history.length) {
    if (finding.history[0].event !== 'create' || finding.history[0].to !== 'discovered') errors.push(`${file}: first history event must create discovered`);
    for (let i = 1; i < finding.history.length; i++) {
      const previous = finding.history[i - 1], current = finding.history[i];
      if (Date.parse(current.at) < Date.parse(previous.at)) errors.push(`${file}: history timestamps move backwards`);
      if (current.event === 'transition') {
        if (current.from !== previous.to) errors.push(`${file}: disconnected history transition ${previous.to} -> ${current.from} -> ${current.to}`);
        if (!(TRANSITIONS[current.from] || []).includes(current.to)) errors.push(`${file}: invalid transition ${current.from} -> ${current.to}`);
      } else if (current.event === 'update' && current.to !== previous.to) errors.push(`${file}: update event changes state ${previous.to} -> ${current.to} without a transition`);
    }
    const last = finding.history[finding.history.length - 1];
    if (last.to !== finding.status) errors.push(`${file}: status ${finding.status} differs from final history state ${last.to}`);
    if (Date.parse(finding.updated_at) < Date.parse(last.at)) errors.push(`${file}: updated_at precedes last history event`);
  }
  const artifactRoot = path.resolve(options.artifactRoot || path.dirname(file));
  for (const evidence of finding.evidence || []) for (const artifact of evidence.artifacts || []) {
    const resolved = path.resolve(artifactRoot, artifact.path);
    const relative = path.relative(artifactRoot, resolved);
    if (relative.startsWith('..' + path.sep) || path.isAbsolute(relative)) errors.push(`${file}: artifact escapes root ${artifact.path}`);
    else if (!fs.existsSync(resolved)) errors.push(`${file}: missing artifact ${artifact.path}`);
    else if (sha256(resolved) !== artifact.sha256) errors.push(`${file}: artifact SHA-256 mismatch ${artifact.path}`);
  }
  return { finding, errors };
}

function validateFindingsDir(dir, options = {}) {
  const files = fs.readdirSync(dir).filter(n => /^PQC-.*\.json$/.test(n)).sort().map(n => path.join(dir, n));
  if (!files.length) return { findings: [], errors: options.allowEmpty ? [] : [`${dir}: no PQC finding JSON files found`] };
  const results = files.map(file => validateFindingFile(file, { schemaDir: options.schemaDir, artifactRoot: options.artifactRoot || path.dirname(dir) }));
  const errors = results.flatMap(r => r.errors);
  const findings = results.map(r => r.finding);
  const ids = findings.map(f => f.id);
  if (new Set(ids).size !== ids.length) errors.push(`${dir}: duplicate finding IDs`);
  const referenceIds = findings.map(f => f.reference_id).filter(Boolean);
  if (new Set(referenceIds).size !== referenceIds.length) errors.push(`${dir}: duplicate reference_id values`);
  const evidenceIds = findings.flatMap(f => (f.evidence || []).map(e => e.id));
  if (new Set(evidenceIds).size !== evidenceIds.length) errors.push(`${dir}: duplicate evidence IDs`);
  const known = new Set(ids);
  for (const f of findings) for (const dependency of f.analysis && f.analysis.depends_on || []) {
    if (!known.has(dependency)) errors.push(`${f.id}: missing dependency ${dependency}`);
    if (dependency === f.id) errors.push(`${f.id}: self-dependency`);
  }
  const byId = new Map(findings.map(f => [f.id, f]));
  const visiting = new Set(), visited = new Set();
  function visit(id) {
    if (visiting.has(id)) { errors.push(`${id}: dependency cycle`); return; }
    if (visited.has(id) || !byId.has(id)) return;
    visiting.add(id);
    for (const next of byId.get(id).analysis && byId.get(id).analysis.depends_on || []) visit(next);
    visiting.delete(id); visited.add(id);
  }
  for (const id of ids) visit(id);
  return { findings, errors };
}

function validateReportFile(file, options = {}) {
  const report = readJson(file);
  const errors = validateSchema(report, readJson(path.join(options.schemaDir || path.join(__dirname, '..', 'assets'), 'pqc-report.schema.json')));
  const counts = Object.fromEntries(STATES.map(s => [s, (report.findings || []).filter(f => f.status === s).length]));
  if (stable(counts) !== stable(report.counts)) errors.push(`${file}: counts do not match finding states`);
  const severityCounts = Object.fromEntries(['critical', 'high', 'medium', 'low', 'informational'].map(band => [band, (report.findings || []).filter(f => f.severity && f.severity.band === band).length]));
  if (stable(severityCounts) !== stable(report.severity_counts)) errors.push(`${file}: severity counts do not match finding bands`);
  const categoryCounts = Object.fromEntries(['infrastructure', 'identity', 'repository', 'delivery_pipeline', 'data', 'external_provider', 'other'].map(category => [category, (report.findings || []).filter(f => f.category === category).length]));
  if (stable(categoryCounts) !== stable(report.category_counts)) errors.push(`${file}: category counts do not match finding categories`);
  const ids = (report.findings || []).map(f => f.id);
  if (new Set(ids).size !== ids.length) errors.push(`${file}: duplicate finding IDs`);
  const ranks = (report.findings || []).map(f => f.rank);
  if (new Set(ranks).size !== ranks.length) errors.push(`${file}: duplicate finding ranks`);
  if (ranks.some((rank, index) => index > 0 && rank < ranks[index - 1])) errors.push(`${file}: finding ranks are not ascending`);
  const today = new Date().toISOString().slice(0, 10);
  for (const item of report.findings || []) {
    const due = Boolean(item.review_after && item.review_after <= today);
    if (item.review_due !== due) errors.push(`${file}: review_due mismatch for ${item.id}`);
    if (!item.recommendation) errors.push(`${file}: assessment-only/report recommendation missing for ${item.id}`);
  }
  if (options.findingsDir) {
    const result = validateFindingsDir(options.findingsDir, options);
    errors.push(...result.errors);
    const actual = new Map(result.findings.map(f => [f.id, f]));
    for (const id of ids) if (!actual.has(id)) errors.push(`${file}: finding ${id} is missing from ${options.findingsDir}`);
    for (const f of result.findings) if (!ids.includes(f.id)) errors.push(`${file}: report omits finding ${f.id}`);
    for (const item of report.findings || []) {
      const f = actual.get(item.id); if (!f) continue;
      for (const key of ['title', 'status', 'confidence', 'reference_id', 'display_name']) if (item[key] !== f[key]) errors.push(`${file}: ${item.id} ${key} differs from finding`);
      if (item.category !== f.asset.category) errors.push(`${file}: ${item.id} category differs from finding`);
      if (item.priority !== (f.analysis && f.analysis.priority)) errors.push(`${file}: ${item.id} priority differs`);
      if (stable(item.severity) !== stable((f.analysis && f.analysis.severity) || null)) errors.push(`${file}: ${item.id} severity differs`);
      if (stable(item.work_item) !== stable((f.analysis && f.analysis.work_item) || null)) errors.push(`${file}: ${item.id} work item differs`);
      if (stable(item.measurements) !== stable((f.analysis && f.analysis.measurements) || null)) errors.push(`${file}: ${item.id} measurements differ`);
      if (stable(item.recommendation) !== stable(f.recommendation)) errors.push(`${file}: ${item.id} recommendation differs`);
      if (stable(item.evidence_ids) !== stable((f.evidence || []).map(e => e.id))) errors.push(`${file}: ${item.id} evidence IDs differ`);
      if (stable(item.depends_on) !== stable(f.analysis && f.analysis.depends_on)) errors.push(`${file}: ${item.id} dependencies differ`);
      if (stable(item.blockers) !== stable(f.analysis && f.analysis.blockers)) errors.push(`${file}: ${item.id} blockers differ`);
    }
  }
  return { report, errors };
}

function validateTlsFile(file, options = {}) {
  const result = readJson(file);
  const errors = validateSchema(result, readJson(path.join(options.schemaDir || path.join(__dirname, '..', 'assets'), 'pqc-tls-results.schema.json')));
  const statuses = ['success', 'partial', 'error', 'dns_error', 'unsupported'];
  const counts = Object.fromEntries(statuses.map(s => [s, (result.results || []).filter(r => r.status === s).length]));
  if (stable(counts) !== stable(result.counts)) errors.push(`${file}: endpoint counts do not match results`);
  const keys = (result.results || []).map(r => `${r.host}:${r.port}:${r.transport}`);
  if (new Set(keys).size !== keys.length) errors.push(`${file}: duplicate endpoint results`);
  return { result, errors };
}

function validateSshFile(file, options = {}) {
  const result = readJson(file);
  const errors = validateSchema(result, readJson(path.join(options.schemaDir || path.join(__dirname, '..', 'assets'), 'pqc-ssh-results.schema.json')));
  const keys = (result.host_keys || []).map(key => `${key.key_type}:${key.fingerprint}`);
  if (new Set(keys).size !== keys.length) errors.push(`${file}: duplicate SSH host-key fingerprints`);
  if (result.status === 'success' && result.error) errors.push(`${file}: successful SSH result has an error`);
  if (result.status === 'success' && !result.host_keys?.length) errors.push(`${file}: successful SSH result has no host keys`);
  return { result, errors };
}

function validateDiscoveryLogFile(file, options = {}) {
  const discoveryLog = readJson(file);
  const errors = validateSchema(discoveryLog, readJson(path.join(options.schemaDir || path.join(__dirname, '..', 'assets'), 'pqc-discovery-log.schema.json')));
  const ids = (discoveryLog.records || []).map(e => e.tracking_id);
  if (new Set(ids).size !== ids.length) errors.push(`${file}: duplicate tracking_id values`);
  if (options.findingsDir) {
    const result = validateFindingsDir(options.findingsDir, options); errors.push(...result.errors);
    const known = new Set(result.findings.map(f => f.id));
    const records = new Map((discoveryLog.records || []).map(record => [record.tracking_id, record]));
    for (const finding of result.findings) {
      const record = records.get(finding.discovery_tracking_id);
      if (!record) errors.push(`${file}: ${finding.id} references missing discovery record ${finding.discovery_tracking_id}`);
      else {
        if (record.status !== 'verified') errors.push(`${file}: ${finding.id} discovery record ${record.tracking_id} is not verified`);
        if (!record.agent_id) errors.push(`${file}: ${finding.id} discovery record ${record.tracking_id} has no assigned agent`);
        if (!record.validation || record.validation.result !== 'verified' || !record.validation.agent_id || !record.validation.skill) errors.push(`${file}: ${finding.id} discovery record ${record.tracking_id} lacks agent/skill validation`);
        if (finding.discovery_revision !== undefined && finding.discovery_revision !== record.revision) errors.push(`${file}: ${finding.id} discovery revision ${finding.discovery_revision} differs from record revision ${record.revision}`);
      }
    }
    for (const record of discoveryLog.records || []) for (const id of record.related_findings || []) if (!known.has(id)) errors.push(`${file}: ${record.tracking_id} references unknown finding ${id}`);
  }
  return { discoveryLog, errors };
}

function validateWorkflowManifestFile(file, options = {}) {
  const manifest = readJson(file);
  const errors = validateSchema(manifest, readJson(path.join(options.schemaDir || path.join(__dirname, '..', 'assets'), 'pqc-workflow-manifest.schema.json')));
  const shards = manifest.shards || [];
  if (shards.reduce((sum, shard) => sum + shard.record_count, 0) !== manifest.record_count) errors.push(`${file}: shard record_count sum differs from record_count`);
  if (Object.values(manifest.status_counts || {}).reduce((sum, count) => sum + count, 0) !== manifest.record_count) errors.push(`${file}: status_counts sum differs from record_count`);
  if (new Set(shards.map(shard => shard.shard_id)).size !== shards.length) errors.push(`${file}: duplicate shard IDs`);
  if (manifest.checkpoint && manifest.checkpoint.completed_shards > shards.length) errors.push(`${file}: completed_shards exceeds shard count`);
  return { manifest, errors };
}

function validateRunMetadataFile(file, options = {}) {
  const metadata = readJson(file);
  const errors = validateSchema(metadata, readJson(path.join(options.schemaDir || path.join(__dirname, '..', 'assets'), 'pqc-run-metadata.schema.json')));
  if (metadata.run_id && path.basename(metadata.run_folder || '') !== metadata.run_id) errors.push(`${file}: run_folder does not match run_id`);
  if (metadata.run_folder && !path.isAbsolute(metadata.run_folder)) errors.push(`${file}: run_folder must be an absolute path outside the target repository`);
  if (metadata.source_root && metadata.run_folder && path.isAbsolute(metadata.source_root) && path.isAbsolute(metadata.run_folder)) {
    const relative = path.relative(path.resolve(metadata.source_root), path.resolve(metadata.run_folder));
    if (!relative || (!relative.startsWith('..') && !path.isAbsolute(relative))) errors.push(`${file}: run_folder must not be inside source_root`);
  }
  if (metadata.state === 'running' && metadata.completed_at !== null) errors.push(`${file}: running run must have completed_at=null`);
  if (metadata.state && metadata.state !== 'running' && !metadata.completed_at) errors.push(`${file}: completed run requires completed_at`);
  return { metadata, errors };
}

function validateSkill(dir) {
  const errors = [];
  const skillFile = path.join(dir, 'SKILL.md');
  if (!fs.existsSync(skillFile)) return [`${dir}: missing SKILL.md`];
  const text = fs.readFileSync(skillFile, 'utf8');
  const front = text.match(/^---\n([\s\S]*?)\n---(?:\n|$)/);
  if (!front) errors.push(`${skillFile}: invalid or missing YAML frontmatter`);
  else {
    const name = front[1].match(/^name:\s*(\S+)\s*$/m);
    const description = front[1].match(/^description:\s*(.+)$/m);
    if (!name || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(name[1]) || name[1].length > 64) errors.push(`${skillFile}: invalid skill name`);
    else if (name[1] !== path.basename(dir)) errors.push(`${skillFile}: name must match directory`);
    if (!description || description[1].trim().length < 1 || description[1].length > 1024) errors.push(`${skillFile}: invalid description`);
    else {
      const scalar = description[1].trim();
      if (!['"', "'"].includes(scalar[0]) && /:\s/.test(scalar)) errors.push(`${skillFile}: description contains an unquoted mapping colon; quote the YAML scalar`);
    }
  }
  const required = ['references', 'assets', 'scripts'];
  for (const name of required) if (!fs.existsSync(path.join(dir, name))) errors.push(`${dir}: missing ${name}/`);
  function walk(current) {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const file = path.join(current, entry.name);
      if (entry.isDirectory()) walk(file);
      else if (entry.name.endsWith('.json')) try { readJson(file); } catch (error) { errors.push(error.message); }
      else if (entry.name.endsWith('.md') && file !== path.join(dir, 'assets', 'report-template.md')) {
        const body = fs.readFileSync(file, 'utf8');
        for (const match of body.matchAll(/\[[^\]]*\]\(([^)]+)\)/g)) {
          let target = match[1].trim().replace(/^<|>$/g, '');
          if (/^(?:[a-z]+:|#)/i.test(target)) continue;
          target = decodeURIComponent(target.split('#')[0]);
          if (target && !fs.existsSync(path.resolve(path.dirname(file), target))) errors.push(`${file}: broken relative link ${match[1]}`);
        }
      }
    }
  }
  walk(dir);
  return errors;
}

module.exports = { STATES, stable, readJson, sha256, validateSchema, validateFindingFile, validateFindingsDir, validateReportFile, validateTlsFile, validateSshFile, validateDiscoveryLogFile, validateWorkflowManifestFile, validateRunMetadataFile, validateSkill };
