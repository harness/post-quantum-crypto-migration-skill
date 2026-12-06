#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { validateFindingsDir } = require('./pqc-lib.cjs');
const { redactString, redactValue } = require('./redaction.cjs');

const args = process.argv.slice(2);
const input = args.shift();
let output, name = 'PQC migration scope', artifactRoot, inventory, allowEmpty = false;
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--out') output = args[++i];
  else if (args[i] === '--name') name = args[++i];
  else if (args[i] === '--artifact-root') artifactRoot = args[++i];
  else if (args[i] === '--inventory') inventory = args[++i];
  else if (args[i] === '--allow-empty') allowEmpty = true;
  else { console.error(`Unknown option: ${args[i]}`); process.exit(2); }
}
if (!input || !output) {
  console.error('Usage: node export-cbom.cjs <findings-dir> --out <cbom.json> [--name <system>] [--artifact-root <dir>] [--inventory <json>] [--allow-empty]');
  process.exit(2);
}

function cryptoFunction(purpose) {
  return ({
    key_establishment: ['keygen', 'keyderive'],
    digital_signature: ['keygen', 'sign', 'verify'],
    encryption: ['encrypt', 'decrypt'],
    public_key_encryption: ['encrypt', 'decrypt'],
    encryption_at_rest: ['encrypt', 'decrypt'],
    password_hashing: ['keyderive'],
    integrity: ['tag'],
    randomness: ['generate'],
    other: ['unknown']
  })[purpose] || ['unknown'];
}
function years(value) {
  return typeof value === 'number' && Number.isFinite(value) ? `${value} ${value === 1 ? 'year' : 'years'}` : null;
}
const certificateCache = new Map();
function certificateNotAfter(finding, artifactRoot) {
  if (!artifactRoot) return null;
  const host = finding.asset.locations?.[0]?.replace(/:\d+$/, '') || finding.display_name?.split(' ')[0];
  if (!host) return null;
  function search(value) {
    if (Array.isArray(value)) {
      for (const child of value) {
        const found = search(child);
        if (found) return found;
      }
    } else if (value && typeof value === 'object') {
      if ((value.host === host || value.hostname === host) && Array.isArray(value.certificates)) {
        const leaf = value.certificates.find(c => c.role === 'leaf' && c.not_after) || value.certificates.find(c => c.not_after);
        if (leaf) return leaf.not_after;
      }
      if ((value.host === host || value.hostname === host) && value.leaf?.not_after) return value.leaf.not_after;
      for (const child of Object.values(value)) {
        const found = search(child);
        if (found) return found;
      }
    }
    return null;
  }
  for (const evidence of finding.evidence || []) {
    for (const artifact of evidence.artifacts || []) {
      if (typeof artifact.path !== 'string' || !artifact.path.endsWith('.json')) continue;
      const file = path.resolve(artifactRoot, artifact.path);
      if (!file.startsWith(path.resolve(artifactRoot) + path.sep) || !fs.existsSync(file)) continue;
      if (!certificateCache.has(file)) {
        try { certificateCache.set(file, JSON.parse(fs.readFileSync(file, 'utf8'))); }
        catch { certificateCache.set(file, null); }
      }
      const found = search(certificateCache.get(file));
      if (found) return found;
    }
  }
  return null;
}
function lifetimeInfo(finding, artifactRoot) {
  const measurements = finding.analysis?.measurements || {};
  const asset = finding.asset || {};
  const text = `${asset.type || ''} ${finding.display_name || ''} ${finding.cryptography.protocol || ''}`.toLowerCase();
  const confidentiality = /key_establishment|encryption/.test(finding.cryptography.purpose);
  const certificate = /certificate|x\.509/.test(text);
  const key = /key|token|jwk|secret/.test(text) || finding.cryptography.purpose === 'digital_signature';
  const basis = [];
  let dataLifetime = 'not_applicable';
  if (confidentiality) {
    dataLifetime = years(measurements.confidentiality_years) || 'unknown';
    basis.push(measurements.confidentiality_years !== null && measurements.confidentiality_years !== undefined ? 'analysis.measurements.confidentiality_years' : 'not established');
  }
  let signatureTrustLifetime = 'not_applicable';
  if (finding.cryptography.purpose === 'digital_signature') {
    signatureTrustLifetime = years(measurements.signature_trust_years) || asset.expected_lifetime || 'unknown';
    basis.push(measurements.signature_trust_years !== null && measurements.signature_trust_years !== undefined ? 'analysis.measurements.signature_trust_years' : 'asset.expected_lifetime');
  }
  const observedCertificateExpiry = certificateNotAfter(finding, artifactRoot);
  const certificateLifetime = observedCertificateExpiry || (certificate ? asset.expected_lifetime || 'unknown' : 'not_applicable');
  const ephemeral = finding.cryptography.purpose === 'key_establishment' && /^(?:TLS|DTLS|SSH)/i.test(finding.cryptography.protocol || '');
  const keyLifetime = ephemeral ? 'ephemeral' : key ? asset.expected_lifetime || 'unknown' : 'not_applicable';
  if (observedCertificateExpiry) basis.push('referenced TLS evidence leaf not_after');
  else if (certificate) basis.push('asset.expected_lifetime / certificate usage');
  if (ephemeral) basis.push('protocol-defined ephemeral key establishment');
  else if (key) basis.push('asset.expected_lifetime / key-token usage');
  return { dataLifetime, signatureTrustLifetime, certificateLifetime, keyLifetime, basis: basis.join('; ') || 'not established' };
}
function environmentInfo(finding) {
  const explicit = finding.asset.environment || finding.analysis?.environment;
  if (explicit) return { environment: explicit, basis: finding.asset.environment_basis || 'explicit asset/analysis metadata' };
  const text = `${finding.asset.locations?.join(' ') || ''} ${finding.display_name || ''}`;
  if (/(?:^|[.-])(?:dev|qa|test|staging|uat|sandbox|demo|lab|preview|pov|pr\d+|play)(?:[.-]|$)/i.test(text)) return { environment: 'non_production', basis: 'documented non-production hostname/service convention' };
  if (/[a-z0-9-]+\.[a-z]{2,}(?::\d+)?/i.test(text)) return { environment: 'production_assumed', basis: 'no non-production indicator; conservative endpoint priority assumption' };
  return { environment: 'unknown', basis: 'no authoritative environment or endpoint convention established' };
}
function completeInventoryProperties(component) {
  const properties = Array.isArray(component.properties) ? component.properties : [];
  const existing = new Set(properties.map(property => property.name));
  const algorithmProperties = component.cryptoProperties?.algorithmProperties || {};
  const certificateProperties = component.cryptoProperties?.certificateProperties || {};
  const materialProperties = component.cryptoProperties?.relatedCryptoMaterialProperties || {};
  const add = (name, value) => { if (!existing.has(name)) properties.push({ name, value: String(value ?? 'unknown') }); };
  add('pqc:crypto:algorithm', 'unknown');
  add('pqc:crypto:parameter_set', algorithmProperties.parameterSetIdentifier || 'unknown');
  add('pqc:crypto:purpose', 'unknown');
  add('pqc:crypto:library', 'unknown');
  add('pqc:crypto:module', 'unknown');
  add('pqc:crypto:library_version', 'unknown');
  add('pqc:crypto:protocol', 'unknown');
  add('pqc:asset:owner', 'unknown');
  add('pqc:asset:vendor', 'unknown');
  add('pqc:asset:environment', 'unknown');
  add('pqc:asset:environment_basis', 'inventory evidence; unestablished environment remains unknown');
  add('pqc:lifetime:data', 'unknown');
  add('pqc:lifetime:signature_trust', 'unknown');
  add('pqc:lifetime:certificate', certificateProperties.notValidAfter || certificateProperties.notValidBefore || 'unknown');
  add('pqc:lifetime:key', materialProperties.expirationDate || materialProperties.creationDate || 'unknown');
  add('pqc:lifetime:basis', 'inventory evidence; unestablished fields remain unknown');
  add('pqc:hndl', 'unknown');
  add('pqc:hndl:rationale', 'HNDL applicability is not established; no current-compromise claim is made.');
  add('pqc:data:sensitivity', 'unknown');
  add('pqc:exposure', 'unknown');
  add('pqc:replacement:target', 'unresolved');
  add('pqc:replacement:approach', 'unknown');
  add('pqc:replacement:path', 'unresolved');
  component.properties = properties;
}
function hndlRationale(finding, lifetime) {
  const value = finding.cryptography.harvest_now_decrypt_later || 'unknown';
  if (value === 'yes') return `Recorded classical handshakes/ciphertext could be decrypted after a future CRQC; data lifetime=${lifetime.dataLifetime}. This is not evidence of current compromise.`;
  if (value === 'not_applicable') return 'Not a confidentiality migration unit; signature/authentication migration is assessed separately.';
  return 'HNDL applicability is not established; no current-compromise claim is made.';
}
function omitNotApplicable(component) {
  component.properties = (component.properties || []).filter(property => property.value !== 'not_applicable');
  if (!component.properties.some(property => property.name === 'pqc:hndl')) {
    component.properties = component.properties.filter(property => property.name !== 'pqc:hndl:rationale');
  }
}
function primitive(finding) {
  const algorithm = finding.cryptography.algorithm.toLowerCase();
  if (finding.cryptography.purpose === 'digital_signature') return 'signature';
  if (finding.cryptography.purpose === 'password_hashing') return 'kdf';
  if (finding.cryptography.purpose === 'randomness') return 'drbg';
  if (finding.cryptography.purpose === 'integrity') return 'mac';
  if (finding.cryptography.purpose === 'key_establishment') return algorithm.includes('kem') ? 'kem' : 'key-agree';
  if (['encryption', 'public_key_encryption', 'encryption_at_rest'].includes(finding.cryptography.purpose)) return 'pke';
  return 'unknown';
}

try {
  const { findings, errors } = validateFindingsDir(path.resolve(input), { artifactRoot: artifactRoot && path.resolve(artifactRoot), allowEmpty });
  if (errors.length) { console.error(errors.join('\n')); process.exit(1); }
  const components = findings.map(finding => {
    const cryptoData = finding.cryptography;
    const lifetime = lifetimeInfo(finding, artifactRoot);
    const environment = environmentInfo(finding);
    const algorithmProperties = {
      primitive: primitive(finding),
      cryptoFunctions: cryptoFunction(cryptoData.purpose),
      executionEnvironment: 'unknown',
      implementationPlatform: 'unknown'
    };
    if (cryptoData.parameter_set) algorithmProperties.parameterSetIdentifier = cryptoData.parameter_set;
    else if (cryptoData.key_size !== undefined) algorithmProperties.parameterSetIdentifier = String(cryptoData.key_size);
    return {
      type: 'cryptographic-asset',
      'bom-ref': `urn:pqc:finding:${finding.id}`,
      name: finding.display_name,
      description: finding.title,
      properties: [
        { name: 'pqc:finding:id', value: finding.id },
        { name: 'pqc:finding:reference_id', value: finding.reference_id },
        { name: 'pqc:finding:record', value: JSON.stringify(finding) },
        { name: 'pqc:crypto:algorithm', value: cryptoData.algorithm },
        { name: 'pqc:crypto:parameter_set', value: cryptoData.parameter_set || (cryptoData.key_size !== undefined ? String(cryptoData.key_size) : 'unknown') },
        { name: 'pqc:crypto:purpose', value: cryptoData.purpose },
        { name: 'pqc:crypto:library', value: cryptoData.library || 'unknown' },
        { name: 'pqc:crypto:module', value: cryptoData.module || cryptoData.library || 'unknown' },
        { name: 'pqc:crypto:library_version', value: cryptoData.library_version || 'unknown' },
        { name: 'pqc:crypto:protocol', value: cryptoData.protocol || 'unknown' },
        { name: 'pqc:finding:status', value: finding.status },
        { name: 'pqc:finding:confidence', value: finding.confidence },
        ...(finding.analysis && finding.analysis.severity ? [{ name: 'pqc:finding:severity', value: finding.analysis.severity.band }] : []),
        ...(finding.analysis && finding.analysis.work_item ? [{ name: 'pqc:work_item:id', value: finding.analysis.work_item.id }] : []),
        { name: 'pqc:asset:id', value: finding.asset.id },
        { name: 'pqc:asset:category', value: finding.asset.category },
        { name: 'pqc:asset:owner', value: finding.asset.owner || finding.asset.change_authority || 'unknown' },
        { name: 'pqc:asset:vendor', value: finding.asset.vendor || 'unknown' },
        { name: 'pqc:asset:environment', value: environment.environment },
        { name: 'pqc:asset:environment_basis', value: environment.basis },
        { name: 'pqc:lifetime:data', value: lifetime.dataLifetime },
        { name: 'pqc:lifetime:signature_trust', value: lifetime.signatureTrustLifetime },
        { name: 'pqc:lifetime:certificate', value: lifetime.certificateLifetime },
        { name: 'pqc:lifetime:key', value: lifetime.keyLifetime },
        { name: 'pqc:lifetime:basis', value: lifetime.basis },
        { name: 'pqc:hndl', value: cryptoData.harvest_now_decrypt_later || 'unknown' },
        { name: 'pqc:hndl:rationale', value: hndlRationale(finding, lifetime) },
        { name: 'pqc:data:sensitivity', value: cryptoData.data_sensitivity || 'unknown' },
        { name: 'pqc:exposure', value: cryptoData.exposure || 'unknown' },
        { name: 'pqc:replacement:target', value: finding.recommendation?.target || 'unresolved' },
        { name: 'pqc:replacement:approach', value: finding.recommendation?.approach || 'unknown' },
        { name: 'pqc:replacement:path', value: finding.recommendation?.actions?.join(' | ') || finding.recommendation?.summary || 'unresolved' }
      ],
      cryptoProperties: { assetType: 'algorithm', algorithmProperties }
    };
  });
  if (inventory) {
    const data = JSON.parse(fs.readFileSync(path.resolve(inventory), 'utf8'));
    const additional = Array.isArray(data) ? data : data.components;
    if (!Array.isArray(additional)) throw new Error('Inventory must be an array or an object containing a components array');
    const references = new Set(components.map(component => component['bom-ref']));
    const inventoryRaw = new Map();
    for (const [index, inputComponent] of additional.entries()) {
      if (!inputComponent || typeof inputComponent !== 'object' || Array.isArray(inputComponent)) throw new Error(`Inventory component ${index} must be an object`);
      if (inputComponent.type !== 'cryptographic-asset') throw new Error(`Inventory component ${index} must have type=cryptographic-asset`);
      if (typeof inputComponent.name !== 'string' || !inputComponent.name.trim()) throw new Error(`Inventory component ${index} requires a nonempty name`);
      if (!inputComponent.cryptoProperties || typeof inputComponent.cryptoProperties.assetType !== 'string' || !inputComponent.cryptoProperties.assetType) throw new Error(`Inventory component ${index} requires cryptoProperties.assetType`);
      // Redact user-supplied values first, then derive and check the final bom-ref. A generated
      // ref is not a secret: assigning it after redaction keeps the hash from becoming [REDACTED].
      if (inputComponent['bom-ref'] && typeof inputComponent['bom-ref'] !== 'string') throw new Error(`Inventory component ${index} bom-ref must be a string`);
      const redacted = redactValue(inputComponent);
      let reference = redacted['bom-ref'];
      if (!reference) {
        const id = inputComponent.id ? String(inputComponent.id) : '';
        const idReference = id && redactString(id) === id ? `urn:pqc:inventory:${encodeURIComponent(id)}` : '';
        const digest = value => `urn:pqc:inventory:${crypto.createHash('sha256').update(JSON.stringify(value)).digest('hex')}`;
        reference = idReference || digest(redacted);
        if (!idReference) {
          // Components that differ only in redacted values hash alike; disambiguate them by position.
          // A byte-identical repeat of any earlier member of the group is a duplicate and is rejected.
          const raw = JSON.stringify(inputComponent);
          const seen = inventoryRaw.get(reference) || new Set();
          if (seen.has(raw)) throw new Error(`Duplicate CBOM bom-ref in inventory component ${index}: ${reference}`);
          if (seen.size) reference = digest([index, redacted]);
          seen.add(raw);
          inventoryRaw.set(digest(redacted), seen);
        }
      }
      if (references.has(reference)) throw new Error(`Duplicate CBOM bom-ref in inventory component ${index}: ${reference}`);
      references.add(reference);
      components.push({ ...redacted, 'bom-ref': reference });
    }
  }
  for (const component of components) {
    completeInventoryProperties(component);
    omitNotApplicable(component);
  }
  const bom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      properties: [{ name: 'pqc:scope', value: name }]
    },
    components
  };
  fs.mkdirSync(path.dirname(path.resolve(output)), { recursive: true });
  fs.writeFileSync(output, JSON.stringify(bom, null, 2) + '\n');
  console.log(`PASS: exported ${components.length} cryptographic assets to ${output}`);
} catch (error) {
  console.error(redactString(error.message));
  process.exit(1);
}
