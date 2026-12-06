'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { sha256 } = require('./pqc-lib.cjs');

function validFinding() {
  return {
    schema_version: '1.0.0',
    id: 'PQC-018f67f4-67d4-4e4f-8b70-9e2b5a9b0101',
    discovery_tracking_id: 'endpoint/api.example.test/443', discovery_revision: 2,
    reference_id: 'api-example-test-tls-certificate-rsa-2048',
    display_name: 'api.example.test TLS certificate authentication (RSA-2048)',
    title: 'Migrate TLS certificate authentication for api.example.test',
    status: 'assessed',
    confidence: 'high',
    created_at: '2026-12-04T00:00:00Z',
    updated_at: '2026-12-04T00:00:02Z',
    asset: {
      id: 'endpoint:api.example.test:443', name: 'api.example.test:443', type: 'infrastructure', category: 'infrastructure',
      change_authority: 'managed_configuration', locations: ['api.example.test:443']
    },
    cryptography: {
      algorithm: 'RSA-2048', purpose: 'digital_signature', protocol: 'TLS 1.3',
      parameter_set: 'RSA-2048', quantum_risk: 'vulnerable', data_sensitivity: 'unknown',
      exposure: 'internet', harvest_now_decrypt_later: 'not_applicable'
    },
    recommendation: { summary: 'Prepare a supported PQ certificate profile.', actions: ['Verify CA and client support.'], confidence: 'medium' },
    analysis: {
      priority: 'P2', rationale: 'Verified public-key authentication.', disposition: 'migrate_now', depends_on: [], blockers: [],
      severity: { band: 'medium', base_band: 'medium', default_enabled: true, raised_by_blast_radius: false, adjusted_by_threat_profile: false, rationale: 'Long-lived endpoint certificate authentication.' },
      work_item: { id: 'WI-001', title: 'Migrate API certificate authentication', prerequisites: [] },
      measurements: { observed_deployments: 1, default_enabled_deployments: 1, runtime_verified_deployments: 1, dependent_systems: 1, confidentiality_years: null, signature_trust_years: 1, public_key_bytes: null, signature_or_ciphertext_bytes: 256 },
      trust_impact: { scope: 'local', rationale: 'Only this endpoint trusts the leaf key.' }
    },
    evidence: [{
      id: 'EV-118f67f4-67d4-4e4f-8b70-9e2b5a9b0101', type: 'observation',
      verification: 'runtime_observation', captured_at: '2026-12-04T00:00:00Z',
      source: 'read-only test observation', summary: 'Verified certificate authentication.', result: 'observed',
      artifacts: [{ path: 'evidence.txt', sha256: '' }]
    }],
    history: [
      { event: 'create', at: '2026-12-04T00:00:00Z', actor: 'test', to: 'discovered', reason: 'Initial evidence-backed discovery', evidence_ids: ['EV-118f67f4-67d4-4e4f-8b70-9e2b5a9b0101'] },
      { event: 'transition', at: '2026-12-04T00:00:02Z', actor: 'test', from: 'discovered', to: 'assessed', reason: 'Verified assessment', evidence_ids: ['EV-118f67f4-67d4-4e4f-8b70-9e2b5a9b0101'] }
    ]
  };
}

function createBundle() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-validator-fixture-'));
  const findingsDir = path.join(root, 'findings');
  fs.mkdirSync(findingsDir);
  fs.writeFileSync(path.join(root, 'evidence.txt'), 'public evidence\n');
  const finding = validFinding();
  finding.evidence[0].artifacts[0].sha256 = sha256(path.join(root, 'evidence.txt'));
  const file = path.join(findingsDir, `${finding.id}.json`);
  fs.writeFileSync(file, JSON.stringify(finding, null, 2));
  return { root, findingsDir, finding, file };
}

function reportFor(finding) {
  return {
    schema_version: '1.0.0', generated_at: '2026-12-04T00:00:03Z',
    counts: { discovered: 0, assessed: 1, ready: 0, deferred: 0, in_progress: 0, implemented: 0, verified: 0, migrated: 0 },
    severity_counts: { critical: 0, high: 0, medium: 1, low: 0, informational: 0 },
    category_counts: { infrastructure: 1, identity: 0, repository: 0, delivery_pipeline: 0, data: 0, external_provider: 0, other: 0 },
    findings: [{
      id: finding.id, reference_id: finding.reference_id, display_name: finding.display_name, title: finding.title, status: finding.status, category: finding.asset.category, confidence: finding.confidence, rank: 1, priority: finding.analysis.priority,
      severity: finding.analysis.severity, work_item: finding.analysis.work_item, measurements: finding.analysis.measurements,
      change_authority: finding.asset.change_authority,
      verification_basis: finding.evidence.map(e => e.verification),
      trust_impact: finding.analysis.trust_impact,
      depends_on: [], blockers: [], review_after: null, review_due: false,
      change_prs: [], scope_complete: null, deployed_revisions: [],
      evidence_ids: finding.evidence.map(e => e.id), recommendation: finding.recommendation,
      next_action: 'Human review.'
    }]
  };
}

function validTls() {
  return {
    schema_version: '1.0.0', started_at: '2026-12-04T00:00:00Z', completed_at: '2026-12-04T00:00:01Z',
    tool: { name: 'test', version: '1' }, mode: 'pqc_probe', offered_groups: 'X25519MLKEM768',
    limitations: ['Test fixture.'], counts: { success: 1, partial: 0, error: 0, dns_error: 0, unsupported: 0 },
    results: [{
      host: 'api.example.test', port: 443, transport: 'tls_tcp', sources: ['fixture'], status: 'success',
      addresses: ['192.0.2.1'],
      attempts: [{
        address: '192.0.2.1', captured_at: '2026-12-04T00:00:00Z', status: 'success', protocol: 'TLSv1.3',
        cipher: 'TLS_AES_128_GCM_SHA256', key_exchange: 'X25519MLKEM768', key_exchange_observation: 'hybrid',
        certificate_chain: [], certificate_verification: '0 (ok)'
      }]
    }]
  };
}

function validDiscoveryLog() {
  return {
    schema_version: '1.0.0', captured_at: '2026-12-04T00:00:00Z', scope: 'example.test',
    summary: 'Discovery follow-up only; not findings.',
    records: [{
      tracking_id: 'endpoint/api.example.test/443', subject_type: 'endpoint', estate_area: 'runtime_infrastructure',
      name: 'api.example.test:443', status: 'verified', agent_id: 'lead', revision: 2, updated_at: '2026-12-04T00:00:02Z', lease: null, prior_status: 'in_progress',
      validation: { skill: 'runtime-infrastructure.md', agent_id: 'lead', validated_at: '2026-12-04T00:00:02Z', result: 'verified' },
      evidence_starting_points: ['dns:api.example.test'],
      playbooks: ['runtime-infrastructure.md'], open_questions: [],
      related_findings: []
    }]
  };
}

function validRunMetadata() {
  const runId = 'run-001';
  return {
    schema_version: '1.0.0', run_id: runId, mode: 'assessment-only', interaction: 'uninterrupted', state: 'verified',
    scope: 'example repository', source_root: '/src/example', run_folder: path.join(os.tmpdir(), 'pqc-runs', runId),
    started_at: '2026-12-04T00:00:00Z', completed_at: '2026-12-04T00:00:03Z',
    observations: [{ name: 'crypto mentions', path: 'observations/crypto-mentions.json', state: 'verified', count: 1 }],
    assumptions: ['Only the checked-out revision was in scope.'],
    access_provided: [{ type: 'repository', scope: '.', permissions: ['read'] }],
    prior_runs: [],
    repository_acquisition: { environment: 'laptop', method: 'local_checkout', source: '.', revision: null },
    limitations: []
  };
}

module.exports = { validFinding, createBundle, reportFor, validTls, validDiscoveryLog, validRunMetadata };
