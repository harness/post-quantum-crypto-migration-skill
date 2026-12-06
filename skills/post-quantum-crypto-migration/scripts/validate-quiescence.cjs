#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function validateQuiescence(runDir, now = Date.now()) {
  const errors = [];
  const metadataPath = path.join(runDir, 'run-metadata.json');
  const reportPath = path.join(runDir, 'REPORT.md');
  const manifestPath = path.join(runDir, 'validation/task-manifest.json');
  let metadata = null;
  let manifest = null;

  if (fs.existsSync(metadataPath)) {
    try { metadata = readJson(metadataPath); }
    catch (error) { errors.push(`${metadataPath}: ${error.message}`); }
  }
  if (fs.existsSync(reportPath) && metadata?.state === 'running') {
    errors.push(`${reportPath}: final report exists while run metadata is running`);
  }
  if (!fs.existsSync(manifestPath)) return { manifestPath, metadata, manifest, tasks: [], errors };

  try { manifest = readJson(manifestPath); }
  catch (error) { return { manifestPath, metadata, manifest, tasks: [], errors: [...errors, `${manifestPath}: ${error.message}`] }; }

  if (manifest.coordination_state !== 'closing') {
    errors.push(`${manifestPath}: coordination_state must be closing before final report generation`);
  }
  if (metadata?.run_id && manifest.run_id !== metadata.run_id) {
    errors.push(`${manifestPath}: run_id ${manifest.run_id} differs from metadata ${metadata.run_id}`);
  }
  if (Array.isArray(manifest.pending_notifications) && manifest.pending_notifications.length) {
    errors.push(`${manifestPath}: ${manifest.pending_notifications.length} completion notification(s) remain unconsumed`);
  }
  if (Array.isArray(manifest.active_leases) && manifest.active_leases.length) {
    errors.push(`${manifestPath}: ${manifest.active_leases.length} active lease(s) remain`);
  }

  const tasks = Array.isArray(manifest.tasks) ? manifest.tasks : [];
  if (!Array.isArray(manifest.tasks)) errors.push(`${manifestPath}: tasks must be an array`);
  for (const task of tasks) {
    const id = task.task_id || task.agent_id || '<unknown>';
    if (!task.agent_id || task.agent_id === 'pending-host-id') errors.push(`${manifestPath}: task ${id} has no real host agent ID`);
    if (!['completed', 'failed', 'cancelled'].includes(task.host_state)) {
      errors.push(`${manifestPath}: task ${id} lacks host-confirmed terminal state (host_state=${task.host_state || 'missing'})`);
    }
    if (!task.host_checked_at) errors.push(`${manifestPath}: task ${id} lacks host_checked_at from the host result/wait API`);
    if (['queued', 'running'].includes(task.state) || !task.terminal_state) {
      errors.push(`${manifestPath}: task ${id} is not terminal (state=${task.state || 'unknown'}, terminal_state=${task.terminal_state || 'missing'})`);
    }
    if (task.notification_pending === true || task.pending_notification === true || task.completion_pending === true) {
      errors.push(`${manifestPath}: task ${id} has a pending completion notification`);
    }
    if (!task.notification_received_at) errors.push(`${manifestPath}: task ${id} completion notification was not consumed`);
    if (!task.collected_at) errors.push(`${manifestPath}: task ${id} result was not collected`);
    if (!task.accepted_at || task.result_pending_acceptance === true) errors.push(`${manifestPath}: task ${id} result was not accepted/reconciled`);
    if (task.notification_received_at && task.collected_at && Date.parse(task.collected_at) < Date.parse(task.notification_received_at)) {
      errors.push(`${manifestPath}: task ${id} was collected before its completion notification`);
    }
    if (task.collected_at && task.accepted_at && Date.parse(task.accepted_at) < Date.parse(task.collected_at)) {
      errors.push(`${manifestPath}: task ${id} was accepted before its result was collected`);
    }
    if (task.host_checked_at && task.accepted_at && Date.parse(task.accepted_at) < Date.parse(task.host_checked_at)) {
      errors.push(`${manifestPath}: task ${id} was accepted before host completion was confirmed`);
    }
    const expiry = task.lease_expires_at || (task.lease && typeof task.lease === 'object' ? task.lease.expires_at : null);
    if ((task.lease && !expiry) || (expiry && Date.parse(expiry) > now)) {
      errors.push(`${manifestPath}: task ${id} has an active lease`);
    }
  }
  return { manifestPath, metadata, manifest, tasks, errors };
}

function main() {
  const args = process.argv.slice(2);
  if (args.length === 1 && ['--help', '-h'].includes(args[0])) {
    console.log('Usage: node validate-quiescence.cjs <run-dir>');
    return;
  }
  if (args.length !== 1) {
    console.error('Usage: node validate-quiescence.cjs <run-dir>');
    process.exit(2);
  }
  const runDir = path.resolve(args[0]);
  if (!fs.existsSync(runDir) || !fs.statSync(runDir).isDirectory()) {
    console.error(`${runDir}: not a directory`);
    process.exit(1);
  }
  const result = validateQuiescence(runDir);
  for (const error of result.errors) console.error(error);
  if (result.errors.length) process.exit(1);
  console.log(`PASS: quiescence (${result.tasks.length} registered tasks; no active work, pending notifications, active leases, or unaccepted results)`);
  if (!result.manifest) console.log('NOTE: no task manifest; independently confirm the host has no owned agents before final report generation.');
}

if (require.main === module) {
  try { main(); }
  catch (error) { console.error(error.message); process.exit(1); }
}

module.exports = { validateQuiescence };
