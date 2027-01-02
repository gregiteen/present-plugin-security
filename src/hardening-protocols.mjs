import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createCanonicalEvent, idempotentEventId, JsonlEventStore } from '@gregiteen/ssss-cli/events';
import { auditMachine } from './machines.mjs';
import { scanSource } from './scanner.mjs';

export const PROTOCOL_IDS = Object.freeze([
  'P1-ADVISORY-INTAKE',
  'P2-PLUGIN-BOUNDARY',
  'P3-HOST-POSTURE',
  'P4-CREDENTIAL-HYGIENE',
  'P5-GATEWAY-SHIELD',
]);

function digestJson(value) {
  return crypto.createHash('sha256').update(JSON.stringify(value)).digest('hex');
}

export function readDailyAnnouncementSnapshot(presentDir = path.join(os.homedir(), '.present')) {
  const obsPath = path.join(presentDir, 'ssss-vault', 'observations', 'news.md');
  const ctxPath = path.join(presentDir, 'context.json');
  let count = 0;
  let topIdsCount = 0;
  let observedAt = null;
  let source = 'unavailable';

  try {
    const raw = fs.readFileSync(obsPath, 'utf8');
    const obsMatch = /observed_at:\s*"([^"]+)"/.exec(raw);
    if (obsMatch) observedAt = obsMatch[1];
    const bodyStart = raw.lastIndexOf('\n---');
    const jsonText = bodyStart >= 0 ? raw.slice(bodyStart + 4).trim() : raw.trim();
    const parsed = JSON.parse(jsonText);
    if (Number.isSafeInteger(parsed?.count)) count = parsed.count;
    if (Array.isArray(parsed?.topIds)) topIdsCount = parsed.topIds.length;
    source = 'ssss-vault/observations/news.md';
  } catch {
    try {
      const ctx = JSON.parse(fs.readFileSync(ctxPath, 'utf8'));
      const news = ctx?.sources?.news;
      if (news?.state === 'observed' && Number.isSafeInteger(news?.data?.count)) {
        count = news.data.count;
        observedAt = news.observedAt || null;
        source = 'context.json';
      }
    } catch { /* unavailable */ }
  }

  return {
    state: source === 'unavailable' ? 'unavailable' : 'observed',
    source,
    count,
    topIdsCount,
    observedAt,
    digest: digestJson({ source, count, topIdsCount, observedAt }),
  };
}

export function collectLockCoordinates(repoRoot = process.cwd()) {
  const candidates = [
    path.join(repoRoot, 'package-lock.json'),
    path.join(repoRoot, 'integrations', 'promptfoo', 'package-lock.json'),
  ];
  const coordinates = [];
  const seen = new Set();
  const filesChecked = [];

  for (const file of candidates) {
    if (!fs.existsSync(file)) continue;
    filesChecked.push(path.basename(file));
    try {
      const lock = JSON.parse(fs.readFileSync(file, 'utf8'));
      for (const [location, pkg] of Object.entries(lock?.packages || {})) {
        if (!location || pkg?.link) continue;
        const name = location.split('node_modules/').at(-1);
        const version = pkg?.version;
        if (!/^(?:@[a-z0-9_.-]+\/)?[a-z0-9_.-]+$/i.test(name || '') || !/^[0-9][a-zA-Z0-9.+-]*$/.test(version || '')) continue;
        const key = `npm:${name}:${version}`;
        if (seen.has(key)) continue;
        seen.add(key);
        coordinates.push({ name, version, ecosystem: 'npm' });
      }
    } catch { /* ignore malformed lock in non-owner fixtures */ }
  }

  return { filesChecked, coordinates };
}

export async function queryOsvAdvisories(coordinates, { fetcher = fetch, batchSize = 100 } = {}) {
  if (!Array.isArray(coordinates) || coordinates.length === 0) {
    return { status: 'no-coordinates', checked: 0, matched: 0, unavailable: 0, advisories: [] };
  }
  const advisories = [];
  let checked = 0;
  let unavailable = 0;

  for (let i = 0; i < coordinates.length; i += batchSize) {
    const batch = coordinates.slice(i, i + batchSize);
    try {
      const response = await fetcher('https://api.osv.dev/v1/querybatch', {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(12000),
        headers: { 'Content-Type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({
          queries: batch.map(({ name, ecosystem, version }) => ({ package: { name, ecosystem }, version })),
        }),
      });
      if (!response.ok) throw new Error('osv_http');
      const payload = await response.json();
      const results = payload?.results;
      if (!Array.isArray(results) || results.length !== batch.length) throw new Error('osv_shape');
      checked += batch.length;
      for (let j = 0; j < batch.length; j++) {
        const vulns = Array.isArray(results[j]?.vulns) ? results[j].vulns : [];
        if (vulns.length) {
          advisories.push({
            ecosystem: batch[j].ecosystem,
            coordinateCount: 1,
            advisoryIds: vulns.map(v => v?.id).filter(id => typeof id === 'string').slice(0, 16),
          });
        }
      }
    } catch {
      unavailable += batch.length;
    }
  }

  return {
    status: unavailable > 0 ? 'incomplete' : advisories.length > 0 ? 'review-required' : 'no-known-findings',
    checked,
    matched: advisories.length,
    unavailable,
    advisories,
  };
}

export function evaluatePluginBoundary(repoRoot = process.cwd(), manifest = null) {
  let parsedManifest = manifest;
  if (!parsedManifest) {
    try {
      parsedManifest = JSON.parse(fs.readFileSync(path.join(repoRoot, 'plugin.json'), 'utf8'));
    } catch {
      parsedManifest = null;
    }
  }
  const methods = Array.isArray(parsedManifest?.auth?.methods) ? parsedManifest.auth.methods : [];
  const legacyOAuthPresent = methods.some(m => typeof m === 'string' && /google-oauth|oauth2/i.test(m));
  const hasTasks = Array.isArray(parsedManifest?.tasks) && parsedManifest.tasks.length > 0;
  const hasSessionGrant = Array.isArray(parsedManifest?.deploy?.access_grants)
    && parsedManifest.deploy.access_grants.includes('auth:session:verify');

  const coverage = {};
  let findings = [];
  try {
    findings = scanSource(repoRoot, coverage);
  } catch {
    coverage.scope_complete = false;
  }

  const issues = [];
  if (legacyOAuthPresent) issues.push('legacy-oauth-method-declared');
  if (parsedManifest?.auth?.plugin !== 'auth') issues.push('missing-auth-owner');
  if (!hasSessionGrant) issues.push('missing-session-verify-grant');
  if (!coverage.scope_complete) issues.push('source-scan-incomplete');

  const highOrCritical = findings.filter(f => ['CRITICAL', 'HIGH'].includes(f.severity)).length;
  return {
    protocol: 'P2-PLUGIN-BOUNDARY',
    status: !coverage.scope_complete ? 'incomplete' : (legacyOAuthPresent || highOrCritical > 0) ? 'review-required' : 'passed',
    hasScheduledTasks: hasTasks,
    legacyOAuthPresent,
    sourceFindingsCount: findings.length,
    highOrCriticalFindings: highOrCritical,
    sourceCoverageComplete: Boolean(coverage.scope_complete),
    issues,
  };
}

export function auditCredentialHygiene({ presentDir = path.join(os.homedir(), '.present'), home = os.homedir() } = {}) {
  const candidates = [
    path.join(home, '.agent', 'secrets.enc'),
    path.join(home, '.agent', 'config', 'webauthn.json'),
    path.join(presentDir, 'ssss-events', 'ledger-signing-key.json'),
  ];
  const permissionIssues = [];
  let inspected = 0;

  for (const file of candidates) {
    if (!fs.existsSync(file)) continue;
    inspected++;
    try {
      const st = fs.lstatSync(file);
      if (st.isSymbolicLink() || !st.isFile()) {
        permissionIssues.push('non-regular-or-symlink-credential-artifact');
        continue;
      }
      const mode = st.mode & 0o777;
      if ((mode & 0o077) !== 0) {
        permissionIssues.push(`mode-0${mode.toString(8)}`);
      }
    } catch {
      permissionIssues.push('stat-unavailable');
    }
  }

  return {
    protocol: 'P4-CREDENTIAL-HYGIENE',
    status: permissionIssues.length > 0 ? 'review-required' : 'passed',
    inspectedArtifacts: inspected,
    permissionIssueCount: permissionIssues.length,
    policy: 'metadata-only; no secret reads, no raw vault listings, no mesh transfers',
  };
}

export function persistHardeningProtocolEvent(report, { eventsDir = path.join(os.homedir(), '.present', 'ssss-events'), store = null } = {}) {
  const workspaceId = 'security-hardening-protocols';
  const idempotencyKey = `protocols:${report.digest}`;
  const event = createCanonicalEvent({
    event_id: idempotentEventId(workspaceId, idempotencyKey),
    event_type: 'security.hardening.evaluated',
    workspace_id: workspaceId,
    primitive_id: 'security:hardening-protocols',
    primitive_version: 1,
    action: 'evaluate',
    subject: 'tr-plugin-security/protocols',
    principal: { id: 'security-plugin', kind: 'plugin' },
    operation_id: `op-${report.digest.slice(0, 16)}`,
    idempotency_key: idempotencyKey,
    after_hash: `sha256:${report.digest}`,
    changed_fields: ['protocols', 'status', 'osv'],
    resource_status: report.status,
    payload: {
      plugin: 'security',
      version: report.version,
      status: report.status,
      execution_authorized: false,
      protocolIds: PROTOCOL_IDS,
      summary: {
        protocolsEvaluated: report.protocols.length,
        reviewRequired: report.protocols.filter(p => p.status === 'review-required').length,
        incomplete: report.protocols.filter(p => p.status === 'incomplete').length,
        osvChecked: report.osv.checked,
        osvMatched: report.osv.matched,
      },
    },
  });

  if (store && typeof store.append === 'function') {
    return store.append(event);
  }
  const eventStore = new JsonlEventStore(eventsDir, { createRoot: true });
  return eventStore.append(event);
}

export async function runHardeningProtocols({
  repoRoot = process.cwd(),
  presentDir = path.join(os.homedir(), '.present'),
  home = os.homedir(),
  daily = false,
  osv = false,
  persistSsss = false,
  fetcher = fetch,
  machineAuditFn = auditMachine,
  eventStore = null,
} = {}) {
  const announcements = readDailyAnnouncementSnapshot(presentDir);
  const boundary = evaluatePluginBoundary(repoRoot);
  const machine = await machineAuditFn({ home });
  const credentials = auditCredentialHygiene({ presentDir, home });

  const lockInfo = collectLockCoordinates(repoRoot);
  const osvReport = osv
    ? await queryOsvAdvisories(lockInfo.coordinates, { fetcher })
    : { status: 'not-requested', checked: 0, matched: 0, unavailable: 0, advisories: [] };

  const gateway = {
    protocol: 'P5-GATEWAY-SHIELD',
    status: 'review-required',
    policy: 'strict-csp-no-unsafe-eval-or-inline',
    requiredControls: ['csp', 'hsts', 'nosniff', 'frame-ancestors', 'csrf', 'pow', 'rate-limit'],
  };

  const protocols = [
    {
      id: 'P1-ADVISORY-INTAKE',
      status: announcements.state === 'observed' ? 'passed' : 'incomplete',
      announcementSource: announcements.source,
      announcementCount: announcements.count,
      osvStatus: osvReport.status,
      osvChecked: osvReport.checked,
      osvMatched: osvReport.matched,
    },
    { ...boundary, id: 'P2-PLUGIN-BOUNDARY' },
    {
      id: 'P3-HOST-POSTURE',
      status: machine?.status === 'passed' ? 'passed' : machine?.status === 'incomplete' ? 'incomplete' : 'review-required',
      machineStatus: machine?.status || 'unavailable',
      observedChecks: machine?.coverage?.observed ?? 0,
      totalChecks: machine?.coverage?.total ?? 0,
    },
    { ...credentials, id: 'P4-CREDENTIAL-HYGIENE' },
    { ...gateway, id: 'P5-GATEWAY-SHIELD' },
  ];

  const status = protocols.some(p => p.status === 'incomplete')
    ? 'incomplete'
    : protocols.some(p => p.status === 'review-required')
      ? 'review-required'
      : 'passed';

  const base = {
    schema: 'security-hardening-protocols/v1',
    plugin: 'security',
    version: '0.4.10',
    mode: daily ? 'daily' : 'on-demand',
    timestamp: new Date().toISOString(),
    execution_authorized: false,
    status,
    announcements,
    lockFilesChecked: lockInfo.filesChecked,
    lockCoordinatesCount: lockInfo.coordinates.length,
    osv: osvReport,
    protocols,
  };

  const digest = digestJson({
    mode: base.mode,
    status: base.status,
    announcementsDigest: announcements.digest,
    osvStatus: osvReport.status,
    osvMatched: osvReport.matched,
    protocols: protocols.map(p => [p.id, p.status]),
  });

  const report = { ...base, digest };
  let ssssPersistence = { persisted: false, workspaceId: 'security-hardening-protocols' };
  if (persistSsss) {
    const sealed = await persistHardeningProtocolEvent(report, {
      eventsDir: path.join(presentDir, 'ssss-events'),
      store: eventStore,
    });
    ssssPersistence = {
      persisted: true,
      workspaceId: sealed.workspace_id,
      seq: sealed.seq,
      eventHash: sealed.event_hash,
    };
  }

  return { ...report, ssss: ssssPersistence };
}
