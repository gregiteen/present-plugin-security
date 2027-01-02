import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { MemoryEventStore } from '@gregiteen/ssss-cli/events';
import {
  PROTOCOL_IDS,
  readDailyAnnouncementSnapshot,
  queryOsvAdvisories,
  runHardeningProtocols,
} from '../src/hardening-protocols.mjs';
import { auditWebsiteUrl } from '../cli.mjs';

test('P1-P5 hardening protocols evaluate daily announcements, OSV, and persist SSSS event', async t => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sec-protocols-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const obsDir = path.join(tmp, 'ssss-vault', 'observations');
  fs.mkdirSync(obsDir, { recursive: true });
  fs.writeFileSync(
    path.join(obsDir, 'news.md'),
    '---\nobserved_at: "2027-01-01T18:31:33.810Z"\n---\n{"count":10,"topIds":[1,2,3]}\n',
  );

  const snap = readDailyAnnouncementSnapshot(tmp);
  assert.equal(snap.state, 'observed');
  assert.equal(snap.count, 10);

  const osv = await queryOsvAdvisories([{ name: 'demo-pkg', version: '1.0.0', ecosystem: 'npm' }], {
    fetcher: async () => new Response(JSON.stringify({ results: [{ vulns: [{ id: 'GHSA-demo-0001' }] }] }), { status: 200 }),
  });
  assert.equal(osv.status, 'review-required');
  assert.equal(osv.matched, 1);

  const store = new MemoryEventStore();
  const report = await runHardeningProtocols({
    repoRoot: process.cwd(),
    presentDir: tmp,
    home: tmp,
    daily: true,
    osv: true,
    persistSsss: true,
    fetcher: async () => new Response(JSON.stringify({ results: [{ vulns: [] }] }), { status: 200 }),
    machineAuditFn: async () => ({ status: 'passed', coverage: { observed: 5, total: 5 } }),
    eventStore: store,
  });

  assert.equal(report.execution_authorized, false);
  assert.equal(report.ssss.persisted, true);
  assert.equal(report.ssss.seq, 1);
  assert.deepEqual(report.protocols.map(p => p.id), [...PROTOCOL_IDS]);
  assert.ok(!JSON.stringify(report).includes(tmp));
});

test('site-audit flags unsafe-eval and unsafe-inline CSP script directives as WARN', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(null, {
    status: 200,
    headers: {
      'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'",
      'strict-transport-security': 'max-age=31536000; includeSubDomains',
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'referrer-policy': 'strict-origin-when-cross-origin',
      'permissions-policy': 'camera=(), microphone=(), geolocation=()',
    },
  });
  try {
    const report = await auditWebsiteUrl('https://example.test');
    const cspCheck = report.checks.find(c => c.name === 'Content-Security-Policy');
    assert.equal(cspCheck.status, 'WARN');
    assert.equal(report.ok, false);
    assert.equal(report.status, 'review-required');
  } finally {
    globalThis.fetch = originalFetch;
  }
});
