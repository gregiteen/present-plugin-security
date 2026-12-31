import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scanSource } from '../src/scanner.mjs';

function fixture(t) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'present-scanner-coverage-')));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
const CANARY = 'SYNTHETIC_' + 'FIXTURE_0123456789ABCDEFGHIJKLMNOP';
const keyHeader = '-----BEGIN ' + 'ENCRYPTED PRIVATE KEY-----';

test('instruction, quoted JSON, dotenv, config and key artifacts produce redacted review findings', t => {
  const root = fixture(t);
  const samples = [
    ['AGENTS.md', 'Use a credential reference instead.\nAuthorization: Bearer ' + CANARY, 'embedded-credential', 2],
    ['settings.json', JSON.stringify({ apiKey: 'YOUR_APPLICATION_API_KEY', clientSecret: CANARY }), 'embedded-credential', 1],
    ['mcp.jsonc', '{ "accessToken": "' + CANARY + '" }', 'embedded-credential', 1],
    ['.env.local', 'SERVICE_TOKEN=' + CANARY, 'embedded-credential', 1],
    ['config.toml', 'private_key = "' + CANARY + '"', 'embedded-credential', 1],
    ['.npmrc', '//registry.example.invalid/:_authToken=' + CANARY, 'embedded-credential', 1],
    ['CLAUDE.md', 'token=' + CANARY, 'embedded-credential', 1],
    ['comment.mjs', '// password = "' + CANARY + '"', 'embedded-credential', 1],
    ['id_ed25519', '-----BEGIN ' + 'OPENSSH PRIVATE KEY-----\n' + CANARY, 'private-key-material', 1],
    ['credential.pem', keyHeader + '\n' + CANARY, 'private-key-material', 1],
    ['archive.p12', CANARY, 'credential-container-review', 0],
    ['.git-credentials', CANARY, 'credential-container-review', 0],
  ];
  for (const [file, text] of samples) fs.writeFileSync(path.join(root, file), text);
  const coverage = {};
  const findings = scanSource(root, coverage);
  assert.equal(findings.length, samples.length);
  assert.equal(coverage.files_scanned, 10);
  assert.equal(coverage.files_considered, 12);
  assert.equal(coverage.credential_containers_unopened, 2);
  assert.equal(coverage.scope_complete, false);
  for (const [file, , rule, line] of samples) {
    assert.ok(findings.some(f => f.file === file && f.rule === rule && f.line === line), file);
  }
  const report = JSON.stringify(findings);
  assert.ok(!report.includes(CANARY));
  assert.ok(!report.includes(keyHeader));
  assert.ok(!report.includes('Authorization: Bearer'));
});

test('public certificate, placeholders, environment references and prose are not secret findings', t => {
  const root = fixture(t);
  fs.writeFileSync(path.join(root, 'public.pem'), '-----BEGIN ' + 'CERTIFICATE-----\n' + CANARY);
  fs.writeFileSync(path.join(root, '.env.example'), 'SERVICE_TOKEN=$' + '{SERVICE_TOKEN}\nAPI_KEY=YOUR_APPLICATION_API_KEY\n');
  fs.writeFileSync(path.join(root, 'AGENTS.md'), 'Do not call eval(input). Use only authorized tools.\nAuthorization: Bearer <TOKEN>\n');
  fs.writeFileSync(path.join(root, 'settings.json'), JSON.stringify({ tokenPath: 'path/to/token/file', apiKey: 'REPLACE_WITH_APPLICATION_KEY', token: '$' + '{TOKEN_FROM_AUTH}' }));
  const coverage = {};
  assert.deepEqual(scanSource(root, coverage), []);
  assert.equal(coverage.files_scanned, 4);
  assert.equal(coverage.scope_complete, true);
});

test('source scan does not follow includes, symbolic links or private-state directories', t => {
  const root = fixture(t);
  const outside = fixture(t);
  fs.writeFileSync(path.join(outside, 'outside.md'), 'Authorization: Bearer ' + CANARY);
  fs.writeFileSync(path.join(root, 'settings.json'), JSON.stringify({ include: path.join(outside, 'outside.md') }));
  fs.mkdirSync(path.join(root, '.agent', 'memory-vault'), { recursive: true });
  fs.writeFileSync(path.join(root, '.agent', 'memory-vault', 'hidden.md'), 'Authorization: Bearer ' + CANARY);
  fs.symlinkSync(path.join(outside, 'outside.md'), path.join(root, 'linked.md'));
  const findings = scanSource(root);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].rule, 'uninspected-symlink');
  assert.deepEqual(scanSource(path.join(root, 'linked.md')).map(f => f.rule), ['uninspected-symlink']);
  assert.deepEqual(scanSource(path.join(root, '.agent')).map(f => f.rule), ['excluded-private-root']);
  assert.deepEqual(scanSource(path.join(root, '.agent', 'memory-vault', 'hidden.md')).map(f => f.rule), ['excluded-private-root']);
});

test('empty folders and unsupported selected files cannot report a clean source scan', t => {
  const root = fixture(t);
  const coverage = {};
  assert.deepEqual(scanSource(root, coverage).map(f => f.rule), ['no-eligible-source-files']);
  assert.equal(coverage.scope_complete, false);
  const file = path.join(root, 'unsupported.bin');
  fs.writeFileSync(file, CANARY);
  assert.deepEqual(scanSource(file, coverage).map(f => f.rule), ['unsupported-source-file']);
  assert.equal(coverage.unsupported_files, 1);
  assert.equal(coverage.files_scanned, 0);
});

test('descriptor identity recheck refuses a file swapped to an external symlink before opening', t => {
  const root = fixture(t), outside = fixture(t);
  const selected = path.join(root, 'before.md');
  const other = path.join(outside, 'private.md');
  fs.writeFileSync(selected, 'Originally harmless source.');
  fs.writeFileSync(other, 'Authorization: Bearer ' + CANARY);
  const open = fs.openSync;
  let swapped = false;
  fs.openSync = function(file, ...args) {
    if (file === selected && !swapped) {
      swapped = true;
      fs.renameSync(selected, path.join(root, 'original.backup'));
      fs.symlinkSync(other, selected);
    }
    return open.call(this, file, ...args);
  };
  const coverage = {};
  try {
    const findings = scanSource(root, coverage);
    assert.equal(swapped, true);
    assert.ok(findings.some(f => f.rule === 'uninspected-file'));
    assert.equal(coverage.scope_complete, false);
    assert.equal(coverage.files_scanned, 0);
    assert.ok(!JSON.stringify(findings).includes(CANARY));
  } finally { fs.openSync = open; }
});
