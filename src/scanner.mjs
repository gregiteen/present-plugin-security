import fs from 'node:fs';
import path from 'node:path';

// Findings contain locations and rule identifiers only, never matched source or values.
// Inspect regular source and instruction/configuration text; private state is
// deliberately excluded. Never follow includes or resolve environment references.
const SOURCE_NAME = /\.(?:[cm]?js|tsx?|py|sh|bash|ps1|jsonc?|env|ya?ml|mdx?|markdown|toml|ini|cfg|conf|pem|key)$/i;
const ENV_NAME = /^\.env(?:\.|$)/i;
const CONFIG_NAME = /^(?:\.npmrc|\.pypirc|id_(?:rsa|dsa|ecdsa|ed25519))$/i;
// These formats commonly contain credential stores, including binary stores.
// Their presence in a source tree warrants review without opening the content.
const PRIVATE_CONTAINER = /(?:\.(?:p12|pfx|jks|keystore|kdbx)$|^\.(?:netrc|git-credentials)$)/i;
const quotedCredential = /(?:^|[^\w.-])["']?[A-Za-z0-9_.-]*(?:api[_-]?key|secret(?:[_-]?access[_-]?key)?|password|passphrase|token|private[_-]?key)["']?\s*[:=]\s*(["'])([A-Za-z0-9_.+/=-]{16,})\1(?![\w])/i;
const bareCredential = /(?:^|[^\w.-])[A-Za-z0-9_.-]*(?:api[_-]?key|secret(?:[_-]?access[_-]?key)?|password|passphrase|token|private[_-]?key)\s*[:=]\s*([A-Za-z0-9_.+/=-]{16,})(?=\s*(?:[#;]|$))/i;
const bearerCredential = /\bAuthorization\s*:\s*Bearer\s+([A-Za-z0-9_.+/=-]{16,})(?![A-Za-z0-9_.+/=-])/i;
const placeholder = /^(?:YOUR|REPLACE|INSERT|CHANGE|SET|PLACEHOLDER)(?:[_-][A-Z0-9_-]+)?$/;
const privateKeyMarker = /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/;
function hasCredential(line, config) {
  const supported = [[quotedCredential, 2], [bearerCredential, 1]];
  if (config) supported.push([bareCredential, 1]);
  for (const [rule, group] of supported) {
    for (const match of line.matchAll(new RegExp(rule.source, 'ig'))) {
      if (match[group] && !placeholder.test(match[group])) return true;
    }
  }
  return false;
}

function sameFile(a, b) {
  return a.dev === b.dev && a.ino === b.ino && a.size === b.size && a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs;
}
function readBounded(file, expected, maxBytes) {
  // Re-check the observed identity through a no-follow descriptor, then read
  // no more than the original size plus one byte. Races fail as incomplete.
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
  try {
    const before = fs.fstatSync(fd);
    if (!before.isFile() || !sameFile(expected, before) || before.size > maxBytes) throw new Error('Source identity changed');
    const data = Buffer.alloc(Math.min(before.size + 1, maxBytes + 1));
    let length = 0;
    while (length < data.length) {
      const n = fs.readSync(fd, data, length, data.length - length, null);
      if (!n) break;
      length += n;
    }
    if (length !== before.size || !sameFile(before, fs.fstatSync(fd)) || !sameFile(before, fs.lstatSync(file))) throw new Error('Source identity changed');
    return data.subarray(0, length).toString('utf8');
  } finally { fs.closeSync(fd); }
}
export function scanSource(targetPath, coverage = {}) {
  Object.assign(coverage, {
    profile: 'bounded-source-text-v1', scope_complete: false, files_scanned: 0,
    files_considered: 0, credential_containers_unopened: 0, unsupported_files: 0,
    excluded_entries: 0, entries_visited: 0,
    max_files: 20000, max_file_bytes: 2097152, max_entries: 100000
  });
  const requested = path.resolve(targetPath);
  const requestedStat = fs.lstatSync(requested);
  const findings = [];
  const finish = () => {
    coverage.scope_complete = coverage.files_scanned > 0 && !findings.some(f =>
      ['uninspected-symlink', 'excluded-private-root', 'uninspected-file',
       'oversized-file-unscanned', 'coverage-limit-reached', 'coverage-entry-limit-reached',
       'unsupported-source-file', 'no-eligible-source-files', 'credential-container-review'].includes(f.rule));
    return findings;
  };
  // Do not traverse private runtime state, credentials, generated data or links.
  // Explicitly selecting a private root also fails closed; no values are opened.
  const privateRoots = new Set(['.agent', '.present', '.ssh', '.gnupg', 'vault', 'memory-vault', 'memory-derived', 'sessions']);
  const skipped = new Set([...privateRoots, 'node_modules', '.git', 'dist', 'coverage', '.cache', '.venv', '__pycache__']);
  if (requestedStat.isSymbolicLink()) return [{ file: '.', line: 0, rule: 'uninspected-symlink', severity: 'HIGH', detail: 'Linked source was not inspected; coverage incomplete' }];
  const root = fs.realpathSync(requested);
  // Installed source beneath a host's .agent directory remains inspectable;
  // its local vault, session and credential subtrees do not.
  if (privateRoots.has(path.basename(root)) || root.split(path.sep).some(part => part !== '.agent' && privateRoots.has(part))) return [{ file: '.', line: 0, rule: 'excluded-private-root', severity: 'HIGH', detail: 'Private state is outside source scan scope' }];
  const MAX_FILES = coverage.max_files, MAX_BYTES = coverage.max_file_bytes;
  let limited = false;
  function visit(file) {
    if (++coverage.entries_visited > coverage.max_entries) {
      limited = true;
      findings.push({ file: '.', line: 0, rule: 'coverage-entry-limit-reached', severity: 'HIGH', detail: 'Directory traversal budget reached; narrow the target, coverage incomplete' });
      return;
    }
    const stat = fs.lstatSync(file);
    if (stat.isSymbolicLink()) {
      findings.push({ file: path.relative(root, file), line: 0, rule: 'uninspected-symlink', severity: 'HIGH', detail: 'Linked source was not inspected; coverage incomplete' });
      return;
    }
    if (stat.isDirectory()) {
      for (const name of fs.readdirSync(file)) {
        if (limited) return;
        if (skipped.has(name)) { coverage.excluded_entries++; continue; }
        visit(path.join(file, name));
      }
      return;
    }
    if (!stat.isFile()) { coverage.unsupported_files++; return; }
    const name = path.basename(file);
    const container = PRIVATE_CONTAINER.test(name);
    if (!container && !SOURCE_NAME.test(name) && !ENV_NAME.test(name) && !CONFIG_NAME.test(name)) {
      coverage.unsupported_files++;
      if (file === root) findings.push({ file: name, line: 0, rule: 'unsupported-source-file', severity: 'HIGH', detail: 'Selected file type is outside source scan scope' });
      return;
    }
    if (++coverage.files_considered > MAX_FILES) {
      limited = true;
      findings.push({ file: '.', line: 0, rule: 'coverage-limit-reached', severity: 'HIGH', detail: `Stopped after ${MAX_FILES} files; narrow the target, coverage incomplete` });
      return;
    }
    if (container) {
      coverage.credential_containers_unopened++;
      findings.push({ file: path.relative(root, file) || name, line: 0, rule: 'credential-container-review', severity: 'HIGH', detail: 'Credential container candidate; content not opened' });
      return;
    }
    // Report incomplete coverage as a finding instead of aborting.
    if (stat.size > MAX_BYTES) {
      findings.push({ file: path.relative(root, file) || name, line: 0, rule: 'oversized-file-unscanned', severity: 'HIGH', detail: `Larger than ${MAX_BYTES} bytes; not inspected, coverage incomplete` });
      return;
    }
    const testFile = /(?:^|\/)(?:test|tests|fixtures)(?:\/|$)|\.(?:test|spec)\./.test(file);
    const instructionOrConfig = ENV_NAME.test(name) || CONFIG_NAME.test(name) || /\.(?:mdx?|markdown|toml|ini|cfg|conf|ya?ml|env)$/i.test(name);
    const sourceCode = /\.(?:[cm]?js|tsx?|py|sh|bash|ps1|jsonc?|ya?ml|env)$/i.test(name) || ENV_NAME.test(name);
    let body;
    try { body = readBounded(file, stat, MAX_BYTES); }
    catch {
      findings.push({ file: path.relative(root, file) || name, line: 0, rule: 'uninspected-file', severity: 'HIGH', detail: 'Source unreadable or changed while scanning; coverage incomplete' });
      return;
    }
    coverage.files_scanned++;
    body.split('\n').forEach((line, index) => {
      const rules = [];
      // Embedded secrets are a risk even in comments, tests or instruction prose.
      if (hasCredential(line, instructionOrConfig)) rules.push(['embedded-credential', 'HIGH']);
      if (privateKeyMarker.test(line)) rules.push(['private-key-material', 'CRITICAL']);
      if (!sourceCode || /^\s*(?:\/\/|\*|\/\*|#)/.test(line)) {
        for (const [rule, severity] of rules) findings.push({ file: path.relative(root, file) || name, line: index + 1, rule, severity, detail: 'Review owning source; matched content withheld' });
        return;
      }
      if (!testFile && /(?:process\.env|\benv)\s*\[\s*(?:key|name|secretRef|TOKEN_KEY|API_KEY_ENV)\s*\]/.test(line)) rules.push(['dynamic-credential-source-review', 'HIGH']);
      if (!testFile && /(?:fallback_(?:geo|rev|place|route)|tr-tickets-default-secret)/.test(line)) rules.push(['synthetic-provider-or-signing-default', 'HIGH']);
      if (/\beval\s*\(|new\s+Function\s*\(/.test(line)) rules.push(['code-evaluation', 'CRITICAL']);

      if (!testFile && /process\.env(?:\.[A-Z_]*(?:API_KEY|SECRET|TOKEN|PASSWORD)\b|\[['"][A-Z_]*(?:API_KEY|SECRET|TOKEN|PASSWORD)['"]\])/.test(line)) rules.push(['ambient-credential-bypass-review', 'HIGH']);
      if (!testFile && /os\.(?:getenv\(\s*|environ(?:\.get\(\s*|\[\s*))['"][A-Z_]*(?:API_KEY|SECRET|TOKEN|PASSWORD)['"]/.test(line)) rules.push(['python-ambient-credential-review', 'HIGH']);
      if (!testFile && /\.(?:sh|bash|ps1)$/.test(file) && /\$(?:env:|\{)?[A-Z_]*(?:API_KEY|SECRET|TOKEN|PASSWORD)\b/.test(line)) rules.push(['shell-ambient-credential-review', 'HIGH']);
      if (!testFile && /(?:from\s*|import\s*\()\s*['"][^'"]*total-recall[^'"]*\/(?:secrets-store|secrets-gateway|crypto)\.mjs/.test(line)) rules.push(['core-secret-ownership', 'HIGH']);
      if (!testFile && /\b(?:api[_-]?secret|client[_-]?secret|signing[_-]?secret|jwt[_-]?secret|secret|passphrase|password)\b[^;\n]*(?:\|\||\?\?)\s*['"][^'"]+['"]/i.test(line)) rules.push(['credential-default-review', 'HIGH']);
      for (const [rule, severity] of rules) findings.push({ file: path.relative(root, file) || path.basename(file), line: index + 1, rule, severity, detail: 'Review owning source; matched content withheld' });
    });
  }
  visit(root);
  if (coverage.files_scanned === 0 && findings.length === 0) findings.push({ file: '.', line: 0, rule: 'no-eligible-source-files', severity: 'HIGH', detail: 'No eligible source text was inspected; coverage incomplete' });
  return finish();
}
