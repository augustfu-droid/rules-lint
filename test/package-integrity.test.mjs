import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

const ROOT = path.resolve('.');
const BIN_PATH = path.join(ROOT, 'bin', 'rules-lint.mjs');

function walkFiles(dir, acc = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkFiles(full, acc);
    else acc.push(full);
  }
  return acc;
}

function assertNoBom(filePath) {
  const buf = fs.readFileSync(filePath);
  const hasBom = buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf;
  assert.equal(hasBom, false, `Unexpected UTF-8 BOM in ${path.relative(ROOT, filePath)}`);
}

test('package.json manifest metadata, bin entry, files list, and repository URLs are release-ready', () => {
  const pkgPath = path.join(ROOT, 'package.json');
  assertNoBom(pkgPath);
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));

  assert.equal(pkg.name, 'rules-lint');
  assert.equal(pkg.mcpName, 'io.github.augustfu-droid/rules-lint');
  assert.match(pkg.version, /^\d+\.\d+\.\d+$/);
  assert.equal(pkg.type, 'module');
  assert.equal(pkg.license, 'MIT');
  assert.equal(pkg.bin?.['rules-lint'], './bin/rules-lint.mjs');
  assert.ok(fs.existsSync(path.join(ROOT, pkg.bin['rules-lint'])));
  assert.equal(pkg.engines?.node, '>=20.0.0');
  assert.equal(pkg.homepage, 'https://kestreldevtools.site/rules.html');
  assert.equal(pkg.repository?.type, 'git');
  assert.equal(pkg.repository?.url, 'https://github.com/augustfu-droid/rules-lint.git');
  assert.ok(Array.isArray(pkg.files));
  for (const reqEntry of ['bin/', 'src/', 'README.md', 'LICENSE', 'SECURITY.md']) {
    assert.ok(pkg.files.includes(reqEntry), `Missing files[] entry: ${reqEntry}`);
    assert.ok(fs.existsSync(path.join(ROOT, reqEntry)), `Missing path on disk: ${reqEntry}`);
  }
  const releaseYml = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'release.yml'), 'utf8');
  assert.match(releaseYml, /github-release:/);
  assert.match(releaseYml, /src\/cli\.mjs/);
});

test('all JSON and text files are BOM-free UTF-8 and Zero-PII', () => {
  const secretTokenRe = /\b(?:creem_live_|apify_api_|ghp_|github_pat_|npm_)[A-Za-z0-9_-]{6,}/;
  const userPathRe = /(?:[A-Za-z]:\\Users\\|\/Users\/|\/home\/)[A-Za-z0-9_.-]+/;

  for (const file of walkFiles(ROOT)) {
    const ext = path.extname(file).toLowerCase();
    if (['.json', '.mjs', '.js', '.md', '.yml', '.yaml', '.txt'].includes(ext) || path.basename(file) === 'LICENSE') {
      assertNoBom(file);
      const raw = fs.readFileSync(file, 'utf8');
      if (ext === '.json') {
        assert.doesNotThrow(() => JSON.parse(raw), `Invalid JSON: ${path.relative(ROOT, file)}`);
      }
      if (path.basename(file) !== 'package-integrity.test.mjs' && path.basename(file) !== 'rules-lint.test.mjs') {
        assert.equal(secretTokenRe.test(raw), false, `Potential secret token in ${path.relative(ROOT, file)}`);
        assert.equal(userPathRe.test(raw), false, `Potential local user path in ${path.relative(ROOT, file)}`);
      }
    }
  }
});

test('CLI --version, --help and scan --json smoke execution behave deterministically without touching HOME', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const binSrc = fs.readFileSync(BIN_PATH, 'utf8');
  assert.equal(/^\s*import\s+/m.test(binSrc), false, 'bin/rules-lint.mjs must not have static imports before Node version guard');
  assert.match(binSrc, /major\s*<\s*20/);

  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'rules-lint-clean-home-'));
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rules-lint-smoke-'));
  try {
    const cleanEnv = { ...process.env, HOME: tmpHome, USERPROFILE: tmpHome };
    const verRes = spawnSync(process.execPath, [BIN_PATH, '--version'], { encoding: 'utf8', windowsHide: true, env: cleanEnv });
    assert.equal(verRes.status, 0);
    assert.equal(verRes.stdout.trim(), pkg.version);

    const helpRes = spawnSync(process.execPath, [BIN_PATH, '--help'], { encoding: 'utf8', windowsHide: true, env: cleanEnv });
    assert.equal(helpRes.status, 0);
    assert.match(helpRes.stdout, new RegExp(`rules-lint v${pkg.version.replace(/\./g, '\\.')}`));
    assert.match(helpRes.stdout, /npx rules-lint/);

    fs.writeFileSync(path.join(tmpDir, 'CLAUDE.md'), '# Clean\nAlways use pnpm for installs.\n', 'utf8');
    const cleanRes = spawnSync(process.execPath, [BIN_PATH, 'scan', tmpDir, '--json'], { encoding: 'utf8', windowsHide: true, env: cleanEnv });
    assert.equal(cleanRes.status, 0);
    const cleanJson = JSON.parse(cleanRes.stdout);
    assert.equal(cleanJson.fileCount, 1);
    assert.equal(cleanJson.securityFindings.length, 0);
    assert.equal(cleanJson.conflicts.length, 0);
    assert.deepEqual(fs.readdirSync(tmpHome), [], 'Read-only CLI commands must not create files in clean HOME');

    fs.writeFileSync(path.join(tmpDir, '.cursorrules'), 'Use npm for scripts.\u200B\n', 'utf8');
    const dirtyRes = spawnSync(process.execPath, [BIN_PATH, 'scan', tmpDir, '--json'], { encoding: 'utf8', windowsHide: true, env: cleanEnv });
    assert.equal(dirtyRes.status, 1);
    const dirtyJson = JSON.parse(dirtyRes.stdout);
    assert.equal(dirtyJson.fileCount, 2);
    assert.ok(dirtyJson.securityFindings.some((f) => f.code === 'INVISIBLE_UNICODE'));
    assert.ok(dirtyJson.conflicts.some((c) => c.dimension === 'Package Manager'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});
