/**
 * Discovers AI coding rule / instruction files inside a repository root.
 */
import fs from 'node:fs';
import path from 'node:path';

const SINGLE_CANDIDATES = [
  'CLAUDE.md',
  '.claude/CLAUDE.md',
  'CLAUDE.local.md',
  'AGENTS.md',
  'GEMINI.md',
  'CODEX.md',
  'SKILL.md',
  '.cursorrules',
  '.windsurfrules',
  '.github/copilot-instructions.md',
  '.clinerules',
  '.roorules',
];

const DIR_GLOB_CANDIDATES = [
  { dir: '.cursor/rules', exts: ['.mdc', '.md'] },
  { dir: '.windsurf/rules', exts: ['.md', '.mdc'] },
  { dir: '.github/instructions', exts: ['.md'] },
];

const SKILL_ROOT_CANDIDATES = ['skills', '.claude/skills', '.agents/skills'];

export function isAiRuleFileName(filePath) {
  if (!filePath || typeof filePath !== 'string') return false;
  const norm = filePath.replace(/\\/g, '/').toLowerCase();
  const base = path.posix.basename(norm);
  if (
    base === 'claude.md' ||
    base === 'claude.local.md' ||
    base === 'agents.md' ||
    base === 'gemini.md' ||
    base === 'codex.md' ||
    base === 'skill.md' ||
    base === '.cursorrules' ||
    base === '.windsurfrules' ||
    base === 'copilot-instructions.md' ||
    base === '.clinerules' ||
    base === '.roorules'
  ) {
    return true;
  }
  if (norm.includes('/.cursor/rules/') && (base.endsWith('.mdc') || base.endsWith('.md'))) return true;
  if (norm.includes('/.windsurf/rules/') && (base.endsWith('.md') || base.endsWith('.mdc'))) return true;
  if (norm.includes('/.github/instructions/') && base.endsWith('.instructions.md')) return true;
  return false;
}

export function discoverRuleFiles(rootDir) {
  const resolvedRoot = path.resolve(rootDir || '.');
  const found = [];
  const seen = new Set();

  const pushFile = (absPath) => {
    const norm = path.resolve(absPath);
    if (seen.has(norm) || !fs.existsSync(norm)) return;
    let stat;
    try {
      stat = fs.statSync(norm);
    } catch {
      return;
    }
    if (!stat.isFile()) return;
    seen.add(norm);
    const rel = path.relative(resolvedRoot, norm).replace(/\\/g, '/');
    const content = fs.readFileSync(norm, 'utf8');
    found.push({
      path: rel,
      bytes: Buffer.byteLength(content, 'utf8'),
      content,
    });
  };

  for (const rel of SINGLE_CANDIDATES) {
    pushFile(path.join(resolvedRoot, rel));
  }

  for (const spec of DIR_GLOB_CANDIDATES) {
    const absDir = path.join(resolvedRoot, spec.dir);
    if (!fs.existsSync(absDir)) continue;
    let entries = [];
    try {
      entries = fs.readdirSync(absDir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      if (!ent.isFile()) continue;
      const lower = ent.name.toLowerCase();
      if (spec.exts.some((ext) => lower.endsWith(ext))) {
        pushFile(path.join(absDir, ent.name));
      }
    }
  }

  // Discover dynamic agent skills (SKILL.md) one level under skill directories
  for (const skillRoot of SKILL_ROOT_CANDIDATES) {
    const absRoot = path.join(resolvedRoot, skillRoot);
    if (!fs.existsSync(absRoot)) continue;
    let entries = [];
    try {
      entries = fs.readdirSync(absRoot, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      if (ent.isDirectory()) {
        pushFile(path.join(absRoot, ent.name, 'SKILL.md'));
      }
    }
  }

  return found;
}
