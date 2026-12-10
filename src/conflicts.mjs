/**
 * Detects concrete cross-file contradictions across AI rule files
 * (e.g., CLAUDE.md mandates pnpm while .cursorrules mandates npm).
 */

const DIMENSIONS = [
  {
    id: 'packageManager',
    label: 'Package Manager',
    values: [
      { value: 'pnpm', re: /\b(?:use|prefer|always\s+use|run)\s+`?pnpm\b/i },
      { value: 'yarn', re: /\b(?:use|prefer|always\s+use|run)\s+`?yarn\b/i },
      { value: 'bun', re: /\b(?:use|prefer|always\s+use|run)\s+`?bun\b/i },
      { value: 'npm', re: /\b(?:use|prefer|always\s+use|run)\s+`?npm\b/i },
    ],
  },
  {
    id: 'moduleSystem',
    label: 'Module System',
    values: [
      { value: 'ESM', re: /\b(?:use|prefer|always\s+use)\s+(?:es\s*modules|esm)\b/i },
      { value: 'CommonJS', re: /\b(?:use|prefer|always\s+use)\s+(?:commonjs|cjs)\b/i },
    ],
  },
  {
    id: 'language',
    label: 'JS / TypeScript Preference',
    values: [
      { value: 'TypeScript', re: /\b(?:always\s+use|prefer|write\s+all\s+code\s+in)\s+typescript\b/i },
      { value: 'JavaScript-only', re: /\b(?:no\s+typescript|do\s+not\s+use\s+typescript|plain\s+javascript\s+only)\b/i },
    ],
  },
  {
    id: 'testRunner',
    label: 'Test Runner',
    values: [
      { value: 'vitest', re: /\b(?:use|prefer|run)\s+`?vitest\b/i },
      { value: 'jest', re: /\b(?:use|prefer|run)\s+`?jest\b/i },
      { value: 'node:test', re: /\b(?:use|prefer|run)\s+`?(?:node\s+--test|node:test)\b/i },
      { value: 'pytest', re: /\b(?:use|prefer|run)\s+`?pytest\b/i },
    ],
  },
  {
    id: 'pythonTool',
    label: 'Python Package Manager',
    values: [
      { value: 'uv', re: /\b(?:use|prefer|always\s+use)\s+`?uv\b/i },
      { value: 'poetry', re: /\b(?:use|prefer|always\s+use)\s+`?poetry\b/i },
      { value: 'pip', re: /\b(?:use|prefer|always\s+use)\s+`?pip\b/i },
    ],
  },
  {
    id: 'semicolons',
    label: 'Semicolon Style',
    values: [
      { value: 'semicolons', re: /\b(?:always\s+use|require)\s+semicolons\b/i },
      { value: 'no-semicolons', re: /\b(?:no\s+semicolons|omit\s+semicolons|never\s+use\s+semicolons)\b/i },
    ],
  },
];

export function detectRuleConflicts(files) {
  const conflicts = [];
  if (!Array.isArray(files) || files.length < 2) return conflicts;

  for (const dim of DIMENSIONS) {
    const declarations = [];
    for (const file of files) {
      const lines = (file.content || '').split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        // Skip negation lines for positive value match (e.g. "never use npm")
        for (const v of dim.values) {
          if (v.re.test(line) && !new RegExp(`(?:never|do\\s+not|don't|avoid)\\s+use\\s+\`?${v.value}\\b`, 'i').test(line)) {
            declarations.push({
              file: file.path,
              line: i + 1,
              value: v.value,
            });
            break;
          }
        }
      }
    }

    const byValue = new Map();
    for (const d of declarations) {
      if (!byValue.has(d.value)) byValue.set(d.value, d);
    }

    if (byValue.size >= 2) {
      const items = [...byValue.values()];
      const distinctFiles = new Set(items.map((x) => x.file));
      if (distinctFiles.size >= 2) {
        conflicts.push({
          severity: 'MEDIUM',
          code: 'RULE_CONFLICT',
          dimension: dim.label,
          claims: items,
          message: `${dim.label} conflict: ${items.map((x) => `${x.file}:${x.line} specifies "${x.value}"`).join(' vs ')}`,
        });
      }
    }
  }

  return conflicts;
}
