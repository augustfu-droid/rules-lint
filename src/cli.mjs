import fs from 'node:fs';
import path from 'node:path';
import { auditDirectory, startMcpServer } from './mcp-server.mjs';
import { renderHtmlReport } from './report-html.mjs';

const VERSION = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
const args = process.argv.slice(2);
const cmd = args[0];

if (cmd === 'mcp') {
  startMcpServer();
} else if (cmd === '--version' || cmd === '-v') {
  console.log(VERSION);
  process.exit(0);
} else if (cmd === '--help' || cmd === '-h') {
  console.log(`rules-lint v${VERSION} — AI Rule File Security, Bloat & Conflict Auditor

Usage:
  npx rules-lint [scan] [dir] [--json] [--html report.html] [--strict]
  npx rules-lint mcp

Checks CLAUDE.md, AGENTS.md, .cursorrules, .cursor/rules/*.mdc, .windsurfrules,
and .github/copilot-instructions.md for hidden Unicode backdoors, stealth HTML
comments, dangerous directives, context token bloat, and cross-tool conflicts.`);
  process.exit(0);
} else {
  const rest = cmd === 'scan' ? args.slice(1) : args;
  let targetDir = '.';
  let jsonOut = false;
  let htmlPath = null;
  let strict = false;

  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (a === '--json') jsonOut = true;
    else if (a === '--strict') strict = true;
    else if (a === '--html' && rest[i + 1]) {
      htmlPath = rest[++i];
    } else if (!a.startsWith('-')) {
      targetDir = a;
    }
  }

  const report = auditDirectory(path.resolve(targetDir));

  if (htmlPath) {
    fs.writeFileSync(path.resolve(htmlPath), renderHtmlReport(report), 'utf8');
  }

  if (jsonOut) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    console.log(`\nrules-lint v${VERSION} — Audited ${report.fileCount} AI rule file(s)`);
    console.log(
      `Total size: ${report.bloat.totalBytes.toLocaleString()} B (~${report.bloat.totalEstimatedTokens.toLocaleString()} est. tokens, ${report.bloat.pctOf200k}% of 200K window, grade: ${report.bloat.overallGrade})`
    );
    for (const f of report.bloat.perFile) {
      console.log(`  - ${f.path}: ${f.bytes.toLocaleString()} B (~${f.estimatedTokens.toLocaleString()} est. tok) [${f.grade}]`);
    }
    if (report.securityFindings.length > 0) {
      console.log(`\nSecurity Findings (${report.securityFindings.length}):`);
      for (const s of report.securityFindings) {
        console.log(`  [${s.severity}] ${s.file}:${s.line} (${s.code}) — ${s.message}`);
      }
    } else {
      console.log('\nSecurity Findings: 0 (Clean)');
    }
    if (report.conflicts.length > 0) {
      console.log(`\nCross-Tool Conflicts (${report.conflicts.length}):`);
      for (const c of report.conflicts) {
        console.log(`  [CONFLICT] ${c.message}`);
      }
    }
  }

  const hasCritical = report.securityFindings.some((f) => f.severity === 'CRITICAL');
  const hasHigh = report.securityFindings.some((f) => f.severity === 'HIGH');
  if (hasCritical || (strict && hasHigh)) {
    process.exit(1);
  }
}
