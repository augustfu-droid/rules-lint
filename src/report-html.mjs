/**
 * Strict-CSP standalone HTML report generator for rules-lint.
 */

function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function renderHtmlReport(report) {
  const filesRows = report.bloat.perFile
    .map(
      (f) => `<tr>
        <td><code>${esc(f.path)}</code></td>
        <td>${f.bytes.toLocaleString()} B</td>
        <td>~${f.estimatedTokens.toLocaleString()} tok</td>
        <td><span class="b b-${esc(f.grade.toLowerCase())}">${esc(f.grade)}</span></td>
      </tr>`
    )
    .join('');

  const secItems = report.securityFindings.length
    ? report.securityFindings
        .map(
          (f) => `<li><span class="b b-${f.severity === 'CRITICAL' ? 'red' : 'yellow'}">${esc(f.severity)}</span> <code>${esc(f.file)}:${f.line}</code> [${esc(f.code)}] — ${esc(f.message)}</li>`
        )
        .join('')
    : '<li class="ok">No hidden Unicode backdoors, stealth HTML injections, or plaintext secrets detected.</li>';

  const conflictItems = report.conflicts.length
    ? report.conflicts
        .map((c) => `<li><span class="b b-yellow">CONFLICT</span> ${esc(c.message)}</li>`)
        .join('')
    : '<li class="ok">No cross-file rule contradictions detected.</li>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>rules-lint Audit Report</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; max-width: 960px; margin: 0 auto; padding: 28px 20px; line-height: 1.55; }
  h1 { margin: 0 0 6px; font-size: 24px; }
  .sub { color: #94a3b8; margin: 0 0 20px; font-size: 14px; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 24px; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px; }
  .card .k { font-size: 12px; color: #94a3b8; text-transform: uppercase; }
  .card .v { font-size: 24px; font-weight: 700; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; margin-bottom: 22px; background: #1e293b; border-radius: 10px; overflow: hidden; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #334155; font-size: 14px; }
  .b { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }
  .b-green { background: rgba(16,185,129,0.2); color: #34d399; }
  .b-yellow { background: rgba(245,158,11,0.2); color: #fbbf24; }
  .b-red { background: rgba(239,68,68,0.2); color: #f87171; }
  ul { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 16px 24px; }
  li { margin-bottom: 8px; }
  .ok { color: #34d399; list-style: none; }
</style>
</head>
<body>
  <h1>rules-lint — AI Rule Security &amp; Bloat Report</h1>
  <p class="sub">100% offline · Exact UTF-8 bytes &amp; offline estimated tokens (bytes / 3.7) · Zero-PII</p>
  <div class="cards">
    <div class="card"><div class="k">Rule Files</div><div class="v">${report.fileCount}</div></div>
    <div class="card"><div class="k">Estimated Tokens</div><div class="v">~${report.bloat.totalEstimatedTokens.toLocaleString()}</div></div>
    <div class="card"><div class="k">Security Alerts</div><div class="v">${report.securityFindings.length}</div></div>
    <div class="card"><div class="k">Rule Conflicts</div><div class="v">${report.conflicts.length}</div></div>
  </div>
  <h2>Rule Files &amp; Context Bloat</h2>
  <table><thead><tr><th>File</th><th>UTF-8 Bytes</th><th>Est. Tokens</th><th>Grade</th></tr></thead><tbody>${filesRows}</tbody></table>
  <h2>Security &amp; Backdoor Findings</h2>
  <ul>${secItems}</ul>
  <h2>Cross-Tool Contradictions</h2>
  <ul>${conflictItems}</ul>
</body>
</html>`;
}
