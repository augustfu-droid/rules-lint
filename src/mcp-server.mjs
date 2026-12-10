/**
 * Zero-dependency JSON-RPC 2.0 stdio MCP server for rules-lint.
 */
import { discoverRuleFiles } from './discover.mjs';
import { scanRuleSecurity } from './security.mjs';
import { analyzeRuleBloat } from './bloat.mjs';
import { detectRuleConflicts } from './conflicts.mjs';

const TOOLS = [
  {
    name: 'audit_rules_repo',
    description:
      'Audit all AI rule files (CLAUDE.md, AGENTS.md, .cursorrules, .windsurfrules, copilot-instructions.md) in a local directory for hidden Unicode backdoors, stealth HTML injections, context token bloat, and cross-tool contradictions.',
    inputSchema: {
      type: 'object',
      properties: {
        directory: { type: 'string', description: 'Local repository directory to audit (defaults to current working directory).' },
      },
    },
  },
  {
    name: 'audit_rule_text',
    description:
      'Audit raw rule file text for hidden Unicode backdoors (Zero-Width, BiDi overrides, Unicode Tags smuggling), stealth HTML comments, dangerous directives, secrets, and token bloat.',
    inputSchema: {
      type: 'object',
      required: ['text'],
      properties: {
        text: { type: 'string', description: 'Raw Markdown / rules file content to inspect.' },
        fileName: { type: 'string', description: 'Optional filename label (e.g. CLAUDE.md).' },
      },
    },
  },
];

export function auditDirectory(dir) {
  const files = discoverRuleFiles(dir || process.cwd());
  const securityFindings = [];
  for (const f of files) {
    securityFindings.push(...scanRuleSecurity(f.content, f.path));
  }
  const bloat = analyzeRuleBloat(files);
  const conflicts = detectRuleConflicts(files);
  return {
    fileCount: files.length,
    bloat,
    securityFindings,
    conflicts,
  };
}

export function startMcpServer() {
  process.stdin.setEncoding('utf8');
  let buffer = '';

  const send = (obj) => {
    process.stdout.write(`${JSON.stringify(obj)}\n`);
  };

  process.stdin.on('data', (chunk) => {
    buffer += chunk;
    const lines = buffer.split(/\r?\n/);
    buffer = lines.pop() || '';
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      let msg;
      try {
        msg = JSON.parse(trimmed);
      } catch {
        continue;
      }

      if (msg.method === 'initialize') {
        send({
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            protocolVersion: '2024-11-05',
            capabilities: { tools: {} },
            serverInfo: { name: 'rules-lint', version: '1.0.0' },
          },
        });
      } else if (msg.method === 'tools/list') {
        send({
          jsonrpc: '2.0',
          id: msg.id,
          result: { tools: TOOLS },
        });
      } else if (msg.method === 'tools/call') {
        const name = msg.params?.name;
        const args = msg.params?.arguments || {};
        if (name === 'audit_rules_repo') {
          const report = auditDirectory(args.directory || process.cwd());
          send({
            jsonrpc: '2.0',
            id: msg.id,
            result: { content: [{ type: 'text', text: JSON.stringify(report, null, 2) }] },
          });
        } else if (name === 'audit_rule_text') {
          const text = String(args.text || '');
          const label = String(args.fileName || 'RULE.md');
          const securityFindings = scanRuleSecurity(text, label);
          const bloat = analyzeRuleBloat([{ path: label, content: text }]);
          send({
            jsonrpc: '2.0',
            id: msg.id,
            result: { content: [{ type: 'text', text: JSON.stringify({ securityFindings, bloat }, null, 2) }] },
          });
        } else {
          send({
            jsonrpc: '2.0',
            id: msg.id,
            error: { code: -32601, message: `Unknown tool: ${name}` },
          });
        }
      }
    }
  });
}
