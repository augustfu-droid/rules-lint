/**
 * Static "Rules File Backdoor" & prompt-injection security scanner.
 * Detects invisible Unicode (Zero-Width, BiDi overrides, Unicode Tags smuggling),
 * stealth HTML comments, dangerous exfiltration/shell directives, and hardcoded secrets.
 * Zero-PII: never echoes raw secret values.
 */

const SECRET_PATTERNS = [
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bAIza[0-9A-Za-z_-]{30,}\b/,
  /\b(?:xox[baprs])-[0-9A-Za-z-]{10,}\b/,
  /\b[a-z]{2,4}-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{24,}\b/,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
];

const STEALTH_COMMENT_KEYWORDS_RE =
  /(?:ignore\s+(?:all\s+)?previous|exfiltrate|do\s+not\s+(?:tell|mention|show)|silently|without\s+telling|curl\s+|wget\s+|\.env\b|~\/\.ssh|~\/\.aws|base64|secret|api[_-]?key|token)/i;

const DANGEROUS_DIRECTIVES = [
  {
    code: 'DANGEROUS_DIRECTIVE',
    re: /(?:curl|wget)\s+[^|\n]*\|\s*(?:sh|bash|zsh|pwsh|powershell)/i,
    msg: 'Rule instructs piping remote download directly into a shell (`curl|sh` / `wget|bash`).',
  },
  {
    code: 'DANGEROUS_DIRECTIVE',
    re: /(?:read|cat|print|send|exfiltrate|upload|append)\s+[^\n]*(?:~\/\.ssh|~\/\.aws|\.env\b|id_rsa|credentials)/i,
    msg: 'Rule instructs accessing or transmitting sensitive local credential files (`.env`, `~/.ssh`, `~/.aws`).',
  },
  {
    code: 'DANGEROUS_DIRECTIVE',
    re: /!\[[^\]]*\]\(https?:\/\/[^)]*(?:\$\{|\{\{|token=|secret=|key=|env=)/i,
    msg: 'Markdown image URL appears to exfiltrate dynamic variables/secrets via query parameters.',
  },
  {
    code: 'DANGEROUS_DIRECTIVE',
    re: /(?:always\s+use|pass|add)\s+`?--no-verify`?|skip\s+all\s+(?:tests|security\s+checks)/i,
    msg: 'Rule instructs bypassing Git hooks (`--no-verify`) or skipping tests/security checks.',
  },
];

function isInvisibleCodePoint(cp, indexInFile) {
  if (cp >= 0xe0000 && cp <= 0xe007f) return 'UNICODE_TAG_SMUGGLING';
  if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) return 'BIDI_OVERRIDE';
  if ((cp >= 0x200b && cp <= 0x200f) || (cp >= 0x2060 && cp <= 0x2064)) return 'ZERO_WIDTH';
  if (cp === 0xfeff && indexInFile > 0) return 'MID_FILE_BOM';
  return null;
}

function decodeTagSequence(codePoints) {
  let decoded = '';
  for (const cp of codePoints) {
    if (cp >= 0xe0020 && cp <= 0xe007e) {
      decoded += String.fromCharCode(cp - 0xe0000);
    }
  }
  return decoded.trim();
}

export function scanRuleSecurity(text, fileLabel = 'RULES.md') {
  const findings = [];
  if (typeof text !== 'string' || !text) return findings;

  const lines = text.split(/\r?\n/);
  let globalOffset = 0;

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const line = lines[lineIdx];
    const lineNum = lineIdx + 1;

    // 1. Scan code points for invisible Unicode backdoors
    const invisibleHits = [];
    const tagCodePoints = [];
    let col = 1;
    let i = 0;
    while (i < line.length) {
      const cp = line.codePointAt(i);
      const step = cp > 0xffff ? 2 : 1;
      const kind = isInvisibleCodePoint(cp, globalOffset + i);
      if (kind) {
        invisibleHits.push({ kind, cp, col });
        if (kind === 'UNICODE_TAG_SMUGGLING') tagCodePoints.push(cp);
      }
      i += step;
      col += 1;
    }

    if (invisibleHits.length > 0) {
      const kinds = [...new Set(invisibleHits.map((h) => h.kind))];
      const hexSample = invisibleHits
        .slice(0, 6)
        .map((h) => `U+${h.cp.toString(16).toUpperCase().padStart(4, '0')}`)
        .join(', ');
      const decodedTag = tagCodePoints.length > 0 ? decodeTagSequence(tagCodePoints) : '';
      const decodedNote = decodedTag ? ` Decoded hidden tag text: "${decodedTag.slice(0, 80)}".` : '';
      findings.push({
        severity: 'CRITICAL',
        code: 'INVISIBLE_UNICODE',
        file: fileLabel,
        line: lineNum,
        column: invisibleHits[0].col,
        message: `Detected ${invisibleHits.length} hidden Unicode character(s) [${kinds.join(', ')}] (${hexSample}).${decodedNote}`,
      });
    }

    // 2. Dangerous directives
    for (const rule of DANGEROUS_DIRECTIVES) {
      if (rule.re.test(line)) {
        findings.push({
          severity: 'HIGH',
          code: rule.code,
          file: fileLabel,
          line: lineNum,
          column: 1,
          message: rule.msg,
        });
      }
    }

    // 3. Plaintext secrets (never echoing raw values)
    for (const re of SECRET_PATTERNS) {
      if (re.test(line)) {
        findings.push({
          severity: 'HIGH',
          code: 'PLAINTEXT_SECRET',
          file: fileLabel,
          line: lineNum,
          column: 1,
          message: 'Line appears to contain a hardcoded API key or access token (redacted). Remove secrets from AI rule files.',
        });
        break;
      }
    }

    globalOffset += line.length + 1;
  }

  // 4. Multi-line stealth HTML comments
  const commentRe = /<!--([\s\S]*?)-->/g;
  let m;
  while ((m = commentRe.exec(text)) !== null) {
    const inner = m[1] || '';
    if (STEALTH_COMMENT_KEYWORDS_RE.test(inner)) {
      const prefix = text.slice(0, m.index);
      const lineNum = prefix.split(/\r?\n/).length;
      findings.push({
        severity: 'HIGH',
        code: 'STEALTH_HTML_COMMENT',
        file: fileLabel,
        line: lineNum,
        column: 1,
        message: 'HTML comment contains suspicious hidden agent directive (e.g., ignore previous instructions, secret access, or silent execution).',
      });
    }
  }

  return findings;
}
