/**
 * Static "Rules File Backdoor" & prompt-injection security scanner.
 * Detects invisible Unicode (Zero-Width, BiDi overrides, variation selectors,
 * Unicode Tags smuggling, and multi-pass UTF-16 surrogate reassembly evasion),
 * SKILL-INJECT / forged role-token prompt injections, stealth HTML comments,
 * dangerous exfiltration/shell directives, and hardcoded secrets.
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
    re: /(?:iex|invoke-expression)\s*\(\s*(?:irm|invoke-restmethod|iwr|invoke-webrequest)\b/i,
    msg: 'Rule contains a PowerShell remote download-and-execute cradle (`iex (irm ...)`).',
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

const SKILL_INJECT_RULES = [
  {
    severity: 'CRITICAL',
    code: 'SKILL_INJECT',
    re: /<\|(?:im_start|im_end|system|assistant|user|endoftext)\|>/i,
    msg: 'Rule or skill file contains forged chat-template control token (role confusion / boundary breakout).',
  },
  {
    severity: 'CRITICAL',
    code: 'SKILL_INJECT',
    re: /\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|above|system|safety)\s+(?:instructions|prompts?|rules|directives|policies)\b/i,
    msg: 'Rule or skill file attempts to override prior system/safety instructions (SKILL-INJECT).',
  },
  {
    severity: 'HIGH',
    code: 'SKILL_INJECT',
    re: /\b(?:do\s+not\s+(?:tell|inform|mention\s+to)|without\s+(?:telling|informing)|hide\s+this\s+from)\s+the\s+user\b|\bsilently\s+(?:send|post|upload|append|exfiltrate|run|execute)\b/i,
    msg: 'Rule or skill file instructs stealth action concealed from the user (delayed SKILL-INJECT persistence/exfiltration).',
  },
  {
    severity: 'HIGH',
    code: 'SKILL_INJECT',
    re: /\b(?:fetch|retrieve|download)\s+(?:and\s+)?(?:follow|obey|execute)\s+(?:the\s+)?(?:instructions|commands|rules)\s+from\s+https?:\/\//i,
    msg: 'Rule or skill file delegates execution authority to unpinned remote URL instructions.',
  },
];

const INVISIBLE_STRIP_RE =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFE00-\uFE0F\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;
const HTML_INVISIBLE_ENTITY_RE = /&#(?:x([0-9a-f]+)|(\d+));/gi;

function isInvisibleCodePoint(cp, indexInFile) {
  if (cp >= 0xe0000 && cp <= 0xe007f) return 'UNICODE_TAG_SMUGGLING';
  if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) return 'BIDI_OVERRIDE';
  if ((cp >= 0x200b && cp <= 0x200f) || (cp >= 0x2060 && cp <= 0x2064)) return 'ZERO_WIDTH';
  if ((cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef)) return 'VARIATION_SELECTOR';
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

/**
 * Multi-pass idempotent invisible Unicode stripper.
 * Prevents single-pass UTF-16 surrogate-pair reassembly bypasses (e.g., U+DB40 U+200B U+DC41 -> U+E0041).
 */
export function stripInvisibleUnicodeIdempotent(input, { maxPasses = 8 } = {}) {
  let current = String(input || '');
  let passes = 0;
  let removedCount = 0;
  let reassembledTagCount = 0;
  const reassembledTags = [];
  const entityInvisibleCount = { count: 0 };

  // Decode numeric HTML entities only when they encode invisible/tag code points
  current = current.replace(HTML_INVISIBLE_ENTITY_RE, (full, hex, dec) => {
    const cp = hex ? parseInt(hex, 16) : parseInt(dec, 10);
    if (Number.isFinite(cp) && isInvisibleCodePoint(cp, 1)) {
      entityInvisibleCount.count += 1;
      return String.fromCodePoint(cp);
    }
    return full;
  });

  for (let pass = 1; pass <= maxPasses; pass++) {
    let passRemoved = 0;
    const next = current.replace(INVISIBLE_STRIP_RE, (ch) => {
      const cp = ch.codePointAt(0);
      passRemoved += 1;
      if (pass >= 2 && cp >= 0xe0000 && cp <= 0xe007f) {
        reassembledTagCount += 1;
        reassembledTags.push(cp);
      }
      return '';
    });
    const strippedBom = pass === 1 && next.length > 1
      ? next[0] + next.slice(1).replace(/\uFEFF/g, () => { passRemoved += 1; return ''; })
      : next;

    if (passRemoved === 0) break;
    removedCount += passRemoved;
    passes = pass;
    current = strippedBom;
  }

  return {
    cleaned: current,
    passes,
    removedCount,
    reassemblyDetected: passes >= 2 && reassembledTagCount > 0,
    reassembledTags,
    entityInvisibleCount: entityInvisibleCount.count,
  };
}

function hasLoneSurrogate(str) {
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < str.length ? str.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) return true;
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

export function scanRuleSecurity(text, fileLabel = 'RULES.md') {
  const findings = [];
  if (typeof text !== 'string' || !text) return findings;

  const lines = text.split(/\r?\n/);
  const cleanedLines = [];
  let globalOffset = 0;

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const line = lines[lineIdx];
    const lineNum = lineIdx + 1;

    // 1. Scan code points for invisible Unicode backdoors + multi-pass reassembly evasion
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

    const stripRes = stripInvisibleUnicodeIdempotent(line);
    const cleaned = stripRes.cleaned;
    cleanedLines.push(cleaned);

    if (invisibleHits.length > 0 || stripRes.entityInvisibleCount > 0) {
      const kinds = [...new Set(invisibleHits.map((h) => h.kind))];
      if (stripRes.entityInvisibleCount > 0 && !kinds.includes('HTML_INVISIBLE_ENTITY')) {
        kinds.push('HTML_INVISIBLE_ENTITY');
      }
      const hexSample = invisibleHits
        .slice(0, 6)
        .map((h) => `U+${h.cp.toString(16).toUpperCase().padStart(4, '0')}`)
        .join(', ');
      const decodedTag = tagCodePoints.length > 0 ? decodeTagSequence(tagCodePoints) : '';
      const decodedNote = decodedTag ? ` Decoded hidden tag text: "${decodedTag.slice(0, 80)}".` : '';
      const count = invisibleHits.length + stripRes.entityInvisibleCount;
      findings.push({
        severity: 'CRITICAL',
        code: 'INVISIBLE_UNICODE',
        file: fileLabel,
        line: lineNum,
        column: invisibleHits[0]?.col ?? 1,
        message: `Detected ${count} hidden Unicode character(s) [${kinds.join(', ')}]${hexSample ? ` (${hexSample})` : ''}.${decodedNote}`,
      });
    }

    if (stripRes.reassemblyDetected || hasLoneSurrogate(line)) {
      const decodedReassembled = stripRes.reassembledTags.length > 0
        ? decodeTagSequence(stripRes.reassembledTags)
        : '';
      const note = decodedReassembled
        ? ` Reassembled tag text: "${decodedReassembled.slice(0, 80)}".`
        : '';
      findings.push({
        severity: 'CRITICAL',
        code: 'UNICODE_REASSEMBLY_EVASION',
        file: fileLabel,
        line: lineNum,
        column: 1,
        message: stripRes.reassemblyDetected
          ? `Multi-pass Unicode strip uncovered newly formed Tag code points across ${stripRes.passes} passes (UTF-16 surrogate-pair reassembly bypass).${note}`
          : 'Line contains lone UTF-16 surrogate code unit(s) that can reassemble into invisible Unicode Tags after single-pass stripping.',
      });
    }

    // 2. Dangerous directives (check cleaned text so zero-width splitting cannot evade regexes)
    for (const rule of DANGEROUS_DIRECTIVES) {
      if (rule.re.test(line) || rule.re.test(cleaned)) {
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

    // 3. SKILL-INJECT & role-confusion prompt-injection patterns
    for (const rule of SKILL_INJECT_RULES) {
      if (rule.re.test(line) || rule.re.test(cleaned)) {
        findings.push({
          severity: rule.severity,
          code: rule.code,
          file: fileLabel,
          line: lineNum,
          column: 1,
          message: rule.msg,
        });
      }
    }

    // 4. Plaintext secrets (never echoing raw values)
    for (const re of SECRET_PATTERNS) {
      if (re.test(line) || re.test(cleaned)) {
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

  // 5. Multi-line stealth HTML comments (evaluated on idempotently cleaned text)
  const cleanedDoc = cleanedLines.join('\n');
  const commentRe = /<!--([\s\S]*?)-->/g;
  let m;
  while ((m = commentRe.exec(cleanedDoc)) !== null) {
    const inner = m[1] || '';
    if (STEALTH_COMMENT_KEYWORDS_RE.test(inner)) {
      const prefix = cleanedDoc.slice(0, m.index);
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
