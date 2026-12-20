# rules-lint — AI Rule File Backdoor, Conflict & Token Bloat Auditor

[![npm version](https://img.shields.io/npm/v/rules-lint?color=14B8A6&style=flat-square)](https://www.npmjs.com/package/rules-lint)
[![Dependencies](https://img.shields.io/badge/dependencies-0-22C55E?style=flat-square)](./package.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-F59E0B?style=flat-square)](./LICENSE)
[![rules-lint MCP server](https://glama.ai/mcp/servers/augustfu-droid/rules-lint/badges/score.svg)](https://glama.ai/mcp/servers/augustfu-droid/rules-lint)

> **Audit `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.windsurfrules`, and `copilot-instructions.md` before your AI agent blindly obeys them.**  
> Zero runtime dependencies · 100% offline · Free Browser App ([kestreldevtools.site/rules.html](https://kestreldevtools.site/rules.html)) · Open VSX Extension · Built-in Stdio MCP Server

## Why `rules-lint`?

1. **Catch Hidden "Rules File Backdoors"**: Detects invisible Zero-Width Unicode (`U+200B`), BiDi Trojan Source overrides (`U+202E`), and **Unicode Tags block smuggling (`U+E0000–U+E007F`)** — decoding concealed ASCII payloads safely.
2. **Flag Stealth HTML Injections & Dangerous Directives**: Catches hidden `<!-- ... -->` prompt injections, `curl | sh` instructions, `.env` / `~/.ssh` exfiltration directives, and hardcoded secrets (zero raw secret echo).
3. **Measure Exact UTF-8 Bytes & Offline Estimated Token Bloat**: Counts exact bytes and estimates tokens offline (`bytes / 3.7`, zero API keys) with 20-turn cost overhead estimates.
4. **Catch Cross-Tool Contradictions**: Spots drift when `CLAUDE.md` mandates `pnpm` while `.cursorrules` mandates `npm` (or ESM vs CommonJS, vitest vs jest, uv vs pip).

## Quick Start

```bash
# Audit all AI rule files in the current repository
npx rules-lint

# Output JSON for CI gates (exits 1 on CRITICAL backdoors; add --strict to fail on HIGH too)
npx rules-lint scan --json --strict

# Generate a strict-CSP visual HTML report
npx rules-lint scan --html ./rules-lint-report.html

# Run as a zero-dependency stdio MCP server
npx rules-lint mcp
```

## Free Browser App & IDE Extension

- **Browser App (Zero Install)**: https://kestreldevtools.site/rules.html
- **Cursor / Windsurf / Antigravity / VS Code Extension (Open VSX)**: https://open-vsx.org/extension/kestrel-devtools/rules-lint-vscode

## License

MIT — [Kestrel DevTools](https://kestreldevtools.site/)
