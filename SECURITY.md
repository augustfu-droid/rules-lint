# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.x     | Yes       |

## Security Design

- **Zero runtime dependencies**: Built exclusively on Node.js >= 20 built-in modules.
- **100% offline & local**: Makes zero outbound network requests.
- **Zero-PII redaction**: Never echoes raw API keys, tokens, or local user home paths in CLI, JSON, MCP, or HTML outputs.
- **Strict-CSP HTML reports**: Generated HTML reports enforce `default-src 'none'; style-src 'unsafe-inline'` and escape all untrusted content.

## Reporting a Vulnerability

Please open a private security advisory on GitHub (`https://github.com/augustfu-droid/rules-lint/security/advisories/new`).
