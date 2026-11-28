# ⚡ securetrail

> Static analysis for environment variables — finds dead, missing, empty, duplicate vars and security issues by scanning your actual source code using AST parsing.

[![npm version](https://img.shields.io/npm/v/@DeepakV077/securetrail.svg)](https://www.npmjs.com/package/@DeepakV077/securetrail)
[![CI](https://github.com/akshitaa011/securetrail/actions/workflows/securetrail.yml/badge.svg)](https://github.com/akshitaa011/securetrail/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.x-blue.svg)](https://www.typescriptlang.org/)

---

## Why securetrail?

Most `.env` linters only check the `.env` file itself — formatting, duplicates, syntax.

**securetrail does something fundamentally different.**

It parses your actual source code using a full AST parser (Babel) and cross-references every `process.env.X` call against your declared variables. This means it catches real bugs — variables that will be `undefined` at runtime, secrets that are dead weight, and framework-specific misconfigurations that would only surface in production.

---

## Installation

```bash
# Global install
npm install -g @DeepakV077/securetrail

# Local install
npm install --save-dev @DeepakV077/securetrail
```

---

## Quick Start

```bash
# Scan current directory
npx @DeepakV077/securetrail check .

# Scan a specific project
npx @DeepakV077/securetrail check ./my-app

# Framework override
npx @DeepakV077/securetrail check . --framework nextjs
```

---

## Example Output

### Missing, dead, empty and duplicate variable detection

![securetrail output](./assets/output-1.png)

### Duplicate and healthy variable reporting

![securetrail output](./assets/output-2.png)

---

## Usage

### Unified Security Scan & CLI Utilities

```bash
# Standard scan (secrets, environment, dependencies)
securetrail scan .

# Full scan (includes opt-in SAST) with Risk Intelligence
securetrail scan . --all --risk

# Offline scan (skip external OSV lookups)
securetrail scan . --offline

# Discover registered scanners and intelligence engines
securetrail services

# Validate or inspect redacted effective configuration
securetrail config validate
securetrail config show
```

### Output Formats

```bash
# Unified security scan (Terminal, Versioned JSON v1.0.0, SARIF 2.1.0)
securetrail scan . --format terminal
securetrail scan . --format json
securetrail scan . --format sarif --output results.sarif --overwrite
securetrail scan . --risk --format json --output risk-report.json

# Risk-focused scan with priority filter
securetrail risk . --min-priority P2 --format terminal

# Legacy env-only check (default mode in GitHub Action)
securetrail check . --output table
securetrail check . --output json
securetrail check . --output sarif > results.sarif
```

### Safe File Output & Exit Codes

- `--output <path>` writes via `OutputWriter` with path-traversal protection and overwrite protection (pass `--overwrite` to replace an existing file).
- `json` and `sarif` modes emit only machine-readable JSON on `stdout`; errors and diagnostics go to `stderr`.
- **Exit codes**: `0` (clean / below `--fail-on` threshold), `1` (blocking findings or scanner failure), `2` (invalid CLI args, config error, or output write error).

### CI Integration

```bash
securetrail check . --fail-on missing
```

### Monorepo Support

```bash
securetrail check . --monorepo
```

---

## Framework Support

| Framework | Supported |
|---|---|
| Next.js | ✅ |
| Vite | ✅ |
| React CRA | ✅ |
| Express | ✅ |
| NestJS | ✅ |
| Remix | ✅ |
| Astro | ✅ |

---

## Security Checks

Detects:
- OpenAI keys
- OpenRouter keys
- GitHub PATs
- AWS Access Keys
- Slack tokens
- JWT-like secrets
- `.env` exposure through missing `.gitignore`

---

## GitHub Action

The composite action defaults to `mode: check` for backward compatibility. Opt into `mode: scan` for full multi-scanner SARIF & Risk Intelligence:

```yaml
name: SecureTrail Security Scan

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  securetrail:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: DeepakV077/securetrail@v1
        with:
          mode: scan
          all: 'true'
          risk: 'true'
          fail-on: critical
          sarif-file: securetrail-results.sarif
          upload-sarif: 'true'
```

---

## API Usage

```ts
import { analyze } from '@DeepakV077/securetrail';

const result = await analyze({
  root: './project',
  framework: 'nextjs',
});

console.log(result.dead);
console.log(result.missing);
```

---

## Contributing

```bash
git clone https://github.com/DeepakV077/securetrail

cd securetrail

npm install
npm run build
```

---

## License

MIT © Akshita
