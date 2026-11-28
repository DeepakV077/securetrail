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

### Output Formats

```bash
securetrail check . --output table
securetrail check . --output json
securetrail check . --output sarif > results.sarif
```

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

```yaml
name: Check Environment Variables

on: [pull_request]

jobs:
  securetrail:
    runs-on: ubuntu-latest

    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-node@v4
        with:
          node-version: '22'

      - run: npx @DeepakV077/securetrail check . --fail-on missing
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
git clone https://github.com/akshitaa011/securetrail

cd securetrail

npm install
npm run build
```

---

## License

MIT © Akshita
