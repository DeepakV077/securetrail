# SecureTrail

> Developer-first security scanning platform — unified secret detection, environment security, dependency vulnerability scanning, SAST, risk intelligence, and SARIF 2.1.0 reporting.

[![CI & Self-Scan](https://github.com/DeepakV077/securetrail/actions/workflows/securetrail.yml/badge.svg)](https://github.com/DeepakV077/securetrail/actions/workflows/securetrail.yml)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.x-blue.svg)](https://www.typescriptlang.org/)
[![License Metadata: MIT](https://img.shields.io/badge/License%20(package.json)-MIT-yellow.svg)](#license)

**Repository:** [https://github.com/DeepakV077/securetrail](https://github.com/DeepakV077/securetrail)

SecureTrail is an AST-driven, multi-scanner static security platform for JavaScript and TypeScript repositories. It combines credential scanning, environment variable and framework analysis, lockfile vulnerability auditing, taint-aware SAST, and opt-in risk prioritization into a single CLI and GitHub Action with native SARIF 2.1.0 output for GitHub Code Scanning.

---

## Table of Contents

- [What Is SecureTrail?](#what-is-securetrail)
- [Key Features](#key-features)
- [How SecureTrail Works](#how-securetrail-works)
- [Architecture](#architecture)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [CLI Reference](#cli-reference)
- [Security Scanners](#security-scanners)
- [Risk Intelligence](#risk-intelligence)
- [Reporting](#reporting)
- [GitHub Actions Integration](#github-actions-integration)
- [Configuration](#configuration)
- [Development Setup](#development-setup)
- [Project Structure](#project-structure)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [Security Policy](#security-policy)
- [License](#license)
- [Acknowledgements and Community](#acknowledgements-and-community)

---

## What Is SecureTrail?

### What problem does it solve?
Modern JavaScript and TypeScript projects routinely face overlapping security risks: hardcoded API keys, misconfigured `.env` files, vulnerable transitive dependencies, unsafe coding patterns, and noisy alerts without remediation priority. Using separate single-purpose linters creates fragmented outputs, inconsistent ignore rules, and manual triage overhead.

### Who should use it?
- **Developers** who want fast pre-commit or local security feedback without configuring four separate tools.
- **Engineering teams & DevSecOps practitioners** integrating deterministic JSON or SARIF 2.1.0 security gates into CI/CD pipelines.
- **Open-source maintainers** seeking GitHub Code Scanning alerts and pull-request security checks.

### Why is it different from using separate security tools?
SecureTrail runs its scanners through one unified `ScanEngine`, normalizes every finding into a shared schema with deterministic SHA-256 fingerprints, optionally correlates findings across scanners (for example, an exposed secret alongside a missing `.gitignore` entry or an injection sink), and outputs Terminal, versioned JSON (`1.0.0`), or SARIF `2.1.0` reports from a single CLI invocation.

---

## Key Features

| Capability | Default / Opt-In | What It Provides |
|---|---|---|
| **Secret Detection** | Default (`scan`) | Provider patterns (`SEC-SECRET-001`–`015`), private keys, connection strings, entropy & generic credential checks, plus opt-in `--git-history` |
| **Environment Security** | Default (`scan` & `check`) | Babel AST `process.env` / `import.meta.env` cross-referencing, dead/missing/empty/duplicate vars, `.gitignore` exposure, framework rules |
| **Dependency Vulnerability Scanning** | Default (`scan`) | `package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` parsing with OSV advisory lookup and `--offline` mode |
| **Static Application Security Testing (SAST)** | Opt-in (`--sast` / `--all`) | Babel AST taint tracking & rule checks for command/code injection, XSS/`dangerouslySetInnerHTML`, SSRF, path traversal, and open redirects |
| **Risk Intelligence Engine** | Opt-in (`--risk` / `risk`) | Asset classification, exposure assessment, cross-scanner correlation, attack-chain synthesis, P0–P4 prioritization, and security posture |
| **Unified Reporting Engine** | Built-in | Deterministic Terminal, versioned JSON (`schemas/report.schema.json` `1.0.0`), and SARIF `2.1.0` reporters with secret redaction |
| **Safe Filesystem & Output Writer** | Built-in | Symlink-safe traversal (`walkFilesSafe`), path-boundary checks, 1 MB file-size limits, and `--overwrite`-guarded file output |
| **Service Discovery & Config CLI** | Built-in | `securetrail services`, `securetrail config validate`, and `securetrail config show` (with sensitive fields redacted) |
| **GitHub Actions & Code Scanning** | Built-in (`action.yml`) | Composite GitHub Action supporting legacy `check` and unified `scan` modes with `github/codeql-action/upload-sarif@v4` |

---

## How SecureTrail Works

1. **Configuration & Registry:** `loadScanConfig()` merges defaults (`DEFAULT_SCAN_CONFIG`) with `.securetrailrc.json` / `securetrail.config.json` and CLI flags. `createDefaultScannerRegistry()` resolves enabled scanners (`secrets`, `environment`, `dependencies`, and opt-in `sast`).
2. **Safe Traversal:** Scanners read files through `walkFilesSafe()` and `readFileSafe()`, which skip symlinks by default, enforce root path boundaries, exclude `node_modules`/`dist`/`.git`, and cap file size at 1 MB (up to 10,000 files by default).
3. **Parallel Execution & Normalization:** `ScanEngine` executes selected scanners with timeout guards (default `30000` ms per scanner) and normalizes findings with deterministic SHA-256 fingerprints (`computeFingerprint()`).
4. **Risk Intelligence (Opt-In):** When `--risk` or `securetrail risk` is used, `RiskEngine` scores findings, classifies assets, correlates related findings, builds attack chains, and assigns `P0`–`P4` priorities.
5. **Unified Reporting:** `ReportingEngine` transforms the `NormalizedReport` into Terminal, JSON (`1.0.0`), or SARIF `2.1.0` output—redacting raw secret values (`[REDACTED]`) and normalizing file paths to relative POSIX URIs.
6. **Delivery & Exit Codes:** Results are printed to `stdout` or written via `writeReportSafely()`, exiting `0` (clean / below threshold), `1` (blocking findings or scanner failure), or `2` (CLI, config, or write error).

---

## Architecture

```mermaid
flowchart LR
  SRC["Project Source & Config"] --> CFG["Config Loader & Scanner Registry"]
  CFG --> ENG["ScanEngine (Core Orchestrator)"]
  ENG --> SEC["Secrets Scanner"]
  ENG --> ENV["Environment Scanner"]
  ENG --> DEP["Dependency Scanner"]
  ENG --> SAST["SAST Scanner (Opt-in)"]
  SEC --> NORM["Finding Normalizer & Fingerprints"]
  ENV --> NORM
  DEP --> NORM
  SAST --> NORM
  NORM --> RISK["RiskEngine (Opt-in: Scoring, Chains, P0-P4)"]
  NORM --> REP["ReportingEngine"]
  RISK --> REP
  REP --> TERM["Terminal Reporter"]
  REP --> JSON["Versioned JSON (v1.0.0)"]
  REP --> SARIF["SARIF 2.1.0 Reporter"]
  SARIF --> GH["GitHub Code Scanning (upload-sarif@v4)"]
```

---

## Installation

> **npm Publication Status:** SecureTrail (`@DeepakV077/securetrail`) is **not yet published to the npm registry**. Install and run it directly from source or use the GitHub Action from this repository.

### Option 1: Build and Run from Source (Recommended)

**Prerequisites:** Node.js 20+ and npm.

```bash
git clone https://github.com/DeepakV077/securetrail.git
cd securetrail
npm ci
npm run build
```

Run the compiled CLI directly:

```bash
node dist/cli.js --help
```

Or link the `securetrail` binary globally for local development:

```bash
npm link
securetrail --help
```

### Option 2: GitHub Action

Reference `DeepakV077/securetrail@main` directly in `.github/workflows/*.yml` without local installation (see [GitHub Actions Integration](#github-actions-integration)).

---

## Quick Start

From the cloned and built repository (substitute `securetrail` if you ran `npm link`):

```bash
# View CLI help
node dist/cli.js --help

# Run default unified scan (secrets, environment, dependencies)
node dist/cli.js scan .

# Run full scan including opt-in SAST and Risk Intelligence (offline mode)
node dist/cli.js scan . --all --risk --offline

# Generate a versioned JSON report
node dist/cli.js scan . --format json --output securetrail-report.json --overwrite

# Generate a SARIF 2.1.0 report
node dist/cli.js scan . --all --format sarif --output securetrail-results.sarif --overwrite

# Run risk-focused scan filtered to P0-P2 findings
node dist/cli.js risk . --min-priority P2 --format terminal

# Discover registered scanners and intelligence engines
node dist/cli.js services

# Validate and inspect redacted configuration
node dist/cli.js config validate
node dist/cli.js config show
```

---

## CLI Reference

Global options: `-V, --version` (outputs `1.1.0`), `-h, --help`.

| Command | Purpose | Key Options |
|---|---|---|
| `scan [root]` | Run unified security scanners | `--secrets`, `--environment`, `--dependencies` / `--no-dependencies`, `--sast` / `--no-sast`, `--scanner <list>`, `--all`, `--risk`, `--git-history`, `--offline`, `-c, --config <path>`, `--format <terminal\|json\|sarif>`, `-o, --output <pathOrFormat>`, `--overwrite`, `--no-color`, `--verbose`, `--fail-on <critical\|high\|medium\|low\|info>` (default: `high`), `-q, --quiet` |
| `risk [root]` | Run scan with Risk Intelligence enabled | `--format <terminal\|json\|sarif>`, `-o, --output <path>`, `--overwrite`, `--no-color`, `--verbose`, `--min-priority <P0..P4>` (default: `P4`), `--offline`, `--sast`, `--no-dependencies`, `-c, --config <path>` |
| `services` | List registered scanners and engines | `--format <terminal\|json>` (default: `terminal`) |
| `config validate [root]` | Validate `.securetrailrc.json` / `securetrail.config.json` | `-c, --config <path>` |
| `config show [root]` | Print merged config with sensitive fields redacted | `-c, --config <path>` |
| `check [root]` *(default)* | Legacy `.env` vs source AST analysis | `-e, --env-file <path>`, `-x, --env-example <path>`, `-f, --framework <name>`, `-o, --output <table\|json\|sarif>`, `--fail-on <items>` (default: `missing`), `--include <globs>`, `--exclude <dirs>`, `--monorepo`, `-q, --quiet` |
| `list [root]` | List declared `.env` and referenced source keys | `-e, --env-file <path>`, `-f, --framework <name>` |

### Exit Codes

- **`0`**: Scan completed with no findings at or above the `--fail-on` threshold.
- **`1`**: Blocking findings detected, scanner execution failure, or `check` failure threshold met.
- **`2`**: Invalid CLI arguments/format, missing/invalid config file, or `OutputWriter` safety error (e.g., path traversal or existing file without `--overwrite`).

---

## Security Scanners

### 1. Secret Detection (`secrets`, default)
- **Detects:** AWS access/secret keys, GitHub PATs, GitLab PATs, OpenAI/OpenRouter/Anthropic keys, Stripe keys, Slack tokens & webhooks, Firebase/Supabase keys, database connection strings with embedded credentials, private key blocks, JWT/Bearer tokens, generic credential assignments, and high-entropy tokens in credential context.
- **Approach:** Combines provider regex rules (`SEC-SECRET-*`), ReDoS-safe custom regex compilation, context/placeholder suppression, and optional `--git-history` commit inspection.
- **Limitations:** Pattern and entropy heuristics can flag synthetic test fixtures unless suppressed or excluded; `--git-history` is opt-in and capped to avoid unbounded history scans.

### 2. Environment Security (`environment`, default)
- **Detects:** Missing variables (used in code, undeclared in `.env`), dead variables (declared in `.env`, unused in code), empty or duplicate `.env` entries, `.env` vs `.env.example` mismatches, `.gitignore` exposure gaps, and framework-specific misconfigurations (Next.js, Vite, React CRA, Express, NestJS, Remix, Nuxt, Astro, Angular, SvelteKit, Node).
- **Approach:** Parses JS/TS/JSX/TSX/MJS/CJS files with `@babel/parser` and performs constant folding for patterns such as `const k = 'PORT'; process.env[k]`.
- **Limitations:** Truly dynamic lookups (`process.env[computeKey()]`) cannot be statically resolved and are reported as dynamic accesses.

### 3. Dependency Vulnerability Scanning (`dependencies`, default)
- **Detects:** Known vulnerabilities in `package.json`, `package-lock.json`, `yarn.lock`, and `pnpm-lock.yaml` dependencies, plus dependency graph and license metadata.
- **Approach:** Parses lockfiles locally and queries the OSV API (`osvProvider`) with local caching; pass `--offline` to skip external network calls.
- **Limitations:** Offline mode relies on cached/available metadata and cannot fetch newly published advisories without network access.

### 4. Static Application Security Testing (`sast`, opt-in)
- **Detects:** Command injection (`exec`, `execSync`, `spawn` with `shell: true`), dynamic code evaluation (`eval`, `new Function`), DOM XSS & React `dangerouslySetInnerHTML`, SSRF, path traversal, open redirects, and insecure app configuration patterns.
- **Approach:** Uses Babel AST parsing with intraprocedural source-to-sink taint tracking and sanitizer awareness.
- **Limitations:** Opt-in (`--sast` or `--all`); static AST analysis does not replace runtime DAST or cross-service integration testing.

---

## Risk Intelligence

Enabled via `securetrail scan --risk` or `securetrail risk`:

- **Asset Classification & Exposure Assessment:** Categorizes affected files (e.g., auth, payment, config, client bundle, tests) and evaluates exposure context.
- **Risk Scoring:** Computes deterministic finding scores combining severity, confidence, exploitability, and impact breakdowns.
- **Correlation & Attack Chains:** Links related multi-scanner findings (e.g., leaked credential + exposed `.env` or injection sink).
- **Prioritization & Posture:** Assigns actionable remediation priorities (`P0`–`P4`, filterable via `--min-priority`) and summarizes overall posture (`critical`, `poor`, `fair`, `good`, `strong`).

> Risk scores are heuristic indicators derived from static findings and configured rules; teams should review `P0`/`P1` items in the context of their runtime controls.

---

## Reporting

SecureTrail supports three output formats via `ReportingEngine`:

1. **Terminal (`--format terminal`):** Human-readable summary of scan status, finding counts by severity, scanner timings, findings, and optional risk posture.
2. **Versioned JSON (`--format json`):** Deterministic JSON conforming to [schemas/report.schema.json](file:///c:/securetrail/schemas/report.schema.json) (`schemaVersion: "1.0.0"`).
3. **SARIF 2.1.0 (`--format sarif`):** Standards-compliant SARIF `2.1.0` validated by `validateSarif210Structure()`, ready for `github/codeql-action/upload-sarif@v4`.

All reporters pass text through `redactionGuard` (replacing raw secrets with `[REDACTED]`) and `pathNormalizer` (normalizing paths to relative POSIX `/` URIs without exposing host-specific directories).

### Sample Terminal Output

```text
======================================================
  SECURETRAIL v1.1.0 — SECURITY SCAN REPORT
======================================================
Target:    C:\securetrail\src
Status:    COMPLETED
Risk Mode: DISABLED

FINDING SUMMARY
------------------------------------------------------
CRITICAL     0
HIGH         0
MEDIUM       0
LOW          0
INFO         0
------------------------------------------------------
TOTAL        0
```

---

## GitHub Actions Integration

SecureTrail includes a composite GitHub Action in [action.yml](file:///c:/securetrail/action.yml) supporting both backward-compatible `check` mode (default) and unified `scan` mode.

```yaml
name: SecureTrail Security Scan

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  securetrail:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: DeepakV077/securetrail@main
        with:
          mode: scan
          all: 'true'
          risk: 'true'
          fail-on: critical
          sarif-file: securetrail-results.sarif
          upload-sarif: 'true'
```

### Action Inputs & Outputs ([action.yml](file:///c:/securetrail/action.yml))

- **Key Inputs:** `mode` (`check` | `scan`, default `check`), `root` (default `.`), `output` (default `sarif`), `sarif-file` (default `securetrail-results.sarif`), `scanners`, `all`, `risk`, `offline`, `config`, `overwrite` (default `true`), `fail-on` (default `missing` in check mode), `upload-sarif` (default `true`).
- **Outputs:** `passed` (`true` | `false`), `sarif-valid` (`true` | `false`), `dead-count` (populated in `check` mode with `output: json`; empty otherwise), `missing-count` (populated in `check` mode with `output: json`; empty otherwise).

> **Note:** On fork pull requests, `GITHUB_TOKEN` lacks `security-events: write`; workflows should guard SARIF upload on same-repo PRs as shown in [.github/workflows/securetrail.yml](file:///c:/securetrail/.github/workflows/securetrail.yml).

---

## Configuration

SecureTrail automatically looks for `.securetrailrc.json` or `securetrail.config.json` in the target root, or accepts `-c, --config <path>`.

```json
{
  "scanners": ["environment", "secrets", "dependencies"],
  "excludeDirs": ["node_modules", "dist", ".git"],
  "followSymlinks": false,
  "maxFileSizeBytes": 1048576,
  "maxFiles": 10000,
  "concurrency": 4,
  "scannerTimeoutMs": 30000,
  "failOnSeverity": "high",
  "allowlist": []
}
```

- **Validate configuration:** `node dist/cli.js config validate`
- **Inspect effective config (redacted):** `node dist/cli.js config show` (automatically masks sensitive keys/allowlist entries via `redactConfigObject()`).

---

## Development Setup

```bash
# 1. Clone and install dependencies
git clone https://github.com/DeepakV077/securetrail.git
cd securetrail
npm ci

# 2. Typecheck & lint
npx tsc --noEmit
npm run lint

# 3. Build TypeScript to dist/
npm run build

# 4. Run full Jest test suite (34 suites, 174 tests)
npm test

# 5. Inspect distributable npm package contents locally
npm pack --dry-run
```

---

## Project Structure

```text
securetrail/
├── .github/workflows/
│   └── securetrail.yml          # CI build/test + self-scan SARIF upload
├── schemas/
│   └── report.schema.json       # Versioned JSON report schema (v1.0.0)
├── src/
│   ├── analyzer/                # Legacy env analyzer
│   ├── core/                    # Config, ScanEngine, ScannerRegistry, Findings
│   ├── frameworks/              # Framework detection and rules
│   ├── parser/                  # .env file parser
│   ├── reporter/                # Legacy table, JSON, and SARIF reporters
│   ├── reporting/               # Unified ReportingEngine, OutputWriter, M7 reporters
│   ├── risk/                    # RiskEngine, scoring, correlation, attack chains
│   ├── scanner/                 # Legacy AST sourceScanner (safeFs-backed)
│   ├── scanners/                # Unified secrets, environment, dependencies, sast
│   ├── utils/                   # safeFs traversal and centralized redactor
│   ├── cli.ts                   # Commander CLI entrypoint
│   └── index.ts                 # Public TypeScript/Node API exports
├── tests/
│   ├── integration/             # End-to-end CLI, scanner, risk, CI/CD tests
│   └── unit/                    # Unit tests for core, scanners, risk, reporting
├── action.yml                   # Composite GitHub Action definition
├── package.json                 # Package metadata and scripts
└── tsconfig.json                # TypeScript configuration
```

---

## Roadmap

### Implemented (`v1.1.0`)
- Unified `ScanEngine`, `ScannerRegistry`, and `services` / `config` CLI commands
- Secret, Environment, Dependency (OSV), and opt-in SAST scanners
- Opt-in `RiskEngine` (scoring, asset classification, correlation, attack chains, P0–P4 prioritization)
- Unified Terminal, Versioned JSON (`1.0.0`), and SARIF `2.1.0` reporting with `OutputWriter`
- Composite GitHub Action and verified GitHub Code Scanning SARIF ingestion

### Planned
- Publish a lowercase-compliant package to the npm registry (npm rejects uppercase characters in new package names such as `@DeepakV077/...`)
- Add `SECURITY.md` and `CONTRIBUTING.md` to the repository root
- Publish versioned Git tags (e.g., `@v1`) for the GitHub Action

---

## Contributing

Contributions are welcome:

1. **Report bugs or propose features:** Open an issue at [https://github.com/DeepakV077/securetrail/issues](https://github.com/DeepakV077/securetrail/issues).
2. **Submit pull requests:** Fork the repository, create a feature branch, and ensure `npx tsc --noEmit`, `npm run build`, and `npm test` pass before opening a PR.

---

## Security Policy

A dedicated `SECURITY.md` file has not yet been added to this repository. Until `SECURITY.md` is created, please avoid posting live credentials or exploit details in public issues and contact the repository maintainer via GitHub ([DeepakV077/securetrail](https://github.com/DeepakV077/securetrail)) for responsible disclosure.

---

## License

Licensed under the [MIT License](LICENSE) © 2026 Deepak V (`"license": "MIT"` in [package.json](package.json)).

---

## Acknowledgements and Community

- **GitHub Repository:** [https://github.com/DeepakV077/securetrail](https://github.com/DeepakV077/securetrail)
- **Issues & Discussions:** [https://github.com/DeepakV077/securetrail/issues](https://github.com/DeepakV077/securetrail/issues)
