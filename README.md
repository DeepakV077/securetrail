# SecureTrail

**An open-source security scanning CLI for developers.**

SecureTrail helps developers identify security risks in their projects through a simple command-line interface. It brings multiple security checks together so you can inspect your codebase, review potential vulnerabilities, and understand which issues need attention.

[![npm version](https://img.shields.io/npm/v/securetrail)](https://www.npmjs.com/package/securetrail)
[![npm downloads](https://img.shields.io/npm/dm/securetrail)](https://www.npmjs.com/package/securetrail)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**GitHub:** https://github.com/DeepakV077/securetrail  
**npm:** https://www.npmjs.com/package/securetrail  
**Current version:** `v1.2.1`

---

## Table of Contents

- [What is SecureTrail?](#what-is-securetrail)
- [Security Checks](#security-checks)
- [Requirements](#requirements)
- [Installation](#installation)
- [Getting Started](#getting-started)
- [Available Commands](#available-commands)
- [Understanding Scan Results](#understanding-scan-results)
- [Configuration Commands](#configuration-commands)
- [CI/CD and Automation](#cicd-and-automation)
- [Troubleshooting](#troubleshooting)
- [Uninstallation](#uninstallation)
- [Contributing](#contributing)
- [License](#license)

---

## What is SecureTrail?

SecureTrail is a command-line security scanner designed to help developers identify potential security problems in their projects.

Instead of manually checking different parts of your application, SecureTrail provides a unified CLI for running security checks.

It is designed to be:

- **Simple:** Easy to install and run.
- **Developer-friendly:** Works directly from your terminal.
- **Multi-scanner:** Combines different security scanning capabilities.
- **Practical:** Helps prioritize findings using risk analysis.
- **Open source:** Available under the MIT License.

## Security Checks

SecureTrail currently provides the following scanner services:

| Scanner | Purpose |
|---|---|
| Secrets Scanner | Detects potential exposed secrets and credentials in source files. |
| Environment Scanner | Checks environment configuration and potential `.env` issues. |
| Dependency Scanner | Identifies known vulnerabilities in project dependencies using OSV data. |
| SAST Scanner | Provides static application security analysis. This scanner is opt-in. |

### Framework & Language Support Matrix

| Target / Framework | Framework Detection | Secret Scanning | Environment Analysis | SAST | Dependency Scanning |
|---|---|---|---|---|---|
| Node.js / Express / Fastify / Koa / NestJS | Supported | Supported (`.js`/`.ts`/`.mjs`/`.cjs`) | Supported | Supported (JS/TS) | Supported (`npm`/`pnpm`/`yarn`) |
| Next.js (App & Pages Router) | Supported | Supported | Supported (`'use client'` vs Server Components/Route Handlers/Middleware) | Supported (JS/TS/JSX/TSX) | Supported |
| React / Vite / Remix / Angular | Supported | Supported | Supported | Supported (JS/TS/JSX/TSX) | Supported |
| Vue / Nuxt | Supported (`vue`, `nuxt`) | Supported (`.vue`, `.ts`, `.js`) | Partial (`.js`/`.ts` only) | Partial (`<script>` blocks only; templates not analyzed) | Supported |
| Svelte / SvelteKit | Supported (`@sveltejs/kit`) | Supported (`.svelte`, `.ts`, `.js`) | Partial (`.js`/`.ts` only) | Partial (`<script>` blocks only; templates not analyzed) | Supported |
| Astro | Supported (`astro`) | Supported (`.astro`, `.ts`, `.js`) | Partial (`.js`/`.ts` only) | Partial (frontmatter & `<script>` blocks only; templates not analyzed) | Supported |
| Python / Go / Ruby / Java / Other | Unsupported (`unknown`) | Supported (text/config files) | Partial (`.env*` only) | Unsupported (`UNSUPPORTED_FILE_TYPE`, marks coverage partial) | Unsupported |

### Coverage & Unsupported File Semantics

- Every scanner tracks its own `eligibleFiles`, `analyzedFiles`, `unsupportedFiles`, `timedOutFiles`, `cancelledFiles`, and `isComplete` in `coverage.scanners`.
- Built-in scanners track normalized file identities. The JSON report's `scan.coverage.fileOutcomes` counts unique files per outcome, including partial analysis, exclusions, failures, and skips. A file can contribute to several outcomes when scanners reach different results. Directory exclusions prune traversal, so files inside those directories are absent from the observed-file totals. Custom scanners that provide counts alone continue to use the legacy coverage fields.
- A scan reports `coverage.isComplete = true` only when `overallStatus === 'success'` and **every** requested scanner analyzed all eligible files without unsupported source files, read failures, timeouts, or cancellations.
- Use `--fail-on-incomplete` to exit with code `1` whenever any requested scanner is partial, timed out, cancelled, or failed.

SecureTrail also includes a risk intelligence engine to help prioritize security findings.

> **Important:** Security scanners can produce false positives and cannot guarantee that an application is completely secure. Always review findings before making security decisions.

---

## Requirements

Before installing SecureTrail, make sure you have:

- Node.js 20 or later
- npm (included with Node.js)
- A terminal such as PowerShell, Command Prompt, Git Bash, or a Linux/macOS terminal

Check your installed versions:

```bash
node --version
npm --version
```

If Node.js is not installed, download it from:

https://nodejs.org/

---

## Installation

SecureTrail is distributed through the public npm registry.

### Option 1: Install globally (recommended)

Install SecureTrail once and use it from any project directory.

```bash
npm install -g securetrail
```

Verify the installation:

```bash
securetrail --version
```

Display the available commands:

```bash
securetrail --help
```

### Option 2: Run without a global installation

You can also use npm's package runner:

```bash
npx securetrail --help
```

For regular use, the global installation is recommended.

---

## Getting Started

Run your first security scan in three steps.

### Step 1: Open your project

Navigate to the directory you want to inspect.

```bash
cd path/to/your-project
```

For example:

```bash
cd my-node-app
```

### Step 2: Run a security scan

```bash
securetrail scan .
```

The `.` means the current directory.

SecureTrail scans the selected project and reports detected security findings.

### Step 3: Review security risks

```bash
securetrail risk .
```

This runs risk analysis to help you understand and prioritize security findings.

**That's it!** You have successfully run SecureTrail against your project.

---

## Available Commands

SecureTrail provides the following commands.

| Command | Description |
|---|---|
| `securetrail --help` | Displays CLI help and available commands. |
| `securetrail --version` | Displays the installed version. |
| `securetrail check .` | Runs the check command against the current project. |
| `securetrail list .` | Lists available scan information for the selected project. |
| `securetrail scan .` | Runs security scanners against the selected project. |
| `securetrail risk .` | Runs security risk analysis. |
| `securetrail services` | Lists available scanner services. |
| `securetrail config validate` | Validates SecureTrail configuration. |
| `securetrail config show` | Displays the current configuration with sensitive values redacted. |

### 1. Check a project

```bash
securetrail check .
```

Use this command to run SecureTrail's project check workflow.

### 2. List project information

```bash
securetrail list .
```

Displays the available scan-related information for the selected project.

### 3. Run a security scan

```bash
securetrail scan .
```

Runs the security scanning workflow.

### 4. Analyze project risks

```bash
securetrail risk .
```

Runs the risk intelligence workflow to help prioritize detected security issues.

### 5. View scanner services

```bash
securetrail services
```

Displays the scanner services available in your SecureTrail installation.

### 6. Validate configuration

```bash
securetrail config validate
```

Checks whether the SecureTrail configuration is valid.

### 7. View configuration safely

```bash
securetrail config show
```

Displays the current configuration. Sensitive configuration values are redacted to reduce accidental exposure.

### 8. Get command-specific help

Use `--help` to learn about a command before running it.

```bash
securetrail scan --help
securetrail risk --help
securetrail config --help
```

---

## Understanding Scan Results

A security scan may report findings from different scanner services.

Examples include:

| Finding category | What it means |
|---|---|
| Exposed secret | A file may contain a credential, token, or other sensitive value. |
| Environment issue | An environment variable or configuration may need attention. |
| Dependency vulnerability | A project dependency may have a publicly reported vulnerability. |
| Static code issue | Source code may contain a potentially insecure coding pattern. |

### What should you do when a finding appears?

1. Read the finding title and description.
2. Identify the affected file and location.
3. Review the evidence.
4. Determine whether the finding is a real issue or a false positive.
5. Fix confirmed security issues.
6. Run SecureTrail again to verify your changes.

Do not automatically assume every finding is exploitable. Review the context before taking action.

---

## CI/CD, Exit Codes & Machine-Readable Output

### Exit-Code Contract

| Exit Code | Meaning |
|---|---|
| `0` | Scan completed with no blocking findings (below `--fail-on` threshold). |
| `1` | Blocking findings detected, scanner failure/timeout/cancellation occurred, or scan was incomplete under `--fail-on-incomplete`. |
| `2` | Invalid CLI arguments, invalid configuration, unsupported output format, or unsafe output file write (`FILE_EXISTS`, `PATH_TRAVERSAL`). |

### JSON & SARIF Output

```bash
# Deterministic JSON report (schemaVersion 1.0.0)
securetrail scan . --format json --output securetrail-report.json

# SARIF 2.1.0 for GitHub Code Scanning
securetrail scan . --format sarif --output results.sarif --fail-on-incomplete
```

- **Secret Redaction**: Matched secret literals are redacted across terminal, JSON, SARIF, diagnostics, and `config show` outputs.
- **Incomplete Scans**: If a scanner times out (`timedOut`), is cancelled (`cancelled`), fails (`failed`), or hits file/permission limits (`partial`), `scan.status` is reported as `partial` (or `failed` if all scanners fail) and SARIF `executionSuccessful` is `false`. Use `--fail-on-incomplete` in CI to fail builds on partial coverage.

The composite Action applies `fail-on-incomplete: 'true'` by default in scan mode. A dependency scan with offline advisory lookups fails that check because advisory coverage was unavailable. Use `ignore-project-config: 'true'` with a trusted CI policy. The Action uses a workspace-relative `sarif-file` and preserves existing reports when `overwrite: 'false'`. Legacy `check` still writes SARIF to stdout by default. Use `check --output sarif --output-file results.sarif` to write through the same guarded output path.

### Configuration

SecureTrail loads `.securetrailrc.json` or `securetrail.config.json` and `.securetrailignore`:

- By default, `secrets`, `environment`, and `dependencies` are enabled; `sast` is opt-in (`--sast`, `--all`, or `"scanners": ["secrets", "environment", "dependencies", "sast"]`).
- In CI against untrusted repositories, pass `--ignore-project-config` so repository-local `.securetrailrc.json` / `.securetrailignore` cannot suppress coverage.
- Generated/cached build directories (`dist`, `build`, `.next`, `node_modules`, etc.) and minified/sourcemap artifacts are excluded by default to reduce noise.
- Validate and inspect merged configuration with:
  ```bash
  securetrail config validate
  securetrail config show
  ```

### Known Limitations

- Static analysis cannot verify whether an exposed credential is active/revoked or prove runtime call-path reachability into third-party dependencies.
- `securetrail check` is a legacy environment-variable-only command preserved for backward compatibility; prefer `securetrail scan` for full multi-scanner analysis.

Do not treat a successful scan as proof that a project is completely secure.

### Monorepo Support

- Workspace roots are detected via `package.json` `"workspaces"` (npm/Yarn) and `pnpm-workspace.yaml` (pnpm).
- Child workspace manifests automatically resolve their nearest enclosing workspace root lockfile (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`) while preserving independent nested lockfiles.
- Workspace glob matching supports standard `*`, `**`, and `!` exclusion patterns; exotic extglob/brace patterns are not expanded.

### Testing & Benchmarking Locally

```bash
npm run lint     # TypeScript typecheck (tsc --noEmit)
npm run build    # Compile to dist/
npm test         # Run full Jest unit & integration suite
npm run bench    # Run synthetic multi-fixture benchmark
```

> **Benchmark Note:** `npm run bench` measures performance on synthetic local fixtures (small, medium, large, monorepo, generated-files) and is not a production performance guarantee.

### Release-Readiness Checklist (Documentation Only)

Before any authorized release:
- [ ] Verify `package.json` version, `LICENSE`, `repository`, `engines.node` (`>=20.0.0`), and `SECURETRAIL_VERSION` match.
- [ ] Run `npm run lint`, `npm run build`, and `npm test` with zero failures.
- [ ] Run `npm pack --dry-run` and inspect included `dist/`, `schemas/`, `README.md`, and `LICENSE` files.
- [ ] Run CLI smoke tests (`securetrail --version`, `securetrail --help`, `securetrail scan . --offline --format json/sarif`).
- [ ] Confirm secret redaction across terminal, JSON, SARIF, and `config show` outputs.
- [ ] Confirm GitHub Actions CI passes on supported Node.js/OS targets.
- [ ] Confirm Git tag, GitHub Release, and npm registry versions match after explicit release authorization.

---

## Troubleshooting

### `securetrail` is not recognized

The global npm installation directory may not be included in your system's PATH.

Try:

```bash
npm install -g securetrail
```

Then open a new terminal and check:

```bash
securetrail --version
```

### Node.js version error

SecureTrail requires Node.js 20 or later.

Check:

```bash
node --version
```

Install a supported Node.js version if necessary.

### Permission errors during installation

On Linux or macOS, check your npm global installation configuration. Avoid using `sudo` as a default workaround; configuring an npm user-level global directory is generally safer.

### Need more information?

Start with:

```bash
securetrail --help
```

You can also open an issue on GitHub:

https://github.com/DeepakV077/securetrail/issues

---

## Uninstallation

To remove the global installation:

```bash
npm uninstall -g securetrail
```

Verify that the command is no longer available:

```bash
securetrail --version
```

---

## Contributing

Contributions, bug reports, suggestions, and improvements are welcome.

To contribute:

1. Fork the repository.
2. Clone your fork.
3. Create a feature branch.
4. Make your changes.
5. Run the project's tests.
6. Submit a pull request.

Repository:

https://github.com/DeepakV077/securetrail

Please include clear reproduction steps when reporting bugs.

---

## License

SecureTrail is licensed under the **MIT License**.

See the [LICENSE](LICENSE) file for details.

---

## Project

**SecureTrail — Make security checks part of your development workflow.**

- GitHub: https://github.com/DeepakV077/securetrail
- npm: https://www.npmjs.com/package/securetrail
- Issues: https://github.com/DeepakV077/securetrail/issues

If SecureTrail is useful to you, consider giving the repository a ⭐ on GitHub.
