# SecureTrail

**An open-source security scanning CLI for developers.**

SecureTrail helps developers identify security risks in their projects through a simple command-line interface. It brings multiple security checks together so you can inspect your codebase, review potential vulnerabilities, and understand which issues need attention.

[![npm version](https://img.shields.io/npm/v/securetrail)](https://www.npmjs.com/package/securetrail)
[![npm downloads](https://img.shields.io/npm/dm/securetrail)](https://www.npmjs.com/package/securetrail)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**GitHub:** https://github.com/DeepakV077/securetrail  
**npm:** https://www.npmjs.com/package/securetrail  
**Latest release:** `v1.1.0`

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

## CI/CD and Automation

SecureTrail is designed as a CLI that can be used locally and incorporated into development workflows.

For example, you can run it from a CI job after installing the package:

```bash
npm install -g securetrail
securetrail scan .
securetrail risk .
```

For automated pipelines, review the command's exit behavior and output format before making it a mandatory build gate.

Do not treat a successful scan as proof that a project is completely secure.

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
