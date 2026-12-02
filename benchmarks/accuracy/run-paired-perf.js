'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const pins = JSON.parse(fs.readFileSync(path.join(__dirname, 'adapters', 'tool-pins.json'), 'utf8'));

function defaultToolsDir() {
  return path.resolve(process.env.SECURETRAIL_BENCH_TOOLS_DIR || path.join(os.homedir(), '.cache', 'securetrail-m14-tools'));
}

function measureProcess(executable, args, cwd, env = {}) {
  const fullEnv = {
    PATH: process.env.PATH || '',
    SystemRoot: process.env.SystemRoot || '',
    TEMP: os.tmpdir(),
    TMP: os.tmpdir(),
    HOME: cwd,
    USERPROFILE: cwd,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: path.join(cwd, '.no-global-config'),
    GIT_TERMINAL_PROMPT: '0',
    ...env,
  };
  const argsLine = args.map(a => /[\s"]/g.test(a) ? `"${a.replace(/"/g, '\\"')}"` : a).join(' ');
  const psScript = [
    "$psi = New-Object System.Diagnostics.ProcessStartInfo",
    `$psi.FileName = @'\n${executable}\n'@.Trim()`,
    `$psi.Arguments = @'\n${argsLine}\n'@.Trim()`,
    `$psi.WorkingDirectory = @'\n${cwd}\n'@.Trim()`,
    "$psi.UseShellExecute = $false",
    "$psi.CreateNoWindow = $true",
    "$psi.RedirectStandardOutput = $true",
    "$psi.RedirectStandardError = $true",
    "$envMap = ConvertFrom-Json @'\n" + JSON.stringify(fullEnv) + "\n'@",
    "foreach ($p in $envMap.PSObject.Properties) { $psi.EnvironmentVariables[$p.Name] = [string]$p.Value }",
    "$sw = [System.Diagnostics.Stopwatch]::StartNew()",
    "$proc = [System.Diagnostics.Process]::Start($psi)",
    "$stdoutTask = $proc.StandardOutput.ReadToEndAsync()",
    "$stderrTask = $proc.StandardError.ReadToEndAsync()",
    "$peakRss = [int64]0",
    "$cpuMs = [double]0",
    "while (-not $proc.HasExited) {",
    "  try {",
    "    $proc.Refresh()",
    "    if ($proc.PeakWorkingSet64 -gt $peakRss) { $peakRss = $proc.PeakWorkingSet64 }",
    "    if ($proc.WorkingSet64 -gt $peakRss) { $peakRss = $proc.WorkingSet64 }",
    "    $c = $proc.TotalProcessorTime.TotalMilliseconds",
    "    if ($c -gt $cpuMs) { $cpuMs = $c }",
    "  } catch {}",
    "  Start-Sleep -Milliseconds 10",
    "}",
    "$proc.WaitForExit()",
    "$sw.Stop()",
    "try { $proc.Refresh(); if ($proc.PeakWorkingSet64 -gt $peakRss) { $peakRss = $proc.PeakWorkingSet64 }; if ($proc.TotalProcessorTime.TotalMilliseconds -gt $cpuMs) { $cpuMs = $proc.TotalProcessorTime.TotalMilliseconds } } catch {}",
    "$out = $stdoutTask.Result",
    "$err = $stderrTask.Result",
    "$res = @{ exitCode = $proc.ExitCode; wallMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 2); cpuMs = [math]::Round($cpuMs, 2); peakRssBytes = $peakRss; stdout = $out; stderrLen = $err.Length }",
    "$res | ConvertTo-Json -Compress",
  ].join('\n');

  const tmpPs = path.join(os.tmpdir(), `m14-measure-${process.pid}-${Date.now()}.ps1`);
  fs.writeFileSync(tmpPs, psScript, 'utf8');
  try {
    const raw = execFileSync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', tmpPs], {
      encoding: 'utf8',
      windowsHide: true,
      maxBuffer: 32 * 1024 * 1024,
    });
    return JSON.parse(raw.trim());
  } finally {
    fs.rmSync(tmpPs, { force: true });
  }
}

function summarize(samples) {
  const walls = samples.map(s => s.wallMs).sort((a, b) => a - b);
  const cpus = samples.map(s => s.cpuMs).sort((a, b) => a - b);
  const rss = samples.map(s => s.peakRssMiB).sort((a, b) => a - b);
  const mid = Math.floor(walls.length / 2);
  const median = arr => arr.length % 2 ? arr[mid] : Math.round(((arr[mid - 1] + arr[mid]) / 2) * 100) / 100;
  return {
    trials: samples.length,
    medianWallMs: median(walls),
    minWallMs: walls[0],
    maxWallMs: walls[walls.length - 1],
    medianCpuMs: median(cpus),
    medianPeakRssMiB: median(rss),
    maxPeakRssMiB: rss[rss.length - 1],
    samples,
  };
}

function createWorkloads(baseDir) {
  // 1. Minimal startup baselines (1 tiny file each)
  const minSecrets = path.join(baseDir, 'min-secrets');
  fs.mkdirSync(minSecrets, { recursive: true });
  fs.writeFileSync(path.join(minSecrets, 'app.ts'), 'export const ok = "safe-value";\n');

  const minSast = path.join(baseDir, 'min-sast');
  fs.mkdirSync(minSast, { recursive: true });
  fs.writeFileSync(path.join(minSast, 'app.js'), 'function safe(x) { return x + 1; }\n');

  const minDeps = path.join(baseDir, 'min-deps');
  fs.mkdirSync(minDeps, { recursive: true });
  fs.writeFileSync(path.join(minDeps, 'package.json'), '{"name":"min","version":"1.0.0","dependencies":{"ms":"2.1.3"}}\n');
  fs.writeFileSync(path.join(minDeps, 'package-lock.json'), JSON.stringify({
    name: 'min', version: '1.0.0', lockfileVersion: 3,
    packages: { '': { name: 'min', version: '1.0.0', dependencies: { ms: '2.1.3' } }, 'node_modules/ms': { version: '2.1.3', integrity: 'sha512-x' } },
  }, null, 2) + '\n');

  // 2. 100-file secrets workload (98 clean TS/config files + 2 known Stripe/GitLab synthetic tokens)
  const wSecrets = path.join(baseDir, 'workload-100-secrets');
  fs.mkdirSync(path.join(wSecrets, 'src'), { recursive: true });
  for (let i = 0; i < 100; i++) {
    const fp = path.join(wSecrets, 'src', `file_${String(i).padStart(3, '0')}.ts`);
    if (i === 10) fs.writeFileSync(fp, 'export const stripeKey = "sk_live_SYNTHETIC000000000000000000000000";\n');
    else if (i === 55) fs.writeFileSync(fp, 'export const webhook = "https://hooks.slack.com/services/T00000000/B00000000/SYNTHETIC0000000000000000";\n');
    else fs.writeFileSync(fp, `export const moduleConfig${i} = { id: "public-id-${i}", enabled: true };\n`);
  }

  // 3. 100-file SAST workload (97 clean JS files + 3 weak-crypto/redirect/randomness patterns)
  const wSast = path.join(baseDir, 'workload-100-sast');
  fs.mkdirSync(path.join(wSast, 'src'), { recursive: true });
  for (let i = 0; i < 100; i++) {
    const fp = path.join(wSast, 'src', `handler_${String(i).padStart(3, '0')}.js`);
    if (i === 12) fs.writeFileSync(fp, 'function h12(req, res) { return res.redirect(req.query.next); }\n');
    else if (i === 44) fs.writeFileSync(fp, 'function hashPwd44(p) { return crypto.createHash("md5").update(p).digest("hex"); }\n');
    else if (i === 78) fs.writeFileSync(fp, 'function reset78() { const passwordResetToken = Math.random().toString(16); return passwordResetToken; }\n');
    else fs.writeFileSync(fp, `export function handle${i}(req) { return { status: "ok", index: ${i} }; }\n`);
  }

  // 4. Multi-ecosystem dependency workload (npm + PyPI + Go authentic packages)
  const wDeps = path.join(baseDir, 'workload-multi-deps');
  fs.mkdirSync(wDeps, { recursive: true });
  fs.writeFileSync(path.join(wDeps, 'package.json'), JSON.stringify({
    name: 'multi-deps', version: '1.0.0', dependencies: { ini: '1.3.5', 'path-parse': '1.0.6', semver: '7.6.3' },
  }, null, 2) + '\n');
  fs.writeFileSync(path.join(wDeps, 'package-lock.json'), JSON.stringify({
    name: 'multi-deps', version: '1.0.0', lockfileVersion: 3,
    packages: {
      '': { name: 'multi-deps', version: '1.0.0', dependencies: { ini: '1.3.5', 'path-parse': '1.0.6', semver: '7.6.3' } },
      'node_modules/ini': { version: '1.3.5', integrity: 'sha512-x' },
      'node_modules/path-parse': { version: '1.0.6', integrity: 'sha512-x' },
      'node_modules/semver': { version: '7.6.3', integrity: 'sha512-x' },
    },
  }, null, 2) + '\n');
  fs.writeFileSync(path.join(wDeps, 'requirements.txt'), 'pyyaml==5.3.1\nrequests==2.33.0\n');
  fs.writeFileSync(path.join(wDeps, 'go.mod'), 'module example.invalid/multi\n\ngo 1.20\n\nrequire gopkg.in/yaml.v3 v3.0.0-20210107192922-496545a6307b\n');

  return { minSecrets, minSast, minDeps, wSecrets, wSast, wDeps };
}

function runSecureTrailDepSnapshot(rootDir) {
  return [__filename, '--dep-helper', rootDir];
}

async function runDepHelper(rootDir) {
  const { createSecureTrailAdapter } = require('./adapters/securetrail');
  const snap = JSON.parse(fs.readFileSync(path.join(__dirname, 'advisory-snapshot', 'authentic-osv-v1.json'), 'utf8'));
  const adapter = createSecureTrailAdapter({ advisorySnapshot: snap });
  const res = await adapter.runScenario({ id: 'perf', scanner: 'dependencies', capability: 'supported' }, { root: rootDir });
  process.stdout.write(JSON.stringify({
    status: res.status,
    findings: res.findings.filter(f => f.category === 'known-vulnerability').length,
  }));
}

function main() {
  const repoRoot = path.resolve(__dirname, '..', '..');
  const cliJs = path.join(repoRoot, 'dist', 'cli.js');
  const toolsDir = defaultToolsDir();
  const exe = process.platform === 'win32' ? '.exe' : '';
  const gitleaksExe = path.join(toolsDir, `gitleaks-${pins.tools.gitleaks.version}`, `gitleaks${exe}`);
  const trivyExe = path.join(toolsDir, `trivy-${pins.tools.trivy.version}`, `trivy${exe}`);
  const trivyCache = path.join(toolsDir, 'trivy-db-cache');
  const osvExe = path.join(toolsDir, `osv-scanner-${pins.tools['osv-scanner'].version}`, `osv-scanner${exe}`);
  const osvCache = path.join(toolsDir, 'osv-db-cache');
  const semgrepExe = path.join(toolsDir, `semgrep-${pins.tools['semgrep-ce'].version}`, 'venv', 'Scripts', `semgrep${exe}`);
  const rulesYaml = path.join(toolsDir, 'njsscan-rules', 'njsscan-sast-combined.yaml');

  const tmpRoot = fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()), 'securetrail-m14-perf-'));
  try {
    const wl = createWorkloads(tmpRoot);
    const out = {
      reportVersion: 1,
      policy: 'Sequential isolated child processes; trial 1 recorded as cold/initial execution, trials 1..3 summarized for median & range.',
      environment: {
        platform: process.platform,
        arch: process.arch,
        node: process.version,
        cpus: os.cpus().length,
        cpuModel: os.cpus()[0]?.model || 'unknown',
        totalMemoryGiB: Math.round((os.totalmem() / (1024 ** 3)) * 10) / 10,
      },
      workloads: {},
    };

    const runTrials = (name, count, fn) => {
      const samples = [];
      for (let i = 0; i < count; i++) {
        const m = fn(i);
        samples.push({ trial: i + 1, policy: i === 0 ? 'cold' : 'warm', ...m });
      }
      return { tool: name, ...summarize(samples) };
    };

    const stRunner = (dir, scanners, extraParser) => {
      const m = measureProcess(process.execPath, [cliJs, 'scan', dir, '--scanner', scanners, '--offline', '--ignore-project-config', '-q', '--format', 'json'], repoRoot);
      const parsed = JSON.parse(m.stdout);
      const scanObj = parsed.scan || parsed;
      const stScanner = scanObj.scanners?.find(s => s.scannerId === scanners);
      return {
        exitCode: m.exitCode,
        wallMs: m.wallMs,
        cpuMs: m.cpuMs,
        peakRssMiB: Math.round((m.peakRssBytes / (1024 * 1024)) * 100) / 100,
        filesAnalyzed: stScanner?.coverage?.analyzedFiles ?? scanObj.coverage?.analyzedFiles ?? null,
        findings: extraParser ? extraParser(parsed) : (parsed.findings?.length ?? 0),
        status: stScanner?.status || scanObj.status || 'unknown',
      };
    };

    const glRunner = dir => {
      const m = measureProcess(gitleaksExe, ['dir', '--no-banner', '--exit-code', '0', '--report-format', 'json', '--report-path', '-', '.'], dir);
      const findings = JSON.parse(m.stdout || '[]');
      return { exitCode: m.exitCode, wallMs: m.wallMs, cpuMs: m.cpuMs, peakRssMiB: Math.round((m.peakRssBytes / (1024 * 1024)) * 100) / 100, findings: Array.isArray(findings) ? findings.length : 0 };
    };

    const trivySecretRunner = dir => {
      const m = measureProcess(trivyExe, ['fs', '--scanners', 'secret', '--offline-scan', '--skip-db-update', '--quiet', '--format', 'json', '.'], dir);
      const parsed = JSON.parse(m.stdout || '{}');
      const count = (parsed.Results || []).reduce((n, r) => n + (r.Secrets?.length || 0), 0);
      return { exitCode: m.exitCode, wallMs: m.wallMs, cpuMs: m.cpuMs, peakRssMiB: Math.round((m.peakRssBytes / (1024 * 1024)) * 100) / 100, findings: count };
    };

    const semgrepRunner = dir => {
      const m = measureProcess(semgrepExe, ['scan', '--config', rulesYaml, '--metrics', 'off', '--no-git-ignore', '--json', '--quiet', '.'], dir, {
        SEMGREP_LOG_FILE: path.join(dir, '.semgrep.log'),
        SEMGREP_SETTINGS_FILE: path.join(dir, '.semgrep-settings.yml'),
        SEMGREP_VERSION_CACHE_PATH: path.join(dir, '.semgrep-version'),
        SEMGREP_ENABLE_VERSION_CHECK: '0',
        SEMGREP_SEND_METRICS: 'off',
      });
      const parsed = JSON.parse(m.stdout || '{}');
      const coreMemMiB = parsed.time?.max_memory_bytes ? Math.round((parsed.time.max_memory_bytes / (1024 * 1024)) * 100) / 100 : null;
      return {
        exitCode: m.exitCode,
        wallMs: m.wallMs,
        cpuMs: m.cpuMs,
        peakRssMiB: Math.max(Math.round((m.peakRssBytes / (1024 * 1024)) * 100) / 100, coreMemMiB || 0),
        wrapperPeakRssMiB: Math.round((m.peakRssBytes / (1024 * 1024)) * 100) / 100,
        semgrepCoreMaxMemMiB: coreMemMiB,
        semgrepCoreTimeS: parsed.time?.profiling_times?.core_time ?? null,
        filesAnalyzed: parsed.paths?.scanned?.length ?? null,
        findings: parsed.results?.length ?? 0,
      };
    };

    const trivyDepRunner = dir => {
      const m = measureProcess(trivyExe, ['fs', '--scanners', 'vuln', '--offline-scan', '--skip-db-update', '--cache-dir', trivyCache, '--quiet', '--format', 'json', '.'], dir);
      const parsed = JSON.parse(m.stdout || '{}');
      const count = (parsed.Results || []).reduce((n, r) => n + (r.Vulnerabilities?.length || 0), 0);
      return { exitCode: m.exitCode, wallMs: m.wallMs, cpuMs: m.cpuMs, peakRssMiB: Math.round((m.peakRssBytes / (1024 * 1024)) * 100) / 100, findings: count };
    };

    const osvDepRunner = dir => {
      const m = measureProcess(osvExe, ['scan', 'source', '--offline', '--offline-vulnerabilities', '--local-db-path', osvCache, '--no-ignore', '--format', 'json', '.'], dir);
      const parsed = JSON.parse(m.stdout || '{}');
      const count = (parsed.results || []).reduce((n, r) => n + (r.packages || []).reduce((k, p) => k + (p.groups?.length || p.vulnerabilities?.length || 0), 0), 0);
      return { exitCode: m.exitCode, wallMs: m.wallMs, cpuMs: m.cpuMs, peakRssMiB: Math.round((m.peakRssBytes / (1024 * 1024)) * 100) / 100, findings: count };
    };

    const stDepSnapRunner = dir => {
      const m = measureProcess(process.execPath, runSecureTrailDepSnapshot(dir), repoRoot);
      const parsed = JSON.parse(m.stdout || '{}');
      return { exitCode: m.exitCode, wallMs: m.wallMs, cpuMs: m.cpuMs, peakRssMiB: Math.round((m.peakRssBytes / (1024 * 1024)) * 100) / 100, findings: parsed.findings ?? 0, status: parsed.status };
    };

    out.workloads.startupSecrets = [
      runTrials('SecureTrail 1.2.1 (secrets)', 3, () => stRunner(wl.minSecrets, 'secrets')),
      runTrials('Gitleaks 8.30.1', 3, () => glRunner(wl.minSecrets)),
      runTrials('Trivy 0.76.2 (secret)', 3, () => trivySecretRunner(wl.minSecrets)),
    ];

    out.workloads.secrets100 = [
      runTrials('SecureTrail 1.2.1 (secrets)', 3, () => stRunner(wl.wSecrets, 'secrets')),
      runTrials('Gitleaks 8.30.1', 3, () => glRunner(wl.wSecrets)),
      runTrials('Trivy 0.76.2 (secret)', 3, () => trivySecretRunner(wl.wSecrets)),
    ];

    out.workloads.startupSast = [
      runTrials('SecureTrail 1.2.1 (sast)', 3, () => stRunner(wl.minSast, 'sast')),
      runTrials('Semgrep CE 1.187.0 (njsscan)', 3, () => semgrepRunner(wl.minSast)),
    ];

    out.workloads.sast100 = [
      runTrials('SecureTrail 1.2.1 (sast)', 3, () => stRunner(wl.wSast, 'sast')),
      runTrials('Semgrep CE 1.187.0 (njsscan)', 3, () => semgrepRunner(wl.wSast)),
    ];

    out.workloads.startupDeps = [
      runTrials('SecureTrail 1.2.1 (authentic-osv)', 3, () => stDepSnapRunner(wl.minDeps)),
      runTrials('Trivy 0.76.2 (trivy-db:2)', 3, () => trivyDepRunner(wl.minDeps)),
      runTrials('OSV-Scanner 2.7.1 (all.zip)', 3, () => osvDepRunner(wl.minDeps)),
    ];

    out.workloads.multiEcoDeps = [
      runTrials('SecureTrail 1.2.1 (authentic-osv)', 3, () => stDepSnapRunner(wl.wDeps)),
      runTrials('Trivy 0.76.2 (trivy-db:2)', 3, () => trivyDepRunner(wl.wDeps)),
      runTrials('OSV-Scanner 2.7.1 (all.zip)', 3, () => osvDepRunner(wl.wDeps)),
    ];

    const outPath = path.join(__dirname, 'reports', 'paired-performance-v1.json');
    fs.writeFileSync(outPath, `${JSON.stringify(out, null, 2)}\n`, { flag: 'wx', mode: 0o600 });
    console.log('Saved paired performance report:', outPath);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

if (process.argv[2] === '--dep-helper') {
  runDepHelper(process.argv[3]).catch(error => {
    console.error(error?.message || 'DEP_HELPER_ERROR');
    process.exitCode = 2;
  });
} else {
  main();
}
