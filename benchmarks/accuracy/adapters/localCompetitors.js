'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createExternalCliAdapter } = require('./externalCli');
const pins = JSON.parse(fs.readFileSync(path.join(__dirname, 'tool-pins.json'), 'utf8'));

const NJSSCAN_RULE_MAP = {
  node_sqli_injection: 'sql-injection',
  node_knex_sqli_injection: 'sql-injection',
  node_nosqli_injection: 'nosql-injection',
  node_nosqli_js_injection: 'nosql-injection',
  generic_os_command_exec: 'command-injection',
  shelljs_os_command_exec: 'command-injection',
  eval_nodejs: 'dynamic-code-execution',
  eval_require: 'dynamic-code-execution',
  sandbox_code_injection: 'dynamic-code-execution',
  vm2_code_injection: 'dynamic-code-execution',
  vm2_context_injection: 'dynamic-code-execution',
  vm_runincontext_injection: 'dynamic-code-execution',
  vm_runinnewcontext_injection: 'dynamic-code-execution',
  vm_compilefunction_injection: 'dynamic-code-execution',
  vm_code_injection: 'dynamic-code-execution',
  dom_xss: 'cross-site-scripting',
  express_xss: 'cross-site-scripting',
  xss_disable_mustache_escape: 'cross-site-scripting',
  xss_serialize_javascript: 'cross-site-scripting',
  handlebars_safestring: 'cross-site-scripting',
  handlebars_noescape: 'cross-site-scripting',
  squirrelly_autoescape: 'cross-site-scripting',
  express_open_redirect: 'unsafe-redirect',
  express_open_redirect2: 'unsafe-redirect',
  node_ssrf: 'server-side-request-forgery',
  phantom_ssrf: 'server-side-request-forgery',
  playwright_ssrf: 'server-side-request-forgery',
  puppeteer_ssrf: 'server-side-request-forgery',
  wkhtmltoimage_ssrf: 'server-side-request-forgery',
  wkhtmltopdf_ssrf: 'server-side-request-forgery',
  generic_path_traversal: 'path-traversal',
  join_resolve_path_traversal: 'path-traversal',
  express_lfr: 'path-traversal',
  express_lfr_warning: 'path-traversal',
  serializetojs_deserialize: 'unsafe-deserialization',
  node_deserialize: 'unsafe-deserialization',
  yaml_deserialize: 'unsafe-deserialization',
  node_md5: 'weak-cryptography',
  node_sha1: 'weak-cryptography',
  node_aes_ecb: 'weak-cryptography',
  node_aes_noiv: 'weak-cryptography',
  node_weak_crypto: 'weak-cryptography',
  node_timing_attack: 'weak-cryptography',
  node_insecure_random_generator: 'insecure-randomness',
  node_tls_reject: 'insecure-security-configuration',
  node_curl_ssl_verify_disable: 'insecure-security-configuration',
  sequelize_tls: 'insecure-security-configuration',
  sequelize_tls_cert_validation: 'insecure-security-configuration',
  sequelize_weak_tls: 'insecure-security-configuration',
  cookie_session_default: 'insecure-security-configuration',
  cookie_session_no_secure: 'insecure-security-configuration',
  cookie_session_no_samesite: 'insecure-security-configuration',
  cookie_session_no_httponly: 'insecure-security-configuration',
  cookie_session_no_domain: 'insecure-security-configuration',
  cookie_session_no_path: 'insecure-security-configuration',
  cookie_session_no_maxage: 'insecure-security-configuration',
  generic_cors: 'insecure-security-configuration',
  express_cors: 'insecure-security-configuration',
  helmet_feature_disabled: 'insecure-security-configuration',
  express_bodyparser: 'njsscan-dos',
  layer7_object_dos: 'njsscan-dos',
  regex_dos: 'njsscan-dos',
  regex_injection_dos: 'njsscan-dos',
  electron_disable_websecurity: 'njsscan-electron',
  electron_allow_http: 'njsscan-electron',
  electron_blink_integration: 'njsscan-electron',
  electron_nodejs_integration: 'njsscan-electron',
  electron_context_isolation: 'njsscan-electron',
  electron_experimental_features: 'njsscan-electron',
  grpc_insecure_connection: 'njsscan-grpc',
  server_side_template_injection: 'njsscan-ssti',
  node_error_disclosure: 'njsscan-error-disclosure',
  generic_error_disclosure: 'njsscan-error-disclosure',
  hardcoded_passport_secret: 'njsscan-secrets',
  node_password: 'njsscan-secrets',
  node_username: 'njsscan-secrets',
  node_api_key: 'njsscan-secrets',
  node_secret: 'njsscan-secrets',
  node_logic_bypass: 'njsscan-auth',
  generic_header_injection: 'njsscan-headers',
  header_xss_lusca: 'njsscan-headers',
  header_xss_generic: 'njsscan-headers',
  host_header_injection: 'njsscan-headers',
  jwt_exposed_credentials: 'njsscan-jwt',
  jwt_exposed_data: 'njsscan-jwt',
  jwt_express_hardcoded: 'njsscan-jwt',
  hardcoded_jwt_secret: 'njsscan-jwt',
  node_jwt_none_algorithm: 'njsscan-jwt',
  jwt_not_revoked: 'njsscan-jwt',
  buffer_noassert: 'njsscan-memory',
  zip_path_overwrite: 'njsscan-archive',
  zip_path_overwrite2: 'njsscan-archive',
  admzip_path_overwrite: 'njsscan-archive',
  tar_path_overwrite: 'njsscan-archive',
  node_entity_expansion: 'njsscan-xml',
  node_xpath_injection: 'njsscan-xml',
  xxe_expat: 'njsscan-xml',
  node_xxe: 'njsscan-xml',
  xxe_sax: 'njsscan-xml',
  xxe_xml2json: 'njsscan-xml',
};

function defaultToolsDir(overrideDir) {
  return path.resolve(overrideDir || process.env.SECURETRAIL_BENCH_TOOLS_DIR || path.join(os.homedir(), '.cache', 'securetrail-m14-tools'));
}

function existingFile(candidate) {
  return candidate && fs.existsSync(candidate) ? candidate : null;
}

function createLocalCompetitorAdapters(options = {}) {
  const toolsDir = defaultToolsDir(options.toolsDir);
  const exe = process.platform === 'win32' ? '.exe' : '';

  const gitleaksExe = existingFile(path.join(toolsDir, `gitleaks-${pins.tools.gitleaks.version}`, `gitleaks${exe}`));
  const trivyExe = existingFile(path.join(toolsDir, `trivy-${pins.tools.trivy.version}`, `trivy${exe}`));
  const trivyCache = existingFile(path.join(toolsDir, 'trivy-db-cache'));
  const osvExe = existingFile(path.join(toolsDir, `osv-scanner-${pins.tools['osv-scanner'].version}`, `osv-scanner${exe}`));
  const osvCache = existingFile(path.join(toolsDir, 'osv-db-cache'));
  const semgrepExe = existingFile(path.join(toolsDir, `semgrep-${pins.tools['semgrep-ce'].version}`, 'venv', process.platform === 'win32' ? 'Scripts' : 'bin', `semgrep${exe}`));
  const njsRulesYaml = existingFile(path.join(toolsDir, 'njsscan-rules', 'njsscan-sast-combined.yaml'));

  return {
    gitleaks: createExternalCliAdapter({
      id: 'gitleaks',
      name: 'Gitleaks',
      toolId: 'gitleaks',
      executable: gitleaksExe,
      pin: pins.tools.gitleaks,
      versionArgs: ['version'],
      networkMode: 'verified-local-no-network',
      configuration: { offline: true, mode: 'dir-bundled-defaults' },
      acceptedExitCodes: [0, 1],
      argsForScenario: () => ['dir', '--no-banner', '--exit-code', '0', '--report-format', 'json', '--report-path', '-', '.'],
    }),
    semgrepCe: createExternalCliAdapter({
      id: 'semgrep-ce',
      name: 'Semgrep CE',
      toolId: 'semgrep-ce',
      executable: semgrepExe,
      pin: { ...pins.tools['semgrep-ce'], ruleSetVersion: 'njsscan-lgpl3@7cf982f07d1b' },
      versionArgs: ['--version'],
      networkMode: njsRulesYaml ? 'verified-local-no-network' : 'missing-rules',
      configuration: { offline: true, mode: 'local-njsscan-rules' },
      timeoutMs: 45000,
      probeTimeoutMs: 25000,
      acceptedExitCodes: [0],
      ruleMap: NJSSCAN_RULE_MAP,
      environment: {
        SEMGREP_ENABLE_VERSION_CHECK: '0',
        SEMGREP_SEND_METRICS: 'off',
      },
      envForScenario: ({ root }) => ({
        SEMGREP_LOG_FILE: path.join(root, '.semgrep.log'),
        SEMGREP_SETTINGS_FILE: path.join(root, '.semgrep-settings.yml'),
        SEMGREP_VERSION_CACHE_PATH: path.join(root, '.semgrep-version'),
      }),
      argsForScenario: () => ['scan', '--config', njsRulesYaml, '--metrics', 'off', '--no-git-ignore', '--json', '--quiet', '.'],
    }),
    trivySecrets: createExternalCliAdapter({
      id: 'trivy-secrets',
      name: 'Trivy (Secrets)',
      toolId: 'trivy',
      executable: trivyExe,
      pin: { ...pins.tools.trivy, ruleSetVersion: 'builtin-secret-rules@0.76.2', capabilities: ['secrets'] },
      versionArgs: ['--version'],
      networkMode: 'verified-local-no-network',
      configuration: { offline: true, mode: 'fs-secret-offline' },
      acceptedExitCodes: [0],
      argsForScenario: () => ['fs', '--scanners', 'secret', '--offline-scan', '--skip-db-update', '--quiet', '--format', 'json', '.'],
    }),
    trivyDeps: createExternalCliAdapter({
      id: 'trivy-deps',
      name: 'Trivy (Dependencies)',
      toolId: 'trivy',
      executable: trivyExe,
      pin: { ...pins.tools.trivy, ruleSetVersion: 'trivy-db-v2@2026-12-02', capabilities: ['dependencies'] },
      versionArgs: ['--version'],
      networkMode: trivyCache ? 'verified-local-no-network' : 'missing-db',
      configuration: { offline: true, mode: 'fs-vuln-offline', databaseSnapshot: 'trivy-db:2@2026-12-02' },
      timeoutMs: 45000,
      maxBuffer: 16 * 1024 * 1024,
      acceptedExitCodes: [0],
      argsForScenario: () => ['fs', '--scanners', 'vuln', '--offline-scan', '--skip-db-update', '--cache-dir', trivyCache, '--quiet', '--format', 'json', '.'],
    }),
    osvScanner: createExternalCliAdapter({
      id: 'osv-scanner',
      name: 'OSV-Scanner',
      toolId: 'osv-scanner',
      executable: osvExe,
      pin: { ...pins.tools['osv-scanner'], ruleSetVersion: 'osv-all-zip@2026-12-02' },
      versionArgs: ['--version'],
      networkMode: osvCache ? 'verified-local-no-network' : 'missing-db',
      configuration: { offline: true, mode: 'source-offline-zip', databaseSnapshot: 'osv-scalibr-2026-12-02' },
      timeoutMs: 120000,
      maxBuffer: 32 * 1024 * 1024,
      acceptedExitCodes: [0, 1],
      argsForScenario: () => ['scan', 'source', '--offline', '--offline-vulnerabilities', '--local-db-path', osvCache, '--no-ignore', '--format', 'json', '.'],
    }),
  };
}

module.exports = { NJSSCAN_RULE_MAP, createLocalCompetitorAdapters };
