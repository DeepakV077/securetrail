// Validate the report produced by the current CLI invocation before uploading it.
const { readFileSafe } = require('../dist/utils/filesystem/safeFs');
const { validateSarif210Structure } = require('../dist/reporting');
const { createHash } = require('node:crypto');
const { readFileSync } = require('node:fs');

try {
  const report = readFileSafe(process.argv[2], process.cwd(), 50 * 1024 * 1024);
  if (!report.ok) throw new Error('Unreadable SARIF');
  const document = JSON.parse(report.content);
  if (!validateSarif210Structure(document).valid) {
    throw new Error('Invalid SARIF');
  }
  if (process.argv[3] === '--schema') {
    const AjvDraft04 = require('ajv-draft-04');
    const addFormats = require('ajv-formats');
    const source = readFileSync(require.resolve('../schemas/vendor/sarif-schema-2.1.0.json'));
    if (createHash('sha256').update(source).digest('hex') !==
        'c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e') {
      throw new Error('SARIF schema integrity mismatch');
    }
    const schema = JSON.parse(source);
    const validate = addFormats(new AjvDraft04({ strict: false })).compile(schema);
    if (!validate(document)) throw new Error('SARIF schema mismatch');
  }
} catch {
  console.error('SecureTrail did not produce a valid SARIF report.');
  process.exitCode = 2;
}
