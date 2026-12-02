# External feedback regression corpus

`fixtures-v1.js` contains safe synthetic approximations of the LearnFlow/Next.js/Supabase and Flask/Python observations supplied in the M14 review request. It does not include private repository files or valid credentials. No Python or JavaScript fixture is executed; the files are only read by SecureTrail scanners.

The feedback assertions are intentionally separate from the frozen accuracy corpus. The reviewer-specific claims remain `REQUIRES ADDITIONAL EVIDENCE` unless the original sanitized finding identity, exact file context, scanner options and report are available. Python-only SAST observations are marked `UNSUPPORTED` because SecureTrail does not claim Python SAST support. Synthetic controls demonstrate scanner behavior on these minimal examples; they do not validate the original private repositories.

## Reproduce published-versus-development scan

The published package is installed from the npm tarball into an isolated temporary prefix with production dependencies only. Confirm the tarball SHA-512 against npm's `dist.integrity` before scanning. The development CLI must be built from the reviewed checkout.

```powershell
npm.cmd pack securetrail@1.2.1 --pack-destination $env:TEMP\securetrail-published
npm.cmd install --omit=dev --ignore-scripts --prefix $env:TEMP\securetrail-published-env $env:TEMP\securetrail-published\securetrail-1.2.1.tgz
npm.cmd run build
node benchmarks/feedback/run-v1.js --published-cli $env:TEMP\securetrail-published-env\node_modules\securetrail\dist\cli.js --development-cli dist\cli.js --package-tarball $env:TEMP\securetrail-published\securetrail-1.2.1.tgz
```

The harness makes four local offline scanner invocations for each build, plus isolated Python-only environment/SAST/dependency probes, using fixed argument arrays and `execFile`; it does not invoke a shell. It writes a sanitized result artifact to `results/regression-v1-final3.json`; earlier combined-tree runs are retained with their original names. Findings are reduced to rule ID, scanner, severity/confidence, relative file, line, stable fingerprint and a digest of remediation text. Raw source, evidence, paths outside the fixture root, and finding prose are not copied to results. Output creation is no-overwrite.

Every report row records the published and development outcome, invocation, finding identity, scanner coverage, positive/negative synthetic controls, severity/confidence expectations, disposition and future milestone. `status` applies to the synthetic analogue only. The reviewer-specific claims remain unconfirmed without the original sanitized project context; do not treat a matching synthetic case as proof that a reviewer’s private project reproduced the same result.

The environment scan reports only supported files. Python SAST cases are explicitly unsupported and do not count as clean results. Dependency checks run offline, so unavailable advisory data remains incomplete rather than a zero-vulnerability result.
