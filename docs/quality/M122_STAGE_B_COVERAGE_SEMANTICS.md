# SecureTrail M12.2 Stage B — Coverage & Exclusion Semantics

`ScanCoverageSummary` (`src/core/engine/scanContext.ts`) and `ScanEngine` (`src/core/engine/scanEngine.ts`) account for every discovered filesystem entry during traversal and scanning:

| Field | Meaning |
| --- | --- |
| `discoveredFiles` | Total files encountered (`analyzedFiles + unsupportedFiles + excludedFiles + generatedFilesSkipped + binaryFilesSkipped + oversizedFilesSkipped + readFailures`). |
| `analyzedFiles` | Files accepted and analyzed by active scanners. |
| `unsupportedFiles` | Discovered text files outside active scanner file extensions/names (omitted when `0`). |
| `excludedFiles` | Files excluded by `.securetrailignore`, `excludeDirs`, or default exclude directories. |
| `binaryFilesSkipped` | Files skipped by binary extension or binary magic-byte / NUL-byte classification. |
| `generatedFilesSkipped` | Minified, bundled, chunked, sourcemap, or `.tsbuildinfo` artifacts skipped by default. |
| `oversizedFilesSkipped` | Files exceeding `maxFileSizeBytes`. |
| `readFailures` | Files or directories that could not be read due to permissions or I/O errors. |
| `excludedDirsMatched` | Relative POSIX paths of matched excluded directories (omitted when empty). |
| `isComplete` | `true` only when `overallStatus === 'success'` (no failed, timed-out, cancelled, or partial scanners, no read/permission/truncation/unsupported-encoding/max-file failures). |

## Reporter Surfacing

- **Terminal (`terminalReporter.ts`)**: Prints `discovered`, `analyzed`, `excluded`, `binarySkipped`, `generatedSkipped`, `oversizedSkipped`, `unsupported`, and `readFailures`.
- **JSON (`jsonReporter.ts`)**: Preserves the full `scan.coverage` object.
- **SARIF 2.1.0 (`sarifReporter.ts`)**: Attaches `coverage` to `runs[0].invocations[0].properties.coverage` and emits a `toolExecutionNotifications` summary whenever exclusions, skipped files, read failures, or incomplete coverage occur.
