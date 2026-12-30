# Changelog

## 0.2.0-beta.3

### Changed

- Simplified the local filesystem and audit scans: the sequential and parallel modes now share the same reading and analysis steps, and the shared worker pool no longer wraps jobs in a second panic guard.
- With one thread, a file whose analysis fails internally is now skipped and the coverage reported as incomplete, as it already was with several threads; before, the scan stopped early.
- The incident database is created directly with its current schema. Databases written by beta.2 open unchanged; databases from before beta.2 are no longer upgraded and are rejected with a schema version error.

## 0.2.0-beta.2

### Added

- Local incident management using an explicit SQLite database. Import Basset SARIF or JSON Lines reports, list and inspect incidents, and record status, notes and change history. Each incident keeps its origin, its detection and import dates, and the inventory identity when a trusted inventory matched; the same finding from either format is one incident. A report that omits an incident never resolves it, and a resolved incident stays resolved until you reopen it. Reimporting the same finding does not duplicate its incident.
- Project configuration and resource controls for local audits.

### Changed

- Shared bounded worker pool for local filesystem and audit processing, with deterministic reporting.
- Separated CLI orchestration, scan configuration and mutable scan state; simplified report finalization.
- Updated documentation, dependency notices and regression coverage, including the incident lifecycle.

### Limitations

- Incident tracking is local and manual; it does not perform network requests or automatically remediate findings. Import accepts Basset SARIF and JSON Lines reports, not HTML or text. SARIF reports written before this release identify a finding by its location fingerprint, which differs from JSON Lines for non-ASCII text before the match and for matches inside archives.
- This is a public beta. Internal regression results are not evidence of superiority or production-scale detection accuracy.

## 0.2.0-beta.1

See the [release notes](https://github.com/dfc-coder/basset-hunt/releases/tag/v0.2.0-beta.1).
