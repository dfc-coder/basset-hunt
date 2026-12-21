# Changelog

## 0.2.0-beta.2

### Added

- Local incident management using an explicit SQLite database. Import Basset SARIF reports, list and inspect incidents, and record status, owner, notes and change history. Reimporting the same finding does not duplicate its incident.
- Project configuration and resource controls for local audits.

### Changed

- Shared bounded worker pool for local filesystem and audit processing, with deterministic reporting.
- Separated CLI orchestration, scan configuration and mutable scan state; simplified report finalization.
- Updated documentation, dependency notices and regression coverage, including the incident lifecycle.

### Limitations

- Incident tracking is local and manual; it does not perform network requests or automatically remediate findings. Import currently accepts supported Basset SARIF reports.
- This is a public beta. Internal regression results are not evidence of superiority or production-scale detection accuracy.

## 0.2.0-beta.1

See the [release notes](https://github.com/dfc-coder/basset-hunt/releases/tag/v0.2.0-beta.1).
