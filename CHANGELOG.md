# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Changed
- Live checks now run a warning phase, then a verification phase, one host at a time. A disclosed affected version only raises a warning. A host is listed as a candidate only after complete phpinfo matches that version and lacks `memory_hard_limit_percent`. Failed verification discards the host and the scan continues.
- PHP 8.6 and later are classified as at/above the fixed release for CVE-2026-109618 and CVE-2026-109619.

### Improved
- Cap live scans at 90 randomly selected unique hosts by default to prevent large hostname inventories from running indefinitely.
- Add an explicit UI/CLI path to continue through all discovered hosts when needed.
- Tighten phpinfo detection so ordinary pages that mention "PHP Version" and "Core" are not treated as phpinfo.
- UI copy, progress, and filters now distinguish warnings from verified candidates.

### Fixed
- Re-read `/` with a larger cap during verification so homepage phpinfo is not missed after the 8 KB warning-phase cap.
- Follow one same-host phpinfo redirect during verification so `/phpinfo.php` → `/phpinfo.php/` can still be verified.
- Follow `www` to bare-host redirects, and the reverse, so verification can reach phpinfo on the canonical hostname.
- Follow up to eight same-site redirects, check phpinfo under the landed directory, parse text phpinfo, and require a complete Core table before treating the fix marker as absent.
- Show potentially vulnerable hosts separately from confirmed candidates, retry a failed CT source once, and raise the live request timeout to 10 seconds.

## [0.5.0] - 2026-11-14

### Added
- Portable CLI entrypoint ([src/cli.js](src/cli.js)) with `shodan_reconsx`-style Unicode block ASCII banner on `stderr`, `--input`, `--output`, `--format txt|json|csv`, `--passive`, `--all-batches`, `--max-batches`, `--color`/`--no-color`, `--help`, and `--version`.
- Cross-platform shell launchers ([scan.sh](scan.sh) and [scan.ps1](scan.ps1)).
- Async streaming scan API (`POST /api/scans`, `GET /api/scans/:id`, `GET /api/scans/:id/events` SSE, and `POST /api/scans/:id/cancel`) while preserving `/api/lookup`, `/api/progress`, and `/api/health`.
- Modular scanner architecture separating [src/advisories.json](src/advisories.json), [src/classifier.js](src/classifier.js), [src/discovery.js](src/discovery.js), [src/network.js](src/network.js), and [src/probe.js](src/probe.js).
- TLS fallback error capture (`tlsError`) in HTTP probe evidence, partial-result retention on scan cancellation, configurable batch continuation (`stopOnCandidate`, `maxBatches`), and web UI evidence filter pills (`#checks-filter`).
- Cross-platform CI (`Node.js 20`, `22`, `24` + Windows/macOS checks) and tag-driven CD release workflow ([.github/workflows/release.yml](.github/workflows/release.yml)).

### Fixed
- Strict ICANN TLD validation in `normalizeDomain` so invalid suffixes such as `gob.mex` fail fast with HTTP `400`.
- Replaced the legacy SVG image banner in the web UI with the matching Unicode block ASCII banner.
