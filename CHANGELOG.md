# Changelog

All notable changes to scadawatch-artex are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and version numbers, when they exist, follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

No release has been tagged. The `## [Unreleased]` section is the whole history
of this bridge. The two engines it integrates are versioned in their own trees
(see [PROVENANCE.md](PROVENANCE.md)).

## [Unreleased]

### Changed
- Vendored scadawatch updated from 0.3.1 to 0.4.0 (decoy assessment, hosting labels). Bridge tests, scadawatch's 71 tests, the offline fixture and all e2e gates pass.

### Fixed
- `PROVENANCE.md` and the README layout described both engines as private
  repositories; they are public. `PROVENANCE.md` now lists the local
  modifications made to the vendored artex-lite-hornet (the `[intel]` /
  `[authorization]` config, the `scadawatch_evidence` tool and the run-banner
  attestation), as AGPL-3.0 section 5(a) requires.
- Vendored artex-lite-hornet documentation refreshed to upstream `9cb89e1`
  (v0.1.0 plus a docs-only commit; no code changed between the two pins), which
  replaces the links to the old repository name `agentic-cyber-framework-lite`.
- Bridge test count in this changelog corrected from 24 to 25.

The bridge (`bridge/sw2artex.py`, stdlib-only, Python 3.10+) that turns a
scadawatch `map.json` into a scoped, frozen artex-lite-hornet engagement.

### Added
- `sw2artex.py`: reads a scadawatch vulnerability map, applies candidate
  filters (`--min-priority`, `--status`, `--ips`, `--max-hosts`,
  `--include-simulators`), and writes an artex workspace — `artex-lite.toml`,
  `briefing.md`, `targets.json`.
- **Pick-is-authorization** model: the operator picks and locks the target(s)
  (`--list`, `--pick`, default locks the single top-priority host); the
  assertion (operator, timestamp, `--ref`) is stamped into the config and
  `targets.json`. No unattended "pick top P1 and run".
- Evidence delivered through the read-only `scadawatch_evidence` tool, not the
  goal string; all banner- and RDAP-derived text is stripped of control
  characters and newlines and length-capped at the bridge boundary.
- `--mode engagement` (default; lab mode refuses the public scadawatch hosts),
  `--exclude`, `--requests-per-second` (default 1, ICS devices are fragile),
  `--dry-run`, and LLM provider flags.
- `make test` (25 bridge unit tests) and `make e2e` (seven scope/authorization
  gates asserted against the real artex binary over an offline fixture).
- Vendored, pinned copies of scadawatch (MIT) and artex-lite-hornet (AGPL-3.0);
  see [PROVENANCE.md](PROVENANCE.md).

### Finalized for publication
- Root `LICENSE` (AGPL-3.0): the repository aggregates AGPL-3.0 code, so the
  combined work is AGPL-3.0; vendored components keep their own licenses.
- `SECURITY.md`: reporting, the authorization/legal stance, and what counts as
  a bridge vulnerability.
- `.github/workflows/ci.yml`: bridge unit tests (Linux + Windows, Python 3.10
  and 3.13) and the end-to-end gate job.
- `CHANGELOG.md`: this file.
