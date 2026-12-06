# Changelog

All notable changes to scadawatch-artex are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and version numbers, when they exist, follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

No release has been tagged. The `## [Unreleased]` section is the whole history
of this bridge. The two engines it integrates are versioned in their own trees
(see [PROVENANCE.md](PROVENANCE.md)).

## [Unreleased]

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
- `make test` (24 bridge unit tests) and `make e2e` (seven scope/authorization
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
