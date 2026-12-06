# Changelog

All notable changes to ARTEX Lite Hornet are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and version numbers, when they exist, follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

No release has been tagged. The `## [Unreleased]` section is the whole
history of this variant. Draft notes for a possible future v0.1.0 live in
[RELEASE_NOTES.md](RELEASE_NOTES.md) and are not a release.

## [Unreleased]

This tree is ARTEX Lite at `9fa505ebf7fa0d1fac48fee86f555a2b76c9ec7d`, with
the per-dial scope gate replaced by a frozen set. Authorized lab and
engagement use only. The module path is
`github.com/juhanimerilehto/artex-lite-hornet`. The binary is
`artex-lite-hornet`. The config file remains `artex-lite.toml`.

### Added

- Frozen-set scope. `Freeze` runs once at `artex-lite-hornet run` (and inside
  `engine.Run` if the caller has not frozen yet). Declared hosts are resolved
  then and pinned. Include CIDRs become prefixes. Exclude prefixes always
  win. A refused declaration does not install the set.
- `DialContext` is the only outbound dialer for the HTTP transport, the
  browser proxy, and the command proxy. In-set dials do not re-check rules
  and do not re-resolve DNS. Undeclared hosts and addresses are refused.
  `run -target` (repeatable) pins extra hosts, addresses, or CIDRs that
  already match the include rules. `scope check` still answers the rules
  without freezing.
- The planner and worker are shown the frozen summary and told to stay
  inside it. Lab mode, numeric hosts, NAT64, 6to4, metadata, and link-local
  protections still apply while the set is built. Wildcards are not expanded.
- First live lab validation, 4 December 2026, against a local OWASP Juice
  Shop with GLM-5.4. Nine verified findings (5 high, 4 low), an intact audit
  chain across 287 tool calls, `python3` blocked by the built-in deny list,
  and one XXE-bearing `run_command` refused by the command-argument scope
  check. Distilled in [docs/validation.md](docs/validation.md). The run
  paused when the token budget was reached; it is one lab run, not a
  benchmark.

### Changed

- Reachability after a successful `Freeze` is membership of the pinned set,
  not a fresh rule check and DNS lookup on every dial. That is the difference
  from ARTEX Lite. Command policy, operator approvals, the hash-chained
  audit, evidence checks, rate limits, and the local UI are unchanged.

### Security

- A declared hostname cannot be moved by a later DNS answer. A name that was
  not declared cannot be dialed, including one that would resolve inside an
  included CIDR. `DialContext` fails until `Freeze` has succeeded.
