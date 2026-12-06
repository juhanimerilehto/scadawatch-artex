# Notice

ARTEX Lite Hornet is a modified version of **ARTEX Lite**, which is itself
derived from **ARTEX**. The modification is the frozen-set scope model
described in [DESIGN.md](DESIGN.md): targets are declared and resolved once
when an engagement starts, then dialed only from that pinned set. This notice
states the change and keeps the upstream attribution. It is not legal advice.

## License

Hornet is distributed under the GNU Affero General Public License v3.0. The
full text is [LICENSE](LICENSE). There is no warranty.

The license is the same one ARTEX and ARTEX Lite use. If you modify this
program and users interact with your version remotely over a computer network,
section 13 of the AGPL requires you to offer those users the corresponding
source of that version. The local UI in this tree listens on `127.0.0.1`
only; that does not remove the obligation for a modified version you expose
beyond the machine it runs on.

## Upstream

These four attributions are the ones [README.md](README.md) repeats. Keep them
in agreement.

- **Original ARTEX.** Written by [Autumn-27](https://github.com/Autumn-27).
  The original repository path was `github.com/Autumn-27/artex`. That
  repository is no longer public; the maintained continuation says so and
  points at the author profile rather than a clone URL.
- **Maintained ARTEX.** [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX)
  (`github.com/baarai/artex`), commit
  `613ae14b618dca409b1d84e781c285c8cedc5cb0` (short `613ae14`), AGPL-3.0.
  This is the snapshot ARTEX Lite names as the source of its rebuild.
  GitHub treats the owner and repository names as case-insensitive;
  `BaaRai/ARTEX` is the form that repository uses in its own README.
- **Direct base of this tree.** ARTEX Lite by
  [juhanimerilehto](https://github.com/juhanimerilehto/agentic-cyber-framework-lite),
  commit `9fa505ebf7fa0d1fac48fee86f555a2b76c9ec7d` (short `9fa505e`),
  AGPL-3.0. Hornet is that tree with the per-dial scope gate replaced.
- **Agent runtime.** [Norma](https://github.com/BaaRai/Norma), Apache License
  2.0, copyright 2026 Autumn-27 (as stated in that version's license
  appendix). `go.mod` requires `github.com/Autumn-27/norma v0.4.11` and
  replaces it with `github.com/BaaRai/Norma v0.4.13`, which is the code this
  module builds against. Norma's license is not rewritten by the AGPL notice
  above. Keep the Apache License 2.0 text and its copyright with any
  redistribution that includes Norma.

## Ported design

The intent claim protocol in `internal/store/exploration.go` is ported from
ARTEX `db/exploration.go` (`ClaimIntentToken`, `HeartbeatIntentClaim`,
`SettleIntentClaim`). The comment at the top of that file says so. ARTEX Lite
carried the same comment; Hornet keeps it.

## Intended use

ARTEX Lite Hornet is for security testing of systems you own or are explicitly
authorized to test: your own lab, your organization's assets with written
permission, or a bug bounty or vulnerability disclosure program inside its
published rules. The tool refuses to run without a scope, and it denies
targets outside the frozen set. You remain responsible for staying inside
your authorization and the law. [SECURITY.md](SECURITY.md) is the operational
statement of that limit.
