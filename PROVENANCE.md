# Provenance of vendored sources

Both engines are public repositories of juhanimerilehto, vendored here with
their `.git` directories removed. History lives upstream.

| Component | Repository | Commit at vendoring | Licence |
| --- | --- | --- | --- |
| scadawatch 0.3.1 | github.com/juhanimerilehto/scadawatch | `38be794287afdb8cdff03c6ec428fc1cc91b97f7` | MIT |
| artex-lite-hornet v0.1.0 | github.com/juhanimerilehto/artex-lite-hornet | `9cb89e1` (v0.1.0 + docs) | AGPL-3.0 |

Vendored 2026-12-06; the artex-lite-hornet documentation was refreshed to
`9cb89e1` on 2026-12-07. The engine code is identical to the
`894933234b36a8bb67d1754dc593e818c0ef72c9` snapshot first vendored: the commits
between the two pins change only `CHANGELOG.md`, `NOTICE.md`, `README.md` and
`RELEASE_NOTES.md`.

scadawatch upstream has since released 0.4.0 (decoy assessment, hosting
labels). The vendored copy stays at 0.3.1 until the bridge and its fixture are
re-validated against the 0.4.0 `map.json`.

## Local modifications

`scadawatch/` is unmodified.

`artex-lite-hornet/` carries a patch, made for this bridge on 2026-12-06, that
is not in upstream:

| File | Change |
| --- | --- |
| `internal/config/config.go` | `[intel] file` and `[authorization] operator/ref/authorized_at/note` config sections; `IntelPath()`; commented template entries |
| `internal/engine/inteltool.go` (new) | Read-only `scadawatch_evidence` tool serving `targets.json` as unverified leads |
| `internal/engine/inteltool_test.go` (new) | Tests for that tool |
| `internal/engine/engine.go` | `IntelFile` option; offers the tool when it is set |
| `cmd/artex-lite-hornet/run.go` | Prints the authorization attestation in the run banner; passes `IntelFile` |

The patch does not touch the frozen-set scope gate, the command policy, the
approvals or the audit chain.

## Refresh

```sh
git clone https://github.com/juhanimerilehto/scadawatch scadawatch
git clone https://github.com/juhanimerilehto/artex-lite-hornet artex-lite-hornet
rm -rf scadawatch/.git artex-lite-hornet/.git
```

Then re-apply the artex-lite-hornet patch above and run `make test`,
`make fixture` and `make e2e`.
