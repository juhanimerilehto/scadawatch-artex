# Contributing

ARTEX Lite Hornet is an offensive-security tool. Contributions are welcome.
Use it, and any test you add, only against systems you own or are authorized
to test. The license is the GNU Affero General Public License v3.0
([LICENSE](LICENSE)): a modification you distribute, including one you expose
as a network service, stays under that license. [SECURITY.md](SECURITY.md) is
how to report a way around the scope gate. Do not open a public issue for
that.

## Setup

Go 1.26.3 or newer. `go.mod` sets `toolchain go1.26.11`, so an older `go`
command downloads it. No C compiler, Docker, or Node is required. Chrome,
Edge, or Chromium is used by the browser tests when one is installed; those
tests skip otherwise.

```sh
go vet ./...
gofmt -l .                 # must print nothing
go test -race ./...
```

`make build` writes `dist/artex-lite-hornet`. On Windows, `.\build.ps1`
writes `dist\artex-lite-hornet.exe`.

## Rules for changes

- **Invariants first.** If a change touches scope, commands, approvals,
  findings, the audit log, or the UI, read [docs/DESIGN.md](docs/DESIGN.md)
  and [DESIGN.md](DESIGN.md) and keep every invariant. A change that adds a
  way to reach the network or run a program needs a test in the security
  suite that tries to escape it.
- **Deny by default.** New tools start in the strictest approval class.
  Loosening that needs a reason in the pull request.
- **Evidence-backed behaviour.** Engine changes that affect cost or model
  behaviour should say what they are expected to change in a run (tokens,
  calls, findings) and, where possible, show the token-use table from a real
  run before and after.
- **Schema changes** add a numbered step to `store.migrations` and update
  `schema.sql`. Older workspaces must keep opening.
- **Dependencies** stay few: pure Go, no CGO. Pin GitHub Actions by commit
  SHA.
- **Docs stay in agreement.** [README.md](README.md), [NOTICE.md](NOTICE.md),
  and [CHANGELOG.md](CHANGELOG.md) name the same upstreams: Autumn-27,
  BaaRai/ARTEX, ARTEX Lite at `9fa505e`, and Norma. A behavior change belongs
  in the changelog's `[Unreleased]` section.
- **Commits:** one topic per commit, imperative subject. The pull request
  says what and why.

## Changelog and releases

[CHANGELOG.md](CHANGELOG.md) follows Keep a Changelog. Until a version is
tagged, every user-facing change goes under `## [Unreleased]`. Do not invent
a version number in that file.

Cutting a release is a separate decision. Tag `vX.Y.Z` on `main` only when
that release is intended. The workflow in `.github/workflows/release.yml`
builds the binaries, an SPDX SBOM, and `SHA256SUMS.txt` (plus a provenance
attestation on a public repository) and opens a **draft** GitHub release. It
extracts notes from the changelog section whose heading **starts with**
`## ` followed by the tag name, for example `## v0.1.0 - YYYY-MM-DD`. A
bracketed Keep a Changelog heading such as `## [0.1.0]` does not match that
extractor. Move the released items out of `[Unreleased]` under the `## vX.Y.Z`
heading in the same commit as the tag.

[RELEASE_NOTES.md](RELEASE_NOTES.md) is a draft of what a future v0.1.0 might
say. It is not a release, and editing it does not publish one.
