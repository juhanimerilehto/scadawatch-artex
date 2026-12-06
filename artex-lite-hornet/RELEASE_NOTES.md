# Release notes (draft)

**Draft for a future v0.1.0. This is not a release.** No git tag exists, and
no GitHub release should be published from this file. When a version is cut,
move the matching items from [CHANGELOG.md](CHANGELOG.md) under a heading the
release workflow can see (`## v0.1.0 - YYYY-MM-DD`), and replace this draft
with the text you actually ship.

## ARTEX Lite Hornet v0.1.0

ARTEX Lite Hornet is a complete, buildable variant of
[ARTEX Lite](https://github.com/juhanimerilehto/agentic-cyber-framework-lite)
at commit `9fa505ebf7fa0d1fac48fee86f555a2b76c9ec7d`. It is one static Go
binary (`artex-lite-hornet`) that plans and runs an authorized security test
and stores every result with the evidence that supports it.

Hornet keeps the Lite engine and replaces the per-dial scope gate with a
**frozen set**. Scope is declared and resolved once, in `Freeze`, before the
run starts. In-set targets are dialed at the addresses pinned then, with no
further DNS. A host that was never declared is refused, including one that
would resolve inside an included range. A refused declaration installs
nothing. The HTTP transport, the browser proxy, and the command proxy all
dial through `scope.Gate.DialContext`.

The rest of the safety model is the Lite behavior:

- a built-in command deny list that configuration cannot turn off (shells,
  interpreters, destructive tools, package managers, remote shells, brute
  forcing);
- lab mode limited to loopback, private, and carrier-grade NAT, with
  state-changing HTTP allowed there and asked in engagement mode;
- operator approval of the first plan, of external programs, and of
  state-changing requests in engagement mode;
- a hash-chained audit log of every tool call, checked by
  `artex-lite-hornet audit`;
- findings accepted only when every quote is in the stored response.

### First live lab run

On 4 December 2026 a lab-mode engagement against a local OWASP Juice Shop,
driven by GLM-5.4, produced 9 verified findings (5 high, 4 low) and kept an
intact audit chain across 287 tool calls. The deny list blocked `python3`
twice. The command-argument scope check refused one `run_command` carrying an
XXE payload aimed at `file:///etc/hostname`, so the command did not run. The
run paused when the token budget was reached (24 intents, 2,002,762 tokens).
The distilled record is [docs/validation.md](docs/validation.md). This is one
lab run against a deliberately vulnerable application.

### Build

Go 1.26.3 or newer (`toolchain go1.26.11` in `go.mod`).

```sh
make build        # dist/artex-lite-hornet
make cross        # windows, linux, darwin; amd64 and arm64
```

```powershell
.\build.ps1       # dist\artex-lite-hornet.exe
```

Builds are static (`CGO_ENABLED=0`) and reproducible (`-trimpath`, no build
id). `make build` and `build.ps1` set the version from
`git describe --tags --always --dirty`. The binary's own default, used when
that injection does not run, is `dev`.

### License

GNU Affero General Public License v3.0, the same license as ARTEX and ARTEX
Lite. Credits: original ARTEX by Autumn-27; maintained continuation
BaaRai/ARTEX at `613ae14b618dca409b1d84e781c285c8cedc5cb0`; this tree based on
ARTEX Lite at `9fa505e`; agent runtime Norma v0.4.13 (Apache-2.0). See
[NOTICE.md](NOTICE.md).

Use it only on systems you own or are explicitly authorized to test.
