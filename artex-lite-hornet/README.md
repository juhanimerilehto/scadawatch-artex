# ARTEX Lite Hornet

ARTEX Lite Hornet is a single static Go binary for authorized security testing.
A planner queues intents, a worker carries each one out with recorded HTTP, a
real browser, and allow-listed commands, and a finding is kept only when the
stored response contains the evidence quoted for it.

It is the full [ARTEX Lite](https://github.com/juhanimerilehto/artex-lite)
engine (commit `9fa505e`) with one change to the scope boundary: targets are
declared and resolved **once**, then frozen. After that, in-set dials do not
look up DNS again, and a host that was never declared stays unreachable.

> Use it only on systems you own or are explicitly authorized to test, and
> prefer a lab. See [SECURITY.md](SECURITY.md) and [NOTICE.md](NOTICE.md).

## Architecture

The operator approves the first plan and every state-changing request. Inside the
one process, a planner queues intents and a worker runs each one through the
**guard** (command policy, approvals, audit) and the **tools**. Every outbound
connection then passes the **frozen scope gate** — resolved once at `Freeze`,
pinned, deny-by-default, no per-dial DNS — before it can reach a declared target.
Everything is written to one SQLite workspace with a hash-chained audit log.

```mermaid
flowchart TD
    OP(["Operator — approves plan &amp; state-changing requests"])
    OP -. approves .-> PL
    subgraph PROC["one process · one SQLite workspace"]
        direction TB
        PL["Planner<br/>queues intents"]
        WK["Worker<br/>one intent per lease"]
        GD["Guard<br/>policy · approvals · audit"]
        TL["Tools<br/>HTTP · browser · commands"]
        PL -- intents --> WK
        WK -- tool calls --> GD
        GD --> TL
    end
    TL --> SG{{"Frozen scope gate · Freeze()<br/>deny-by-default · pinned · no re-resolution"}}
    SG -- approved dial --> TG[("Target<br/>declared &amp; frozen hosts only")]
    WK -. findings .-> DB[("SQLite workspace<br/>findings · hash-chained audit")]
    GD -. every call .-> DB
    DB --> OUT["Report / local UI<br/>127.0.0.1"]
```

## Technical card

| | |
| --- | --- |
| What | Agentic security-testing tool. One process, one SQLite workspace, pure Go |
| Binary | `artex-lite-hornet` (`CGO_ENABLED=0`, static) |
| Config | `artex-lite.toml` in the workspace. The workspace database is `.artex-lite/workspace.db` |
| Module | `github.com/juhanimerilehto/artex-lite-hornet` |
| Language | Go 1.26.3 (`go` line in `go.mod`). Toolchain `go1.26.11` |
| Runtime | [Norma](https://github.com/BaaRai/Norma) `v0.4.13` (Apache-2.0), imported as `github.com/Autumn-27/norma` |
| Scope | Frozen set: `Freeze` once at start, then membership. No per-dial DNS re-resolution |
| License | GNU Affero General Public License v3.0. See [LICENSE](LICENSE) |
| Status | v0.1.0 (beta). First live lab run: 4 December 2026 |

### Frozen-set scope

The frozen set is enforced in the dialer. The planner is shown that set, and a later prompt cannot add a host to it.

`Freeze` runs once, before any tool dials. It resolves every declared
hostname, pins those addresses, and compiles include CIDRs into prefixes.
Exclude prefixes always win. If any declared target is refused, nothing is
installed and the run does not start. `DialContext` is the only outbound
dialer for the HTTP transport, the browser proxy, and the command proxy:

- an address is dialed only when it was pinned or it sits in a compiled
  include prefix, and it is not excluded;
- a declared hostname is dialed at the addresses recorded at `Freeze`, with
  no second DNS lookup, so a later resolver answer cannot move it;
- a hostname that was never declared is refused, including one that would
  resolve inside an included range. Wildcards such as `*.example.com` are not
  expanded; a name is pinned only when it is listed in `include` or passed
  with `-target`.

`scope check` applies the include and exclude rules without freezing, so a
refusal can be seen before a run. After `Freeze`, dialing uses membership of
the pinned set: a wildcard such as `*.example.com` does not pin every name
under it. Dialing before a successful `Freeze` fails.

The process sandbox is still the network egress boundary. The frozen set is
the guarantee inside the binary. The model API itself is not a test target
and is not sent through this dialer.

Design and invariants: [DESIGN.md](DESIGN.md). The rest of the engine is in
[docs/DESIGN.md](docs/DESIGN.md).

### Runtime

The agent loop is Norma's: a planner session queues intents, one worker runs
each intent under a lease and a token cap, and results are written back to a
SQLite graph. Norma compaction drops old tool output once a session grows
past about 60% of `context_tokens`. A meter records every model call and
checks the token budget before the next one.

Storage is one SQLite file in WAL mode (`modernc.org/sqlite`, pure Go) plus
content-addressed bodies beside it. The local UI is server-rendered
`html/template`. It listens on `127.0.0.1` only.

### Safety model

Five controls stack. None of them is a substitute for authorization.

| Control | What it does |
| --- | --- |
| Frozen set | Declared targets only, pinned at `Freeze`. Lab mode accepts loopback, private, and carrier-grade NAT ranges (and names that resolve there). Numeric hosts, NAT64, 6to4, IPv6 zones, metadata, link-local, and multicast are refused while the set is built. In engagement mode a name that resolves inward is refused unless a CIDR include covers that address |
| Command deny list | `run_command` is an argument vector, not a shell. A built-in deny list (shells, interpreters including `python3`, destructive and system tools, package managers, remote shells, brute-forcing and mass-scan tools) cannot be overridden. `[exec] allow` can add other programs; the deny list still wins. Every argument that names a target is checked against the gate |
| Lab mode and approvals | The first plan always needs the operator. Lab mode allows state-changing HTTP and asks once per external program. Engagement mode asks on every state-changing request, and offers `run_command` only with `-allow-shell`, asked on every call. Answer in the terminal (`y` / `a` / anything else) or in the local UI; the first answer wins |
| Audit chain | Every tool call, allowed or denied, is appended to a hash-chained log. `artex-lite-hornet audit` reprints it and checks the chain |
| Evidence | `report_finding` is accepted only when every quote occurs verbatim in the stored response |

A confirmed way around the frozen set is a vulnerability. Report it as
described in [SECURITY.md](SECURITY.md).

### Command line

```
artex-lite-hornet init     [-dir DIR] [-name NAME] [-mode lab|engagement]
artex-lite-hornet scope check [-config FILE] TARGET...
artex-lite-hornet run      [-config FILE] [-target HOST] [-max-rounds N] [-no-browser] [-headless] [-allow-shell] [-no-ui] [-ui-port N]
artex-lite-hornet findings [-config FILE]
artex-lite-hornet report   [-config FILE] [-o FILE]
artex-lite-hornet audit    [-config FILE]
artex-lite-hornet ui       [-config FILE] [-port N]
artex-lite-hornet doctor   [-config FILE]
artex-lite-hornet version
```

`help`, `-h`, `-help`, and `--help` print the same text. `version`,
`-version`, and `--version` print the build version, OS/arch, and Go version.
`-config` defaults to `artex-lite.toml` in the working directory.

| Flag | Command | Default | Meaning |
| --- | --- | --- | --- |
| `-dir` | `init` | `.` | Workspace directory to create |
| `-name` | `init` | directory name | Engagement name |
| `-mode` | `init` | `engagement` | `lab` or `engagement`. Lab is the right mode for a local target |
| `-config` | all except `init`, `version` | `artex-lite.toml` | Config file |
| `-target` | `run` | none | Extra host, address, or CIDR to pin at `Freeze`. Repeatable. Must already match the include rules. A refused target aborts the run and leaves nothing frozen |
| `-max-rounds` | `run` | `30` | Planner rounds |
| `-no-browser` | `run` | off | Do not offer the browser tools |
| `-headless` | `run` | off | Browser with no window, so there is no operator handoff |
| `-allow-shell` | `run` | off | Engagement mode: offer `run_command` (asked every call). Lab mode offers it either way |
| `-no-ui` | `run` | off | Do not start the local web UI |
| `-ui-port` | `run` | `0` | UI port on `127.0.0.1`. `0` picks a free port |
| `-o` | `report` | stdout | Write the Markdown report to this file |
| `-port` | `ui` | `0` | Port for a read-only UI of a past run |

`scope check` exits `0` when every target is allowed, `3` when any target is
denied, `2` on a usage error, and `1` on any other error. It does not freeze
and it does not start a run.

`audit` prints each tool call and then either `audit chain intact (N calls)`
or an error. `findings` prints id, severity, status, title, and the exchange
ids. `doctor` reports the config, the scope rule counts, whether the API key
variable is set, the database schema version, and which optional tools and
browser it found. It does not download or run them.

### Requirements and build

- Go 1.26.3 or newer. `go.mod` sets `toolchain go1.26.11`, so an older `go`
  command downloads that toolchain.
- A C compiler is not required. Builds set `CGO_ENABLED=0`.
- Chrome, Edge, or Chromium is optional. The browser tools and their tests
  use it when it is installed; the tests skip it otherwise.
- Optional external programs (`nmap`, `httpx`, `nuclei`, `ffuf`, `subfinder`)
  are used only when they are already on `PATH`, and only through
  `run_command`.

```sh
make build        # dist/artex-lite-hornet
make cross        # windows, linux, and darwin; amd64 and arm64
make test         # go test -race ./...
make vet
```

```powershell
.\build.ps1                              # dist\artex-lite-hornet.exe
.\build.ps1 -GOOS linux -GOARCH arm64
```

Release builds are static and reproducible: `-trimpath`, `-buildid=`, and a
version taken from `git describe --tags --always --dirty` (a tag when one
exists, otherwise the commit). The binary's own default, used when that
injection does not run, is `dev`.

CI (`.github/workflows/ci.yml`) runs `go mod verify`, `go vet`, and
`go test -race` on Linux and Windows. On Linux it also checks `gofmt`, runs
`govulncheck`, and runs `make cross`.

### Validation

On 4 December 2026 a lab-mode run against a local OWASP Juice Shop, driven by
GLM-5.4, recorded **9 verified findings** (5 high, 4 low) and an **intact
audit chain across 287 tool calls**. The run paused when the token budget was
reached (24 intents, 2,002,762 tokens). The built-in deny list blocked
`python3` twice. The command-argument scope check refused one `run_command`
that carried an XXE payload aimed at `file:///etc/hostname`, so that command
never ran.

The distilled record is [docs/validation.md](docs/validation.md). It is a
result against a deliberately vulnerable local application, not a claim about
any other target. The earlier ARTEX Lite evaluation, which this engine is
built on, is [docs/REPORT.md](docs/REPORT.md) and is a different set of runs.

## Quick start

A local practice target only:

```sh
docker run --rm -p 3000:3000 bkimminich/juice-shop
```

```sh
artex-lite-hornet init -dir ./juice -name juice -mode lab
```

Edit `juice/artex-lite.toml`. Set `[scope] include` to the hosts you mean to
test (`localhost` and `127.0.0.1` for the lab above), set the goal and the
model, and export the variable named by `api_key_env`.

```sh
artex-lite-hornet doctor -config juice/artex-lite.toml
artex-lite-hornet scope check -config juice/artex-lite.toml localhost 10.0.0.1
artex-lite-hornet run -config juice/artex-lite.toml -target localhost
```

`scope check` prints allow or deny and the reason. With `include` set to
`localhost` only, `localhost` is allowed when it resolves to a loopback
address, and `10.0.0.1` is denied because it is outside that include. Lab
mode also refuses a public address even when an include rule names it.
`run` prints every freeze decision and the pinned set, then starts the
planner. Approve the plan when asked. Ctrl+C pauses the run; `run` again
continues it.

```sh
artex-lite-hornet findings -config juice/artex-lite.toml
artex-lite-hornet report -config juice/artex-lite.toml -o report.md
artex-lite-hornet audit -config juice/artex-lite.toml
artex-lite-hornet ui -config juice/artex-lite.toml
```

If something else on the machine listens on the same port over IPv4,
`127.0.0.1` and `localhost` can be different services. Pin the name that
serves the target.

## Configuration

`init` writes a commented `artex-lite.toml` and refuses to overwrite an
existing one. Unknown keys are rejected.

| Key | Default | Meaning |
| --- | --- | --- |
| `engagement.mode` | `engagement` | `lab`: loopback, private, and CGNAT only. `engagement`: the ranges you include, with a prompt before state-changing HTTP |
| `engagement.goal` | empty | What the planner works toward |
| `scope.include` | none | Host, `*.domain` (that name's subdomains only), IP, or CIDR. At least one rule is required |
| `scope.exclude` | none | Same forms. Exclude always wins |
| `llm.provider` | `anthropic` | `anthropic`, `openai` (any OpenAI-compatible API), or `ollama` |
| `llm.model` | empty | Required before `run` |
| `llm.base_url` | empty | For an OpenAI-compatible endpoint. Ollama defaults to `http://localhost:11434/v1` |
| `llm.api_key_env` | `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` | Name of the environment variable that holds the key. The key is never written to the workspace. Ollama does not need one |
| `budget.task_tokens` | `300000` | Whole engagement. The run pauses at the cap and continues on the next `run` |
| `budget.intent_tokens` | `150000` | One intent. It ends `exhausted` and the run moves on |
| `budget.context_tokens` | `32000` | Older tool output is dropped from the prompt past about 60% of this |
| `budget.intent_turns` | `40` | Model turns per intent |
| `budget.requests_per_second` | `5` | Per target host. Bursts of 20 are allowed |
| `exec.allow` | none | Extra programs for `run_command`. The built-in deny list still wins |

An OpenAI-compatible provider:

```toml
[llm]
provider = "openai"
model = "glm-5.4"
base_url = "https://api.example.com/v1"
api_key_env = "LLM_API_KEY"
```

## What is different from ARTEX Lite

| | ARTEX Lite | Lite Hornet |
| --- | --- | --- |
| When scope is decided | Every dial re-checks the rules and re-resolves DNS | Once, in `Freeze`, before the run starts |
| In-set dials | Rule check, then pin the addresses from that check | Membership of the frozen set; the pinned addresses are reused |
| Hostnames | Re-resolved on each dial, then pinned for that dial | A declared name is dialed at the addresses recorded at `Freeze` |
| Undeclared names | Denied by the per-dial check | Refused. A new name is not accepted because it would resolve inside an included range |
| Lab mode, excludes, address tricks | Applied on every check | Applied while the set is built. A refused declaration does not install the set |

Command policy, operator approvals, the hash-chained audit, evidence checks,
rate limits, and the local UI are the Lite behavior.

## Layout

| Path | Contents |
| --- | --- |
| `cmd/artex-lite-hornet` | CLI |
| `internal/scope` | `Freeze`, the immutable set, `DialContext` |
| `internal/engine` | Planner/worker loop on Norma, tools, prompts |
| `internal/recorder`, `internal/browser` | HTTP capture and the scope proxy |
| `internal/cmdpolicy`, `internal/guard` | Command checks, approvals, audit |
| `internal/store`, `internal/ui`, `internal/report` | SQLite, local UI, Markdown report |
| `DESIGN.md`, `docs/DESIGN.md` | Scope model and engine invariants |
| `docs/validation.md` | Distilled record of the first live lab run |
| `docs/REPORT.md` | The ARTEX Lite evaluation this engine is built on |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports go through
[SECURITY.md](SECURITY.md), not a public issue.

## License and credits

[GNU Affero General Public License v3.0](LICENSE), the same license as ARTEX
and ARTEX Lite. Attribution is [NOTICE.md](NOTICE.md). The short form:

- Original ARTEX by [Autumn-27](https://github.com/Autumn-27). The maintained continuation is [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) at `613ae14b618dca409b1d84e781c285c8cedc5cb0`, AGPL-3.0.
- Direct base: [ARTEX Lite](https://github.com/juhanimerilehto/artex-lite) at `9fa505ebf7fa0d1fac48fee86f555a2b76c9ec7d`, AGPL-3.0.
- Agent runtime: [Norma](https://github.com/BaaRai/Norma) `v0.4.13`, Apache-2.0, copyright 2026 Autumn-27.

The first tagged release is v0.1.0 (beta); notes are in
[RELEASE_NOTES.md](RELEASE_NOTES.md) and the full history in
[CHANGELOG.md](CHANGELOG.md).
