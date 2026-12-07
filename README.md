# scadawatch-artex

Seamless integration between [scadawatch] and [ARTEX Lite Hornet]: the
priority results scadawatch produces become a ready-to-run, scoped
artex-lite-hornet engagement.

- **scadawatch** finds internet-exposed ICS/SCADA hosts passively (Shodan +
  vulnerability and exploit feeds) and assigns each host a priority P1-P3.
- **artex-lite-hornet** is an agentic security-testing engine whose targets
  are declared once and frozen; everything it reports must quote evidence
  from a stored response.

> ⚠️ **scadawatch is passive; this bridge is not.** The engagement it generates
> actively contacts the target hosts. scadawatch priority is a *detection
> signal, not authorization*. Run this only against systems you own or are
> explicitly authorized to test — in Finland, connecting to someone else's
> system without permission is an offence (rikoslaki 38:8) whatever your
> intent. Read [SECURITY.md](SECURITY.md) before you pick a target.

The bridge is `bridge/sw2artex.py` (stdlib-only Python). It reads a
scadawatch `map.json`, lets an operator **pick and lock** the target(s), and
writes an artex workspace:

| File | Content |
| --- | --- |
| `artex-lite.toml` | Validated artex config: `scope.include` = the locked host IP(s), a short `engagement.goal`, an `[intel]` pointer to `targets.json`, and an `[authorization]` attestation |
| `briefing.md` | The same intelligence for the operator, with the exact next commands |
| `targets.json` | Machine-readable targets with per-service and per-CVE evidence, read by artex's `scadawatch_evidence` tool |

### Picking is the authorization step

scadawatch priority says what is *worth* testing; it never says what you are
*allowed* to test. The bridge keeps those apart. Candidate filters
(`--min-priority`, `--status`, `--ips`, `--max-hosts`, `--include-simulators`)
shape the list; the **pick** locks the scope and is the operator asserting
authorization for those hosts:

- default: lock the single highest-priority candidate;
- `--list`: show the candidates and choose interactively;
- `--pick 1,192.0.2.11` / `--pick all`: choose non-interactively.

The assertion - operator (`--operator`, defaults to the current user),
timestamp, optional `--ref` - is stamped into `[authorization]` in the config
and into `targets.json`, and echoed in the run banner and run log. The bridge
cannot verify authorization; that stays with you. This model assumes a human
does the picking - there is deliberately no unattended "pick top P1 and run".

### Evidence lives in a tool, not the goal

The goal is short and tells the planner to call the read-only
`scadawatch_evidence` tool for each host's services and CVEs (protocol/port,
unauthenticated flag, product/version, CVSS/EPSS/KEV, public-exploit and PoC
counts). The tool labels its output as unverified third-party leads to confirm
against a recorded response - not evidence and not authorization. Keeping the
evidence out of the goal string also closes the banner-injection path: all
banner- and RDAP-derived text is stripped of control characters and newlines
and length-capped at the bridge boundary before it reaches artex. The mission
stays non-destructive verification: confirm exposure, confirm unauthenticated
protocol response, confirm version evidence - no exploit execution, no
disruption, no brute force.

## Layout

```
scadawatch/            vendored scadawatch 0.4.0, unmodified (see PROVENANCE.md)
artex-lite-hornet/     vendored artex-lite-hornet v0.1.0 + the bridge's intel/authorization patch (see PROVENANCE.md)
bridge/sw2artex.py     the converter
bridge/test_sw2artex.py  unit tests (pytest)
fixtures/make_scadawatch_fixture.py  offline map.json generator (scadawatch's own test pipeline)
bin/                   built artex-lite-hornet binary (make artex, gitignored)
fixtures/out/          generated fixture data (gitignored)
```

A step-by-step operator walkthrough with a pipeline diagram is in
[`docs/RUNBOOK.md`](docs/RUNBOOK.md).

## Pipeline

```
scadawatch run/map  ->  data/out/map/runNNNNN/map.json
        |
        v  sw2artex.py --min-priority P1
artex-engagement/artex-lite.toml  + briefing.md + targets.json
        |
        v  artex-lite-hornet run -config artex-engagement/artex-lite.toml
frozen-set engagement against exactly the priority hosts
```

## Usage

Real work (scadawatch side needs SHODAN_API_KEY; artex side needs an LLM key
in the env var the config names):

```sh
scadawatch run                                   # produces data/out/map/runNNNNN/map.json
python bridge/sw2artex.py data/out/map/runNNNNN -o artex-engagement --operator you --ref ENG-123
artex-lite-hornet scope check -config artex-engagement/artex-lite.toml <ips>
artex-lite-hornet run -config artex-engagement/artex-lite.toml
```

Candidate + pick flags: `--min-priority P1|P2|P3` (default P1), `--status
new,changed,escalated`, `--ips`, `--max-hosts`, `--include-simulators`
(simulator-only hosts are skipped by default); `--list` / `--pick` to choose
(default locks the single top host). Authorization: `--operator`, `--ref`.
Mode: `--mode lab|engagement` (engagement is the default: scadawatch hosts are
public devices; lab mode will refuse them). LLM:
`--provider/--model/--base-url/--api-key-env`. Also `--requests-per-second`
(default 1, ICS devices are fragile), `--exclude` for scope excludes,
`--dry-run` to preview.

## Verify the whole seam offline

```sh
make test          # bridge unit tests (25)
make artex         # build bin/artex-lite-hornet (needs Go >= 1.26.3)
make fixture       # run scadawatch's offline pipeline -> fixtures/out/.../map.json
make e2e           # bridge the fixture, then scope-check it with the real binary
```

`make e2e` asserts seven gates with the real artex binary:

1. engagement mode: every locked P1 IP is ALLOWed by `scope check`;
2. lab mode refuses the same public IPs (the safety gate survives the bridge);
3. an undeclared IP is DENied (frozen-set integrity);
4. the generated TOML is accepted by artex's own config loader;
5. an exclude rule rendered by `--exclude` wins over include;
6. the default pick locks exactly the single highest-priority host (the second P1 is DENied);
7. the engagement carries the `[intel]` pointer and the `[authorization]` attestation.

Both vendored engines' own test suites also pass in this workspace:
`cd scadawatch && ../.venv/bin/python -m pytest -q` (71 tests) and
`cd artex-lite-hornet && go test ./...` (all packages, including the frozen
engine run and the escape suite).

## Safety

scadawatch is passive; this bridge is not - the engagement it generates
contacts the hosts. Run it only against systems you own or are explicitly
authorized to test. artex asks for approval before any state-changing
request in engagement mode, keeps a hash-chained audit log, and only accepts
findings whose evidence quotes the stored response. The generated goal
forbids exploit execution and disruption; scadawatch priorities are
detection signals, not authorization.

## Licence

The bridge (`bridge/`, `fixtures/`, root docs) ships under the repository
licence: **AGPL-3.0** ([LICENSE](LICENSE)). The repository aggregates AGPL-3.0
code, so the combined work is AGPL-3.0. Vendored code keeps its own: scadawatch
is MIT, artex-lite-hornet is AGPL-3.0 - see [PROVENANCE.md](PROVENANCE.md).

[scadawatch]: https://github.com/juhanimerilehto/scadawatch
[ARTEX Lite Hornet]: https://github.com/juhanimerilehto/artex-lite-hornet
