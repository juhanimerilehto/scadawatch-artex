# scadawatch-artex

Seamless integration between [scadawatch] and [ARTEX Lite Hornet]: the
priority results scadawatch produces become a ready-to-run, scoped
artex-lite-hornet engagement.

- **scadawatch** finds internet-exposed ICS/SCADA hosts passively (Shodan +
  vulnerability and exploit feeds) and assigns each host a priority P1-P3.
- **artex-lite-hornet** is an agentic security-testing engine whose targets
  are declared once and frozen; everything it reports must quote evidence
  from a stored response.

The bridge is `bridge/sw2artex.py` (stdlib-only Python). It reads a
scadawatch `map.json`, selects hosts by priority, and writes an artex
workspace:

| File | Content |
| --- | --- |
| `artex-lite.toml` | Validated artex config: `scope.include` = the selected host IPs, `engagement.goal` = a verification briefing built from the scadawatch evidence |
| `briefing.md` | The same intelligence for the operator, with the exact next commands |
| `targets.json` | Machine-readable targets with per-service and per-CVE evidence |

The goal the planner receives carries, per host: protocol/port/transport,
unauthenticated flag, product and version, every CVE with CVSS, EPSS, CISA
KEV, public-exploit and PoC counts (possible-only matches marked "version
unknown"), and scadawatch's own priority reasons. The mission is framed as
non-destructive verification: confirm exposure, confirm unauthenticated
protocol response, confirm version evidence - no exploit execution, no
disruption, no brute force.

## Layout

```
scadawatch/            vendored source (private repo, see PROVENANCE.md)
artex-lite-hornet/     vendored source (private repo, see PROVENANCE.md)
bridge/sw2artex.py     the converter
bridge/test_sw2artex.py  unit tests (pytest)
fixtures/make_scadawatch_fixture.py  offline map.json generator (scadawatch's own test pipeline)
bin/                   built artex-lite-hornet binary (make artex, gitignored)
fixtures/out/          generated fixture data (gitignored)
```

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
python bridge/sw2artex.py data/out/map/runNNNNN -o artex-engagement
artex-lite-hornet scope check -config artex-engagement/artex-lite.toml <ips>
artex-lite-hornet run -config artex-engagement/artex-lite.toml
```

Selection flags: `--min-priority P1|P2|P3` (default P1), `--status
new,changed,escalated`, `--ips`, `--max-hosts`, `--include-simulators`
(simulator-only hosts are skipped by default), `--mode lab|engagement`
(engagement is the default: scadawatch hosts are public devices; lab mode
will refuse them), `--provider/--model/--base-url/--api-key-env` for the LLM,
`--exclude` for scope excludes, `--dry-run` to preview.

## Verify the whole seam offline

```sh
make test          # bridge unit tests (19)
make artex         # build bin/artex-lite-hornet (needs Go >= 1.26.3)
make fixture       # run scadawatch's offline pipeline -> fixtures/out/.../map.json
make e2e           # bridge the fixture, then scope-check it with the real binary
```

`make e2e` asserts five gates with the real artex binary:

1. engagement mode: every selected P1 IP is ALLOWed by `scope check`;
2. lab mode refuses the same public IPs (the safety gate survives the bridge);
3. an undeclared IP is DENied (frozen-set integrity);
4. the generated TOML is accepted by artex's own config loader;
5. an exclude rule rendered by `--exclude` wins over include.

Both vendored engines' own test suites also pass in this workspace:
`cd scadawatch && ../.venv/bin/python -m pytest -q` (64 tests) and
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
licence. Vendored code keeps its own: scadawatch is MIT, artex-lite-hornet
is AGPL-3.0 - see PROVENANCE.md.

[scadawatch]: https://github.com/juhanimerilehto/scadawatch
[ARTEX Lite Hornet]: https://github.com/juhanimerilehto/artex-lite-hornet
