# ARTEX Lite Hornet: engine design

This file records the decisions the engine depends on. It started as the
ARTEX Lite design (commit `9fa505e`). Hornet keeps those decisions except the
per-dial scope check, which is replaced by the frozen set in
[../DESIGN.md](../DESIGN.md). Each invariant is covered by tests; the security
ones by `internal/engine/security_test.go` and `internal/engine/frozen_test.go`.
The evaluation behind the later ones is the Lite evaluation in [REPORT.md](REPORT.md).

## Shape

- One static Go binary (`CGO_ENABLED=0`), one process, no Docker, no PostgreSQL, no Node.
- Storage: SQLite in WAL mode (`modernc.org/sqlite`, pure Go), one file per workspace.
  Large bodies go to content-addressed files next to it.
- Agent loop kept from ARTEX: planner → intents → one worker → graph write-back,
  with fenced claim / heartbeat / settle / reclaim on intents.

## Invariants

1. **No scope, no run.** An engagement cannot start without at least one include rule.
2. **Deny by default, then freeze.** A target enters the frozen set only if
   it matches an include rule and no exclude rule, and every address it
   resolves to passes the address checks. `Freeze` refuses the whole
   declaration if any of them fails. After that, reachability is membership
   of the frozen set, not a fresh rule check.
3. **Pin once.** `scope.Gate.DialContext` dials the addresses `Freeze`
   recorded for a declared hostname, and dials an IP only when it is inside
   the compiled set. There is no second DNS lookup on an in-set dial, so a
   later resolver answer cannot swap the target. An undeclared name is
   refused without being added.
4. **Never by accident:** cloud metadata, link-local, multicast and unspecified
   addresses are denied unless a CIDR include rule names them explicitly.
   In engagement mode, a hostname that resolves to a loopback, private, or
   carrier-grade NAT address is denied unless a CIDR include rule covers that
   address. Lab mode allows those addresses.
5. **Lab mode** (`mode = "lab"`): include rules may only name loopback, private or
   carrier-grade NAT ranges or hostnames, and every resolved address must be one of those.
6. **Address tricks are refused**: numeric host forms (`2130706433`, `127.1`, `0x7f.0.0.1`),
   IPv6 that embeds a forbidden IPv4 (NAT64 `64:ff9b::/96`, 6to4 `2002::/16`), IPv6 zones.
   CGNAT (`100.64.0.0/10`) counts as inward.
7. **Commands** (`run_command`, `internal/cmdpolicy`) run as an argument list with no shell.
   A built-in deny list in code (shells, interpreters, program runners, destructive and
   system tools, package managers, remote shells, brute forcing, mass scanners) cannot be
   overridden; other programs need the allow list (`[exec] allow` extends it). Every target
   argument (URL, IP, host:port, CIDR, resolvable host) must pass the gate; target-list and
   random-target flags are refused. Commands get a minimal environment (no API keys) with all
   proxy variables pointing at the scope proxy, a timeout, and their output becomes an `exec`
   exchange. Commands run in the workspace's work directory: output-file flags
   (`-o`, `-oA`, `--output`, `-D`, `-c`, `-srd`, ...) may only name relative paths inside
   it, and `..` is refused in any non-URL argument. Lab mode: offered, asked once per
   program. Engagement mode: only with `-allow-shell`, asked every call. Residual risk: a tool that ignores proxy variables and
   discovers new targets itself is limited only by the argument check.
8. **Quiet by default**: `requests_per_second` (default 5 per target host, bursts of 20) paces
   the HTTP tool, the browser proxy and the command proxy.
9. **Full browser** for authenticated testing: the user's installed Chrome/Edge over CDP,
   a dedicated profile, all traffic through an in-process forward proxy that dials via
   the scope gate (`--proxy-server`, `--proxy-bypass-list=<-loopback>`, QUIC off). Exchanges
   are captured from CDP network events, so no MITM certificate authority is needed.
10. **Approval policy** (`internal/guard`): graph writes and GET/HEAD/OPTIONS are allowed;
   other methods are allowed in lab mode and asked in engagement mode ([y]es, [a]lways for
   tool+method+host, [N]o). The first plan always needs the operator's approval.
11. **Findings are verified or rejected.** `report_finding` is accepted only when every
   quote occurs verbatim in its exchange's stored response; there are no unverified candidates.
12. **Local UI** (`internal/ui`): server-rendered with `html/template`, no Node build, no
    inline script. Listens on 127.0.0.1 only; a random per-run token (URL once, then an
    HttpOnly SameSite=Strict cookie); the Host header must be the loopback address it listens
    on (no DNS rebinding); POSTs need a same-origin Origin (or Referer) and a CSRF field; strict
    CSP, `X-Frame-Options: DENY`, `no-store`. Target content is always rendered escaped.
    Approvals and handoffs go to the terminal and the UI at once; the first answer wins, and
    lines typed while nothing was asked are discarded so they cannot answer a later question.
13. **Honest outcomes.** A provider wrapper (`internal/engine/meter.go`) records each reply's
    stop reason and enforces the token budget before every model call. A `refusal` stop or
    an empty reply marks the intent `blocked` with that reason (shown to the planner, in the
    UI and in the report) instead of `done`; a planner refusal ends the run as
    `planner_declined`. A budget stop pauses the current intent, and the next run reopens
    paused intents. A model reply cut off by a dropped connection is re-sent (after 2, 5
    and 15 s; replies are buffered, so the agent never sees half of one); if the provider
    keeps failing, the intent is paused, not blocked.
14. **No duplicate findings.** Workers see the findings already reported, and
    `report_finding` refuses a finding whose evidence uses the same request (method + URL)
    as an existing one unless the worker marks it `distinct`.
15. **Bounded context.** Every turn re-sends the session, so context size is the cost. The
    model sees at most 6,000 bytes of a response or command output (8,000 of a page);
    `http_request` takes `preview` (0: headers and size only) for files it will only
    search. `search_exchange` (RE2 with offsets, one exchange or every stored response whose
    URL contains a string, one per distinct body) and `read_exchange` (a byte range) read
    the store, so large files are not downloaded again. Norma compaction clears old tool
    outputs once a session passes ~60% of `context_tokens` minus the summary reserve
    (default 32,000). `intent_tokens` (default 150,000) caps one worker session: the intent
    ends `exhausted` and the run goes on, so one task cannot spend the whole budget. The
    planner is told not to queue an exhausted task again in the same form.
16. **Workers know what was fetched.** Each worker's task lists the latest recorded
    request per method and URL (up to 40, with exchange id, status and size), so it searches
    a stored spec, bundle or login response instead of requesting it again.
17. **Evidence once per exchange.** The report and the UI group a finding's quotes by
    exchange and show one excerpt that contains every quote, each one marked.
18. **Spend is visible.** Every model call is stored with its node, its input (including
    cache hits, normalized across providers: Anthropic reports cache reads separately) and
    its output; the report, the UI and the run log show calls, input, cached input and
    output per intent and for the planner. Budgets count all input. Local
    decoding (`decode`: base64, base64url, URL, hex, JWT) is an internal tool, so workers do
    not reach for interpreters or approval prompts to read a token.

## Storage and upgrades

The schema version is `PRAGMA user_version`. A new database gets `schema.sql` (always the
latest version); an older one is upgraded on open by the numbered steps in
`store.migrations`, inside one transaction. A database newer than the binary is refused.

## History

The engine was built in ARTEX Lite, in ten steps, each one a squashed commit
on that repository's `main` (#1–#10). Steps 6–10 came from live runs against
OWASP Juice Shop; the write-up is [REPORT.md](REPORT.md). Hornet's own change
is the frozen set in [../DESIGN.md](../DESIGN.md). The first Hornet lab run is
[validation.md](validation.md). Both are listed in
[../CHANGELOG.md](../CHANGELOG.md).
