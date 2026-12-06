# ARTEX Lite Hornet: design

Hornet is the full ARTEX Lite agent (planner, worker, tools, browser, command
proxy, store, UI) with one change to the scope boundary: validation happens
once, then the approved set is frozen. This file is the scope model. The rest
of the engine's decisions are in [docs/DESIGN.md](docs/DESIGN.md), updated
where the per-dial gate no longer applies.

Use it only on systems you own or are explicitly authorized to test. Lab mode
is the default posture for anything that is not a written engagement.

## Invariants

1. **Declared once.** `Freeze(ctx, targets)` runs once per gate, at the start
   of `artex-lite-hornet run` (and again inside `engine.Run` if a caller has
   not frozen yet). A second call returns an error and does not change the set.

2. **Resolve, then pin.** Concrete include hosts and the extra `-target`
   values are resolved during `Freeze`. Their addresses are stored on the
   hostname. Include CIDRs are compiled into prefixes. Nothing in that set is
   looked up again.

3. **A refused declaration installs nothing.** If any declared target is
   denied (exclude, lab mode, address trick, outside every include), `Freeze`
   returns the decisions and an error and leaves the gate unfrozen.

4. **In-set dials are ungated.** `DialContext` does not re-run the rule
   checker and does not call DNS. An IP is dialed when `FrozenSet.Contains`
   says so (pinned address or compiled prefix; an exclude prefix wins). A
   hostname is dialed only at the addresses stored for that exact name.

5. **Undeclared stays unreachable.** A hostname that was not listed is
   refused even when it would resolve to an address inside an included CIDR.
   An IP that is not pinned and not inside a compiled include prefix is
   refused. Wildcards (`*.example.com`) do not expand; a name is pinned only
   when it is written in `include` or passed to `Freeze`.

6. **Dial before freeze fails.** `DialContext` returns an error until
   `Freeze` has succeeded.

7. **Lab mode is applied at freeze.** Include rules may only name loopback,
   private, or carrier-grade NAT ranges, or hostnames. Every resolved address
   must be one of those. A public address aborts the freeze. In engagement
   mode the inward check still applies: a hostname included by name is
   refused when it resolves to a loopback, private, or carrier-grade NAT
   address, unless a CIDR include covers that address.

8. **Address tricks are refused at freeze and at dial.** Numeric hosts
   (`2130706433`, `127.1`, `0x7f.0.0.1`), NAT64 (`64:ff9b::/96`), 6to4
   (`2002::/16`), IPv6 zones, and mapped IPv4 are not accepted as names.
   Metadata (`169.254.169.254`), link-local, multicast, and unspecified
   addresses stay out unless a CIDR include names them.

9. **Every outbound path uses the same dialer.** The recorder's HTTP
   transport, the browser's CDP proxy, and the command proxy
   (`HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` for `run_command`) call
   `Gate.DialContext`. Command arguments are also checked before the process
   starts; after freeze that check is membership for known targets. An
   unknown name may be resolved once so a filename is not treated as a host,
   and that answer never authorizes the name and never updates the set.

10. **The planner sees the frozen set.** Its task includes
    `FrozenSummary` (ranges, excluded ranges, and `host -> addresses`).
    Workers are told they may contact only that set.

11. **The sandbox stays the egress boundary.** Frozen-set membership is the
    control inside the process. It is not a substitute for running the
    binary where it cannot route to networks you did not mean to test.

## Where it is wired

| Path | What it calls |
| --- | --- |
| `cmd/artex-lite-hornet run` | `Freeze` once, before the provider is created; prints each decision |
| `engine.Run` | `Freeze` with the include rules if the caller has not frozen yet; logs the decisions |
| `recorder.Client` | `Transport.DialContext = gate.DialContext` |
| `browser.StartProxy` | the same dialer, used by the browser and by `run_command` |
| `cmdpolicy.Check` | `Gate.Check` / `CheckPrefix` on arguments (membership after freeze) |
| planner and worker prompts | the frozen summary injected by the engine |

`scope check` does not freeze. It answers the include/exclude rules so an
operator can see a denial before starting a run.

## Tests

- `internal/scope`: freeze once, pin, no DNS on later dials, undeclared
  refused, lab mode, address tricks, prefix checks, freeze is single-use,
  dial before freeze fails.
- `internal/engine/security_test.go`: the Lite escape suite (canary, numeric
  hosts, redirects, curl, nmap, shells) against a frozen `/32`.
- `internal/engine/frozen_test.go`: a real `engine.Run`. The in-set host is
  fetched on the pinned address and the resolver is not called again. An
  undeclared host is a scope denial and never reaches the listener.
