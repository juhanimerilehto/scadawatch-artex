#!/usr/bin/env python3
"""sw2artex — turn scadawatch priority results into an artex-lite-hornet engagement.

Reads a scadawatch vulnerability map (map.json from `scadawatch map`) and writes
an artex-lite-hornet workspace directory containing:

  artex-lite.toml  validated config: scope.include = the selected host IPs,
                   engagement.goal = a planner briefing built from the
                   scadawatch evidence (protocols, ports, CVEs, KEV/EPSS,
                   public exploits, priorities)
  briefing.md      the same intelligence as an operator-readable document,
                   with the exact next commands to run
  targets.json     machine-readable selected targets with their evidence

Selection: hosts whose priority is at least --min-priority (P1 default).
Hosts whose every service is flagged as a simulator are skipped unless
--include-simulators is given. With --status, only services in those states
are briefed.

The generated engagement is engagement mode by default: scadawatch finds real
internet-facing devices. Running it is only for systems you own or are
explicitly authorized to test; artex will ask for approval before any
state-changing request. --mode lab exists for ranges artex accepts in lab mode.

Stdlib only. Python 3.10+.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PRIORITY_ORDER = {"P1": 1, "P2": 2, "P3": 3}

STATUS_VALUES = {"new", "changed", "escalated", "unchanged"}

DEFAULT_GOAL_HEAD = (
    "Verify the reported exposure of {n} internet-facing ICS host(s) identified by "
    "scadawatch run {run} (scope {scope}). For each host: confirm the reported service is "
    "reachable and matches the banner; where an unauthenticated protocol is reported, confirm "
    "the protocol responds without authentication, without changing state; where a CVE is "
    "reported, confirm the version evidence and stop there - do not run exploit code, do not "
    "attempt disruption or brute force. Report each confirmed or refuted finding with quoted "
    "evidence from the stored response."
)

BRIEFING_HEADER = """# scadawatch -> artex-lite-hornet briefing

- scadawatch run: **{run}** (scope `{scope}`, generated {generated}, scadawatch {version})
- Selection: priority {sel}; {n} host(s)
- Mode: **{mode}**{mode_note}

> Test only systems you own or are explicitly authorized to test.
> scadawatch never contacted these hosts; this engagement will. artex asks
> for approval before any state-changing request in engagement mode.
"""


def toml_str(s: str) -> str:
    """Encode s as a TOML basic string."""
    out = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20:
            out.append(f"\\u{ord(ch):04X}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def _fmt(x, spec: str = "") -> str:
    return ("{:" + spec + "}").format(x) if x is not None else "?"


def _cve_line(c: dict) -> str:
    marks = []
    if c.get("cvss") is not None:
        marks.append(f"CVSS {_fmt(c['cvss'], '.1f')}")
    if c.get("epss") is not None:
        marks.append(f"EPSS {_fmt(c['epss'], '.2f')}")
    if c.get("kev"):
        marks.append("CISA KEV")
    if c.get("exploit_count"):
        marks.append(f"{c['exploit_count']} public exploit(s)")
    if c.get("poc_count"):
        marks.append(f"{c['poc_count']} GitHub PoC repo(s), unverified")
    base = f"{c['cve']}"
    if c.get("match") == "product_only":
        base += " (possible: version unknown)"
    return f"{base} - {', '.join(marks)}" if marks else base


def service_line(s: dict) -> str:
    parts = [f"{s['protocol']}/{s['port']}/{s['transport']}"]
    if s.get("unauthenticated"):
        parts.append("unauthenticated")
    ident = " ".join(x for x in (s.get("product"), s.get("version")) if x)
    if ident:
        parts.append(ident)
    dev = s.get("device") or {}
    if dev.get("simulator"):
        parts.append("simulator")
    line = " ".join(parts)
    if s.get("status") and s["status"] != "unchanged":
        line += f" [{s['status']}]"
    return line


def host_evidence(h: dict) -> dict:
    """Compact evidence record for targets.json and the goal text."""
    cves: dict[str, dict] = {}
    for s in h["services"]:
        for c in s["cves"]:
            if c.get("match") == "product_only":
                continue
            cves.setdefault(c["cve"], c)
    return {
        "ip": h["ip"],
        "priority": h["priority"],
        "org": h.get("org"),
        "asn": h.get("asn"),
        "country": h.get("country"),
        "hostnames": h.get("hostnames", []),
        "services": [
            {
                "port": s["port"], "transport": s["transport"], "protocol": s["protocol"],
                "unauthenticated": s.get("unauthenticated", False),
                "product": s.get("product"), "version": s.get("version"),
                "confidence": s.get("confidence"), "status": s.get("status"),
                "priority": s.get("priority"), "reasons": s.get("reasons"),
                "simulator": bool((s.get("device") or {}).get("simulator")),
            } for s in h["services"]
        ],
        "cves": [
            {"cve": c["cve"], "cvss": c.get("cvss"), "epss": c.get("epss"),
             "kev": bool(c.get("kev")), "exploit_count": c.get("exploit_count", 0),
             "poc_count": c.get("poc_count", 0)}
            for c in cves.values()
        ],
        "summary": h.get("summary", {}),
    }


def goal_host_block(h: dict) -> str:
    lines = [f"- {h['ip']} ({h['priority']})"]
    for s in h["services"]:
        lines.append(f"  - {service_line(s)}")
    seen: set[str] = set()
    cve_lines = []
    for s in h["services"]:
        for c in s["cves"]:
            if c["cve"] in seen:
                continue
            if c.get("match") == "product_only":
                # a confirmed match elsewhere on the host wins over the possible one
                confirmed = any(x["cve"] == c["cve"] and x.get("match") != "product_only"
                                for x2 in h["services"] for x in x2["cves"])
                if confirmed:
                    continue
            seen.add(c["cve"])
            cve_lines.append(f"  - {_cve_line(c)}")
    if cve_lines:
        lines.append("  - reported vulnerabilities:")
        lines.extend(cve_lines)
    for s in h["services"]:
        if s.get("reasons"):
            lines.append(f"  - scadawatch reason: {s['reasons']}")
    return "\n".join(lines)


def build_goal(meta: dict, hosts: list[dict]) -> str:
    head = DEFAULT_GOAL_HEAD.format(
        n=len(hosts), run=meta.get("run_id", "?"), scope=meta.get("scope") or "?")
    blocks = [goal_host_block(h) for h in hosts]
    return head + "\n\nTargets, highest priority first:\n" + "\n".join(blocks)


def briefing(meta: dict, hosts: list[dict], ev: list[dict], mode: str, sel: str,
             out_dir: Path, config_name: str) -> str:
    mode_note = (" (scadawatch hosts are public addresses; artex only accepts them in "
                 "engagement mode)" if mode != "lab" else
                 " (lab mode: only loopback/private/CGNAT targets are accepted)")
    lines = [BRIEFING_HEADER.format(run=meta.get("run_id", "?"), scope=meta.get("scope") or "?",
                                    generated=meta.get("generated", "?"),
                                    version=meta.get("version", "?"), sel=sel, n=len(hosts),
                                    mode=mode, mode_note=mode_note)]
    lines.append("")
    for h, e in zip(hosts, ev):
        lines.append(f"## {h['ip']} - {h['priority']}")
        lines.append("")
        org = f"{h.get('org') or '?'} ({h.get('asn') or '?'}), {h.get('country') or '?'}"
        lines.append(f"- Owner: {org}")
        if h.get("hostnames"):
            lines.append(f"- Hostnames: {', '.join(h['hostnames'])}")
        su = h.get("summary", {})
        lines.append(
            f"- Signals: {su.get('kev', 0)} KEV CVE(s), {su.get('cves_with_exploit', 0)} CVE(s) "
            f"with public exploit, max CVSS {_fmt(su.get('max_cvss'), '.1f')}, "
            f"max EPSS {_fmt(su.get('max_epss'), '.2f')}")
        lines.append("- Services:")
        for s in h["services"]:
            lines.append(f"  - {service_line(s)} - {s.get('reasons') or 'no priority reason'}")
        if e["cves"]:
            lines.append("- Vulnerabilities:")
            for c in e["cves"]:
                lines.append(f"  - {_cve_line(c)}")
        lines.append("")
    lines.append("## Run it")
    lines.append("")
    lines.append("```")
    lines.append(f"artex-lite-hornet run -config {config_name}")
    lines.append("```")
    lines.append("")
    lines.append(f"Generated files: `{config_name}`, `briefing.md`, `targets.json` in `{out_dir}`.")
    lines.append("")
    return "\n".join(lines)


def render_toml(name: str, mode: str, goal: str, include: list[str], exclude: list[str],
                provider: str, model: str, base_url: str, api_key_env: str,
                max_hosts: int | None) -> str:
    excl = exclude if exclude else []
    llm = [f"provider = {toml_str(provider)}"]
    if model:
        llm.append(f"model = {toml_str(model)}")
    if base_url:
        llm.append(f"base_url = {toml_str(base_url)}")
    if api_key_env:
        llm.append(f"api_key_env = {toml_str(api_key_env)}")
    return f"""# artex-lite-hornet engagement generated by sw2artex.
# Source: scadawatch map (priority hosts). Test only systems you own or are
# explicitly authorized to test. Keys are never stored in this file.

[engagement]
name = {toml_str(name)}
mode = {toml_str(mode)}
goal = {toml_str(goal)}

[scope]
# Frozen at the first `run`: exactly the scadawatch priority hosts below.
include = [{", ".join(toml_str(i) for i in include)}]
exclude = [{", ".join(toml_str(i) for i in excl)}]

[llm]
{chr(10).join(llm)}

[budget]
# defaults; see artex-lite-hornet README
task_tokens = 300000
intent_tokens = 150000
context_tokens = 32000
intent_turns = {max((40, 8 * max_hosts)) if max_hosts else 40}
requests_per_second = 5

[exec]
allow = []
"""


def select_hosts(map_data: dict, min_priority: str, statuses: set[str] | None,
                 include_simulators: bool, ips: set[str] | None,
                 max_hosts: int | None) -> list[dict]:
    limit = PRIORITY_ORDER.get(min_priority, 3)
    hosts = []
    for h in map_data.get("hosts", []):
        if PRIORITY_ORDER.get(h.get("priority"), 9) > limit:
            continue
        if ips and h["ip"] not in ips:
            continue
        services = h.get("services", [])
        if statuses:
            services = [s for s in services if s.get("status") in statuses]
        if not include_simulators:
            non_sim = [s for s in services if not (s.get("device") or {}).get("simulator")]
            if not non_sim:
                continue
            services = non_sim
        if not services:
            continue
        h = dict(h)
        h["services"] = services
        hosts.append(h)
    if max_hosts is not None:
        hosts = hosts[:max_hosts]
    return hosts


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        prog="sw2artex",
        description="Generate an artex-lite-hornet engagement from scadawatch priority results.")
    p.add_argument("map", help="scadawatch map.json (or the run directory that contains it)")
    p.add_argument("-o", "--out", default="artex-engagement", help="output workspace directory")
    p.add_argument("--min-priority", choices=["P1", "P2", "P3"], default="P1",
                   help="include hosts at this priority or higher (default: P1)")
    p.add_argument("--status", default="",
                   help="comma-separated service statuses to brief (new,changed,escalated,unchanged)")
    p.add_argument("--include-simulators", action="store_true",
                   help="keep hosts whose services are all flagged as simulators")
    p.add_argument("--ips", default="", help="comma-separated IPs to restrict to")
    p.add_argument("--max-hosts", type=int, default=None, help="take at most N hosts")
    p.add_argument("--mode", choices=["lab", "engagement"], default="engagement",
                   help="engagement mode is the default: scadawatch hosts are public devices")
    p.add_argument("--name", default="", help="engagement name (default: scadawatch-runNNNNN)")
    p.add_argument("--provider", default="anthropic", help="llm provider (anthropic, openai, ollama)")
    p.add_argument("--model", default="", help="llm model name")
    p.add_argument("--base-url", default="", help="llm base url (e.g. ollama)")
    p.add_argument("--api-key-env", default="", help="environment variable holding the llm key")
    p.add_argument("--exclude", action="append", default=[],
                   help="scope exclude rule (repeatable). Exclude always wins.")
    p.add_argument("--dry-run", action="store_true", help="print the selection, write nothing")
    p.add_argument("--force", action="store_true", help="overwrite an existing artex-lite.toml")
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    map_path = Path(args.map)
    if map_path.is_dir():
        map_path = map_path / "map.json"
    if not map_path.is_file():
        print(f"error: {map_path} not found (pass map.json or the run directory)", file=sys.stderr)
        return 2
    map_data = json.loads(map_path.read_text(encoding="utf-8"))
    meta = map_data.get("meta", {})

    statuses = {s.strip() for s in args.status.split(",") if s.strip()} if args.status else None
    bad = (statuses or set()) - STATUS_VALUES
    if bad:
        print(f"error: unknown status value(s): {', '.join(sorted(bad))}", file=sys.stderr)
        return 2
    ips = {s.strip() for s in args.ips.split(",") if s.strip()} if args.ips else None

    hosts = select_hosts(map_data, args.min_priority, statuses, args.include_simulators,
                         ips, args.max_hosts)
    if not hosts:
        print("error: no hosts match the selection", file=sys.stderr)
        return 1

    run_id = meta.get("run_id", "NA")
    if isinstance(run_id, int):
        name = args.name or f"scadawatch-run{run_id:05d}"
    else:
        name = args.name or f"scadawatch-run{run_id}"
    out_dir = Path(args.out)
    ev = [host_evidence(h) for h in hosts]
    goal = build_goal(meta, hosts)
    config_name = "artex-lite.toml"
    toml_text = render_toml(name, args.mode, goal, [h["ip"] for h in hosts], args.exclude,
                            args.provider, args.model, args.base_url, args.api_key_env,
                            args.max_hosts)

    if args.dry_run:
        print(f"{len(hosts)} host(s) at {args.min_priority} or higher:")
        for h in hosts:
            print(f"  {h['ip']}\t{h['priority']}\t"
                  + ", ".join(f"{s['protocol']}/{s['port']}" for s in h["services"]))
        print("\n--- generated goal ---\n" + goal)
        return 0

    config_path = out_dir / config_name
    if config_path.exists() and not args.force:
        print(f"error: {config_path} exists; use --force to overwrite", file=sys.stderr)
        return 1
    out_dir.mkdir(parents=True, exist_ok=True)

    config_path.write_text(toml_text, encoding="utf-8")
    (out_dir / "targets.json").write_text(
        json.dumps({"source": str(map_path), "meta": meta, "targets": ev},
                   indent=2, ensure_ascii=False), encoding="utf-8")
    (out_dir / "briefing.md").write_text(
        briefing(meta, hosts, ev, args.mode, args.min_priority, out_dir, config_name),
        encoding="utf-8")

    try:
        import tomllib
        with config_path.open("rb") as fh:
            tomllib.load(fh)
    except ImportError:
        pass
    except Exception as exc:  # pragma: no cover
        print(f"error: generated TOML does not parse: {exc}", file=sys.stderr)
        return 1

    print(f"wrote {config_path}, {out_dir / 'briefing.md'}, {out_dir / 'targets.json'}")
    print(f"hosts: " + ", ".join(f"{h['ip']}({h['priority']})" for h in hosts))
    print(f"next: artex-lite-hornet scope check -config {config_path} "
          + " ".join(h["ip"] for h in hosts))
    print(f"      artex-lite-hornet run -config {config_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
