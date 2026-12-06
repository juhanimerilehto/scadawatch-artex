#!/usr/bin/env python3
"""sw2artex - turn scadawatch priority results into an artex-lite-hornet engagement.

Reads a scadawatch vulnerability map (map.json from `scadawatch map`), lets an
operator pick the target(s) to lock, and writes an artex-lite-hornet workspace:

  artex-lite.toml  validated config: scope.include = the LOCKED host IP(s),
                   engagement.goal = a short verification brief, [intel] pointing
                   at targets.json, and an [authorization] attestation
  briefing.md      operator-readable intelligence with the next commands
  targets.json     machine-readable evidence the scadawatch_evidence tool reads

Picking is the authorization step. By default the single highest-priority
candidate is locked. --list shows the candidates and the operator chooses;
--pick selects non-interactively (indices or IPs, or "all"). Candidate filters
(--min-priority, --status, --ips, --max-hosts, --include-simulators) only shape
the list the pick is made from.

The pick is the operator asserting they are authorized to test that host; the
assertion (operator, timestamp, optional --ref) is stamped into the config and
targets.json. The bridge cannot verify authorization - that stays with you.

Stdlib only. Python 3.10+.
"""
from __future__ import annotations

import argparse
import getpass
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

PRIORITY_ORDER = {"P1": 1, "P2": 2, "P3": 3}

STATUS_VALUES = {"new", "changed", "escalated", "unchanged"}

MAX_FIELD = 200  # cap on any banner/RDAP-derived string after cleaning

DEFAULT_GOAL = (
    "Verify the reported exposure of the host(s) locked in scope for scadawatch run {run} "
    "(scope {scope}). Call the scadawatch_evidence tool for each host's reported services and "
    "CVEs. For each host: confirm the service is reachable and the banner matches; where an "
    "unauthenticated protocol is reported, confirm it responds without authentication and "
    "without changing state; where a CVE is reported, confirm the version evidence and stop "
    "there - do not run exploit code, do not attempt disruption or brute force. Report each "
    "confirmed or refuted finding with quoted evidence from the stored response. The scadawatch "
    "data is an unverified third-party lead, not evidence and not authorization."
)

BRIEFING_HEADER = """# scadawatch -> artex-lite-hornet briefing

- scadawatch run: **{run}** (scope `{scope}`, generated {generated}, scadawatch {version})
- Locked target(s): {sel}; {n} host(s)
- Mode: **{mode}**{mode_note}
- Authorization asserted by **{operator}**{ref} at {at}

> Test only systems you own or are explicitly authorized to test.
> scadawatch never contacted these hosts; this engagement will. artex asks
> for approval before any state-changing request in engagement mode.
> The pick below is an authorization assertion by the operator, recorded for
> the audit trail; it is not verification that permission exists.
"""

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_WS = re.compile(r"\s+")


def clean(value, cap: int = MAX_FIELD):
    """Collapse whitespace, drop control characters, cap length. Non-strings pass through.

    This is the trust boundary for banner- and RDAP-derived text: a device
    owner controls these fields, so a newline or control sequence that could
    read as an instruction downstream is removed here.
    """
    if not isinstance(value, str):
        return value
    v = _WS.sub(" ", _CONTROL.sub(" ", value)).strip()
    if len(v) > cap:
        v = v[: cap - 1].rstrip() + "…"
    return v


def clean_tree(obj):
    """Deep-clean every string in a host record read from the map."""
    if isinstance(obj, str):
        return clean(obj)
    if isinstance(obj, list):
        return [clean_tree(x) for x in obj]
    if isinstance(obj, dict):
        return {k: clean_tree(v) for k, v in obj.items()}
    return obj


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
    """Compact evidence record for targets.json (read by scadawatch_evidence)."""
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


def build_goal(meta: dict, hosts: list[dict]) -> str:
    """A short goal. Per-host CVE detail now lives in the scadawatch_evidence tool."""
    head = DEFAULT_GOAL.format(run=meta.get("run_id", "?"), scope=meta.get("scope") or "?")
    lines = [f"- {h['ip']} ({h['priority']}): "
             + ", ".join(f"{s['protocol']}/{s['port']}" for s in h["services"])
             for h in hosts]
    return head + "\n\nLocked target(s):\n" + "\n".join(lines)


def briefing(meta: dict, hosts: list[dict], ev: list[dict], mode: str, sel: str,
             out_dir: Path, config_name: str, auth: dict) -> str:
    mode_note = (" (scadawatch hosts are public addresses; artex only accepts them in "
                 "engagement mode)" if mode != "lab" else
                 " (lab mode: only loopback/private/CGNAT targets are accepted)")
    ref = f" (ref {auth['ref']})" if auth.get("ref") else ""
    lines = [BRIEFING_HEADER.format(run=meta.get("run_id", "?"), scope=meta.get("scope") or "?",
                                    generated=meta.get("generated", "?"),
                                    version=meta.get("version", "?"), sel=sel, n=len(hosts),
                                    mode=mode, mode_note=mode_note,
                                    operator=auth["operator"], ref=ref, at=auth["authorized_at"])]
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
    lines.append(f"artex-lite-hornet scope check -config {config_name} "
                 + " ".join(h["ip"] for h in hosts))
    lines.append(f"artex-lite-hornet run -config {config_name}")
    lines.append("```")
    lines.append("")
    lines.append(f"Generated files: `{config_name}`, `briefing.md`, `targets.json` in `{out_dir}`.")
    lines.append("")
    return "\n".join(lines)


def render_toml(name: str, mode: str, goal: str, include: list[str], exclude: list[str],
                provider: str, model: str, base_url: str, api_key_env: str,
                intent_turns: int, requests_per_second: float = 1,
                intel_file: str = "targets.json", auth: dict | None = None) -> str:
    excl = exclude if exclude else []
    llm = [f"provider = {toml_str(provider)}"]
    if model:
        llm.append(f"model = {toml_str(model)}")
    if base_url:
        llm.append(f"base_url = {toml_str(base_url)}")
    if api_key_env:
        llm.append(f"api_key_env = {toml_str(api_key_env)}")
    auth_block = ""
    if auth:
        auth_block = (
            "\n[authorization]\n"
            "# The pick is the operator asserting authorization to test these hosts.\n"
            "# artex cannot verify it; it is recorded for the audit trail.\n"
            f"operator = {toml_str(auth['operator'])}\n"
            f"ref = {toml_str(auth.get('ref', ''))}\n"
            f"authorized_at = {toml_str(auth['authorized_at'])}\n"
            f"note = {toml_str(auth.get('note', 'asserted at pick time via sw2artex'))}\n")
    intel_block = ""
    if intel_file:
        intel_block = (
            "\n[intel]\n"
            "# scadawatch handoff, read-only via the scadawatch_evidence tool.\n"
            "# Leads to verify - never a source of scope or findings.\n"
            f"file = {toml_str(intel_file)}\n")
    return f"""# artex-lite-hornet engagement generated by sw2artex.
# Source: scadawatch map (locked priority host(s)). Test only systems you own
# or are explicitly authorized to test. Keys are never stored in this file.

[engagement]
name = {toml_str(name)}
mode = {toml_str(mode)}
goal = {toml_str(goal)}

[scope]
# Frozen at the first `run`: exactly the locked scadawatch host(s) below.
include = [{", ".join(toml_str(i) for i in include)}]
exclude = [{", ".join(toml_str(i) for i in excl)}]

[llm]
{chr(10).join(llm)}

[budget]
# defaults; see artex-lite-hornet README
task_tokens = 300000
intent_tokens = 150000
context_tokens = 32000
intent_turns = {intent_turns}
requests_per_second = {requests_per_second}

[exec]
allow = []
{intel_block}{auth_block}"""


def select_hosts(map_data: dict, min_priority: str, statuses: set[str] | None,
                 include_simulators: bool, ips: set[str] | None,
                 max_hosts: int | None) -> list[dict]:
    """Candidate generator: hosts matching the filters, sorted as the map sorts them."""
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


def resolve_selection(candidates: list[dict], tokens: list[str]) -> list[dict]:
    """Resolve a selection (1-based indices and/or IPs, or 'all') against candidates.

    Preserves candidate order; raises ValueError naming any unmatched token.
    """
    if any(t.strip().lower() == "all" for t in tokens):
        return list(candidates)
    by_ip = {h["ip"]: h for h in candidates}
    chosen: dict[str, dict] = {}
    for raw in tokens:
        t = raw.strip()
        if not t:
            continue
        if t in by_ip:
            chosen[by_ip[t]["ip"]] = by_ip[t]
            continue
        if t.isdigit():
            i = int(t)
            if 1 <= i <= len(candidates):
                chosen[candidates[i - 1]["ip"]] = candidates[i - 1]
                continue
        raise ValueError(f"no candidate matches {t!r}")
    return [h for h in candidates if h["ip"] in chosen]


def pick_hosts(candidates: list[dict], *, list_mode: bool, pick: str | None,
               stdin, stdout) -> list[dict]:
    """Lock target(s) from the candidate list. Default: the single top candidate."""
    if pick is not None:
        return resolve_selection(candidates, pick.split(","))
    if list_mode:
        print("Candidates (highest priority first):", file=stdout)
        for i, h in enumerate(candidates, 1):
            svc = ", ".join(f"{s['protocol']}/{s['port']}" for s in h["services"])
            print(f"  {i}. {h['ip']}\t{h['priority']}\t{svc}", file=stdout)
        print("Select by number or IP (comma-separated, or 'all'): ", end="", file=stdout)
        stdout.flush()
        line = stdin.readline()
        if not line.strip():
            raise ValueError("no selection made")
        return resolve_selection(candidates, line.split(","))
    return [candidates[0]]


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        prog="sw2artex",
        description="Generate an artex-lite-hornet engagement from scadawatch priority results.")
    p.add_argument("map", help="scadawatch map.json (or the run directory that contains it)")
    p.add_argument("-o", "--out", default="artex-engagement", help="output workspace directory")
    p.add_argument("--min-priority", choices=["P1", "P2", "P3"], default="P1",
                   help="candidates at this priority or higher (default: P1)")
    p.add_argument("--status", default="",
                   help="comma-separated service statuses (new,changed,escalated,unchanged)")
    p.add_argument("--include-simulators", action="store_true",
                   help="keep hosts whose services are all flagged as simulators")
    p.add_argument("--ips", default="", help="comma-separated IPs to restrict candidates to")
    p.add_argument("--max-hosts", type=int, default=None, help="cap the candidate list at N")
    p.add_argument("--list", action="store_true", dest="list_mode",
                   help="show candidates and choose interactively (default locks the top one)")
    p.add_argument("--pick", default=None,
                   help="select non-interactively: indices and/or IPs comma-separated, or 'all'")
    p.add_argument("--mode", choices=["lab", "engagement"], default="engagement",
                   help="engagement mode is the default: scadawatch hosts are public devices")
    p.add_argument("--name", default="", help="engagement name (default: scadawatch-runNNNNN)")
    p.add_argument("--operator", default="",
                   help="who is asserting authorization (default: current user)")
    p.add_argument("--ref", default="",
                   help="authorization reference (engagement/contract id), recorded in the config")
    p.add_argument("--provider", default="anthropic", help="llm provider (anthropic, openai, ollama)")
    p.add_argument("--model", default="", help="llm model name")
    p.add_argument("--base-url", default="", help="llm base url (e.g. ollama)")
    p.add_argument("--api-key-env", default="", help="environment variable holding the llm key")
    p.add_argument("--requests-per-second", type=float, default=1.0,
                   help="per-host pacing (default 1; ICS devices are fragile)")
    p.add_argument("--exclude", action="append", default=[],
                   help="scope exclude rule (repeatable). Exclude always wins.")
    p.add_argument("--dry-run", action="store_true", help="print the selection, write nothing")
    p.add_argument("--force", action="store_true", help="overwrite an existing artex-lite.toml")
    return p.parse_args(argv)


def main(argv=None, stdin=None, stdout=None) -> int:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    args = parse_args(argv)
    map_path = Path(args.map)
    if map_path.is_dir():
        map_path = map_path / "map.json"
    if not map_path.is_file():
        print(f"error: {map_path} not found (pass map.json or the run directory)", file=sys.stderr)
        return 2
    map_data = json.loads(map_path.read_text(encoding="utf-8"))
    meta = clean_tree(map_data.get("meta", {}))

    statuses = {s.strip() for s in args.status.split(",") if s.strip()} if args.status else None
    bad = (statuses or set()) - STATUS_VALUES
    if bad:
        print(f"error: unknown status value(s): {', '.join(sorted(bad))}", file=sys.stderr)
        return 2
    ips = {s.strip() for s in args.ips.split(",") if s.strip()} if args.ips else None

    candidates = select_hosts(map_data, args.min_priority, statuses, args.include_simulators,
                              ips, args.max_hosts)
    if not candidates:
        print("error: no hosts match the selection", file=sys.stderr)
        return 1

    # Clean banner/RDAP text at the trust boundary before anything renders it.
    candidates = [clean_tree(h) for h in candidates]

    try:
        hosts = pick_hosts(candidates, list_mode=args.list_mode, pick=args.pick,
                           stdin=stdin, stdout=stdout)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not hosts:
        print("error: no host locked", file=sys.stderr)
        return 1

    run_id = meta.get("run_id", "NA")
    if isinstance(run_id, int):
        name = args.name or f"scadawatch-run{run_id:05d}"
    else:
        name = args.name or f"scadawatch-run{run_id}"

    operator = args.operator.strip() or _current_user()
    auth = {
        "operator": clean(operator, 120),
        "ref": clean(args.ref, 120),
        "authorized_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "note": "asserted at pick time via sw2artex",
    }

    out_dir = Path(args.out)
    ev = [host_evidence(h) for h in hosts]
    goal = build_goal(meta, hosts)
    config_name = "artex-lite.toml"
    intent_turns = max(40, 8 * len(hosts))
    toml_text = render_toml(name, args.mode, goal, [h["ip"] for h in hosts], args.exclude,
                            args.provider, args.model, args.base_url, args.api_key_env,
                            intent_turns, args.requests_per_second, "targets.json", auth)

    if args.dry_run:
        print(f"{len(hosts)} host(s) locked (candidates: {len(candidates)}):")
        for h in hosts:
            print(f"  {h['ip']}\t{h['priority']}\t"
                  + ", ".join(f"{s['protocol']}/{s['port']}" for s in h["services"]))
        print(f"authorization: {auth['operator']}"
              + (f" (ref {auth['ref']})" if auth["ref"] else "")
              + f" at {auth['authorized_at']}")
        print("\n--- generated goal ---\n" + goal)
        return 0

    config_path = out_dir / config_name
    if config_path.exists() and not args.force:
        print(f"error: {config_path} exists; use --force to overwrite", file=sys.stderr)
        return 1

    # Validate the TOML before writing it, so a parse failure never leaves a file behind.
    try:
        import tomllib
        tomllib.loads(toml_text)
    except ImportError:
        pass
    except Exception as exc:  # pragma: no cover
        print(f"error: generated TOML does not parse: {exc}", file=sys.stderr)
        return 1

    out_dir.mkdir(parents=True, exist_ok=True)
    config_path.write_text(toml_text, encoding="utf-8")
    (out_dir / "targets.json").write_text(
        json.dumps({"source": str(map_path), "meta": meta, "authorization": auth,
                    "targets": ev}, indent=2, ensure_ascii=False), encoding="utf-8")
    (out_dir / "briefing.md").write_text(
        briefing(meta, hosts, ev, args.mode, args.min_priority, out_dir, config_name, auth),
        encoding="utf-8")

    print(f"wrote {config_path}, {out_dir / 'briefing.md'}, {out_dir / 'targets.json'}")
    print(f"locked: " + ", ".join(f"{h['ip']}({h['priority']})" for h in hosts))
    print(f"authorization asserted by {auth['operator']}"
          + (f" (ref {auth['ref']})" if auth["ref"] else "") + f" at {auth['authorized_at']}")
    print(f"next: artex-lite-hornet scope check -config {config_path} "
          + " ".join(h["ip"] for h in hosts))
    print(f"      artex-lite-hornet run -config {config_path}")
    return 0


def _current_user() -> str:
    try:
        return getpass.getuser() or "unknown"
    except Exception:
        return "unknown"


if __name__ == "__main__":
    raise SystemExit(main())
