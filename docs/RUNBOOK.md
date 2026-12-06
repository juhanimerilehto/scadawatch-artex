# scadawatch-artex runbook

How an operator takes an ICS exposure from a passive scan to a scoped,
authorized verification engagement. scadawatch **finds**, the bridge
**locks + authorizes**, artex **verifies**. The scope is frozen at the
`run` step and cannot be widened afterwards, so the pick in step 3 is the
decision that matters.

```mermaid
flowchart TD
    subgraph SW["scadawatch · passive recon (no contact)"]
        A["scadawatch run<br/>needs SHODAN_API_KEY"] --> B["map.json + HTML<br/>hosts ranked P1–P3"]
    end
    B --> C{"review the map:<br/>worth testing? authorized?"}
    subgraph BR["sw2artex · pick = authorization"]
        C --> D["sw2artex.py --operator --ref<br/>default: lock top host<br/>--list / --pick to choose"]
        D --> E["artex-lite.toml: frozen scope<br/>+ intel → targets.json<br/>+ authorization stamp<br/>briefing.md · targets.json"]
    end
    E --> F["scope check<br/>ALLOW / DENY — still no contact"]
    subgraph AX["artex-lite-hornet · verify"]
        F --> G["artex run<br/>needs LLM key<br/>FREEZES scope"]
        G --> H["scadawatch_evidence tool → leads<br/>verify via http / browser<br/>findings must quote a recorded response"]
    end
    H --> I["findings + recorded exchanges<br/>hash-chained audit log<br/>read-only UI"]
```

## Setup (once)

- Install scadawatch into your env: `pip install -e ./scadawatch`.
- Build the engine: `make artex` (needs Go ≥ 1.26.3) → `bin/artex-lite-hornet`.
- Export two secrets as environment variables; neither is ever written to a file:
  - `SHODAN_API_KEY` — the scan.
  - the LLM key the config names, e.g. `ANTHROPIC_API_KEY` — the run.

## Per engagement

1. **Scan (passive).** `scadawatch run` → `data/out/map/runNNNNN/map.json` plus
   an HTML map. Queries Shodan and matches CVEs/exploits; contacts nothing.

2. **Review the map.** Open the HTML. Decide what is *worth* testing and,
   separately, what you are *allowed* to test. scadawatch priority answers the
   first question, never the second.

3. **Pick and lock (authorization).**
   ```sh
   python bridge/sw2artex.py data/out/map/runNNNNN -o artex-engagement \
       --operator you --ref ENG-123
   ```
   Default locks the single highest-priority host; `--list` chooses
   interactively, `--pick 192.0.2.11` / `--pick all` non-interactively. The pick
   is you asserting authorization for those hosts; operator, timestamp and
   `--ref` are stamped into `artex-lite.toml` and `targets.json`. Writes the
   frozen config, `briefing.md`, and `targets.json` into `artex-engagement/`.

4. **Read the briefing.** `artex-engagement/briefing.md` — locked hosts,
   services, CVEs, next commands. Last check before anything touches a network.

5. **Scope-check (still no contact).**
   ```sh
   bin/artex-lite-hornet scope check -config artex-engagement/artex-lite.toml <ips>
   ```
   Prints ALLOW/DENY per address. Confirms the frozen set is exactly what you
   locked.

6. **Run.**
   ```sh
   bin/artex-lite-hornet run -config artex-engagement/artex-lite.toml
   ```
   The first run freezes the scope permanently. The agent calls the read-only
   `scadawatch_evidence` tool for each host's leads, then verifies them itself
   (reachability, unauthenticated-protocol response, version evidence). In
   engagement mode it asks approval before any state-changing request, paces
   itself per host, and accepts only findings that quote a recorded response.

7. **Review results.** Findings, recorded exchanges and the hash-chained audit
   log live under `artex-engagement/.artex-lite/`. A read-only web UI can be
   started to watch progress and read the trail.

## Safety

scadawatch is passive; this engagement is not. Run it only against systems you
own or are explicitly authorized to test. The bridge records the operator's
authorization *claim* — it cannot verify it, and there is deliberately no
unattended "pick top P1 and run" path. The frozen scope, the per-host rate
limit, the approval prompts and the evidence-quoting rule are the brakes; the
scadawatch data is a lead, never evidence and never authorization.
