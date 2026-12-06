# Security policy

scadawatch-artex turns passive scadawatch findings into a scoped
artex-lite-hornet engagement. scadawatch itself never touches a discovered
device; **the engagement this bridge generates does.** Run it only against
systems you own or are explicitly authorized to test.

- **scadawatch priority is a detection signal, not authorization.** It says
  what is *worth* looking at; it never says what you are *allowed* to touch.
- **Picking a target locks the scope and is you asserting authorization** for
  those hosts. The bridge stamps the assertion (operator, timestamp, optional
  `--ref`) into the config and `targets.json`. It cannot verify that the
  assertion is true — that stays with you.
- scadawatch hosts are public internet devices, so the generated engagement
  defaults to **engagement mode**. `--mode lab` refuses public addresses by
  design. Under Finnish law (rikoslaki 38:8) and equivalents elsewhere,
  connecting to someone else's system without permission is a crime whatever
  your intent, and fragile ICS/PLC devices can crash when probed.
- The generated goal is **non-destructive verification only**: confirm
  exposure, confirm an unauthenticated protocol response, confirm version
  evidence. No exploit execution, no disruption, no brute force. artex waits
  for the operator before any state-changing request in engagement mode, keeps
  a hash-chained audit log, and accepts a finding only when its evidence
  quotes a stored response.

The bridge, fixtures and root docs ship under the repository license
(AGPL-3.0, see [LICENSE](LICENSE)). Vendored engines keep their own licenses
(see [PROVENANCE.md](PROVENANCE.md)).

## Reporting a vulnerability

Report privately to the maintainer: GitHub's **Security → Report a
vulnerability** form where the repository has it, otherwise a direct message
to the repository owner. Do not open a public issue. Include the bridge commit,
the `map.json` shape (addresses removed) and the smallest reproducer or run log
that shows the problem.

This file concerns defects in the bridge's own controls — scope leakage, a
pick that locks more than it claims, authorization or evidence attestations
that can be forged, banner text reaching artex without sanitization. Findings
about the systems you test belong to their owners, not here.

## What counts as a vulnerability in the bridge

- A generated config whose `scope.include` contains a host the operator did
  not pick, or that survives an `--exclude`.
- `--mode lab` producing a config that accepts a public scadawatch address.
- The `[authorization]` attestation or `targets.json` being writable or
  forgeable in a way the run banner and log do not reflect.
- Banner- or RDAP-derived text reaching the artex goal or config with control
  characters, newlines, or beyond the length cap (the banner-injection path).
- Any unattended path that locks a target and starts a run without a human
  pick.

Confirmed issues get a regression test in `bridge/test_sw2artex.py` and, where
they cross the seam, a gate in `make e2e`.

## Out of scope

- What artex does to a host that was declared and pinned — that is governed by
  [artex-lite-hornet's own security policy](artex-lite-hornet/SECURITY.md) and
  the budgets in the config.
- Findings about the systems you test. Report those to their owners, or in
  Finland coordinate with NCSC-FI (Kyberturvallisuuskeskus).
- scadawatch's passive collection, covered by
  [scadawatch/RESPONSIBLE_USE.md](scadawatch/RESPONSIBLE_USE.md).
