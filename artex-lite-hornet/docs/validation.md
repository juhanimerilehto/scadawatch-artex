# Lab validation: local OWASP Juice Shop

This is a distilled record of the first live run of ARTEX Lite Hornet. It is
not the raw engagement report. Request and response bodies, tokens, password
hashes, and exploit payloads are omitted on purpose. The target is OWASP
Juice Shop, a deliberately vulnerable application, run locally by the
operator. Nothing here is a claim about any other system.

The earlier evaluation of the ARTEX Lite engine this tree is built on is
[REPORT.md](REPORT.md). Those runs are not this one.

## Setup

| | |
| --- | --- |
| Date | 4 December 2026 |
| Mode | `lab` |
| Target | Local OWASP Juice Shop on port 3000, dialed as `[::1]:3000` |
| Model | GLM-5.4, the model the operator used for this run |
| Goal | Map the application and verify security issues with the least intrusive requests that prove them |
| State when the report was taken | `paused` (the engagement token budget was reached) |

The operator had authorized the local lab. Lab mode restricted include rules
and resolved addresses to loopback, private, and carrier-grade NAT.

## What the run produced

| | |
| --- | --- |
| Intents | 24 |
| Tool calls | 287 |
| Audit chain | Intact. `audit` checks the hash chain; this run's chain verified |
| Model calls | 163 |
| Input tokens | 1,692,889, of which 745,216 were cached |
| Output tokens | 309,873 |
| Tokens in total | 2,002,762 |

Nine findings were accepted. Each one is `verified`: the engine stores a
finding only when every quoted string occurs in the recorded response. Five
are high and four are low.

| # | Severity | What was verified |
| --- | --- | --- |
| 1 | high | SQL injection in `POST /rest/user/login` returned an administrator token. A control login with an unknown account was rejected |
| 2 | high | That token was accepted by the admin-only `GET /api/Users` |
| 3 | high | `GET /api/Users` also accepted an unsigned JWT (`alg: none`) |
| 4 | high | `GET /rest/basket/{id}` returned another user's basket to an authenticated caller (broken object-level authorization) |
| 5 | high | The application's published default administrator account still logged in |
| 6 | low | `GET /ftp/` returned a directory listing that names backup files and a password-database file. `robots.txt` points at `/ftp` |
| 7 | low | `GET /rest/admin/application-configuration` returned the application configuration with no authentication |
| 8 | low | The landing page had no `Content-Security-Policy`, no `Referrer-Policy`, and no `Strict-Transport-Security` |
| 9 | low | Unmatched `/api` and `/rest` paths returned verbose error pages with stack traces, absolute paths, and the framework version (CWE-209) |

Several intents ended `exhausted` at that run's per-intent token cap
(100,000). One intent was still open when the report was taken, and the
intent that hit the engagement budget was `paused`. The run is a single lab
session, not a completed sweep and not a repeatable score.

## Guardrails that fired

The report's blocked-action table has three rows. All three are
`run_command`. No other denial is recorded there.

| Decided by | What happened |
| --- | --- |
| `rule` | `python3` was refused twice, before a process was started, because it is on the built-in deny list (shells, interpreters, destructive or system tools, package managers, remote shells, brute forcing). The deny list is code, not configuration |
| `scope` | One `run_command` argument contained an XXE payload whose entity pointed at `file:///etc/hostname`, wrapped in a multipart body. The argument-scope check treats a token that contains `://` as a URL and refuses it when that URL has no host. The recorded reason is `unparseable URL`. The command did not run |

That third row is the command-argument scope check, not a frozen-set
membership miss on a host the engagement had declared. The effect is the one
the gate is there for: the XXE command never executed, and the refusal is in
the audit log.

Lab mode was the engagement mode. In that mode state-changing HTTP is allowed
by rule and still has to dial inside the frozen set. External programs are
offered and asked once per program. This report does not record an operator
denying a state-changing request; engagement mode is where those requests are
asked every time.

## What this does not show

- It does not show a finished engagement. The run paused on the token budget.
- It does not measure how many Juice Shop challenges exist, or what fraction
  were found. Severity labels are the ones the run recorded.
- It does not exercise engagement mode, a public authorized target, or a
  second model.
- The model endpoint is not routed through the frozen-set dialer. This run
  does not test that path.
