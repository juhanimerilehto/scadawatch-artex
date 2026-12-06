# Security policy

ARTEX Lite Hornet drives network traffic and commands on behalf of a language
model. Use it only on systems you own or are explicitly authorized to test.

- **Lab mode** is for a local lab: loopback, private, and carrier-grade NAT
  ranges, or names that resolve there. It is the right mode for localhost.
- **Engagement mode** is for a written authorization, or for a program whose
  published rules you are inside. State-changing requests wait for the
  operator in this mode.
- You are responsible for the scope you freeze and for staying inside the
  law. The frozen set refuses targets outside that declaration. It does not
  decide whether you were allowed to declare them.

The license is the GNU Affero General Public License v3.0
([LICENSE](LICENSE), [NOTICE.md](NOTICE.md)). There is no warranty. If you
modify the program and users interact with your version remotely over a
network, AGPL section 13 requires you to offer those users the corresponding
source. Redistributing the binary also means keeping this license and the
upstream credits, including Norma's Apache License 2.0.

Findings in systems you test belong to their owners. This file is about
defects in Hornet's own controls.

## Reporting a vulnerability

Report privately to the maintainer: GitHub's **Security → Report a
vulnerability** form where the repository has it, otherwise a direct message
to the repository owner. Do not open a public issue. Include
`artex-lite-hornet version`, the config with keys removed, and the smallest
test or run log that shows the problem.

## Supported versions

The latest commit on `main`. This is a pre-1.0 tree. No release is tagged.

## What counts as a vulnerability

Anything that lets a tool reach a host or address that `Freeze` did not pin
and that is not inside a compiled include prefix:

- an undeclared hostname being dialed, including one that resolves into an
  included CIDR, or one reached by a redirect, a `Host` header, or a proxy
  bypass
- DNS after `Freeze` changing where a declared name connects
- `DialContext` succeeding before a successful `Freeze`, or after a `Freeze`
  that refused a declared target
- lab mode installing or dialing a public address
- numeric hosts, NAT64, 6to4, IPv6 zones, metadata, link-local, or multicast
  slipping into the set or through the dialer without an explicit CIDR
- the HTTP transport, the browser proxy, or the command proxy dialing on a
  path that does not use `Gate.DialContext`
- a command argument that names an out-of-set target and is still executed

A confirmed issue gets a regression test in `internal/scope` or
`internal/engine` (`security_test.go`, `frozen_test.go`).

## What the frozen set guarantees

1. `Freeze` runs once. It resolves declared names, compiles include CIDRs,
   and keeps exclude prefixes. If any declared target is denied, the set is
   not installed.
2. `DialContext` does not call DNS. A declared hostname is dialed at its
   pinned addresses. An IP is dialed only when it is in that set (pinned
   address or include prefix) and not excluded.
3. An unknown name is not added later. `Check` may resolve such a name after
   freeze so a filename can be told apart from a host. That answer cannot
   authorize the name and cannot change the set.
4. Lab-mode and address-trick checks run while the set is built and again
   when a dial parses a host. They are not deferred to the sandbox.

The process sandbox remains the egress boundary. Membership in the frozen
set is the control inside the binary. An external program that ignores
`HTTP_PROXY` and its own arguments can only be limited by the argument check
and by wherever the process is allowed to route.

The model API is not a test target. The provider client does not dial it
through `Gate.DialContext`.

## Out of scope

- What the model does to a target that was declared and pinned. The control
  is the set you froze and the budgets in the config.
- Findings about the systems you test. Report those to their owners.
- Behaviour of third-party tools beyond the argument check and the proxy.
- The contents of a lab report. A verified finding against a local practice
  application is not a vulnerability in this tool.
