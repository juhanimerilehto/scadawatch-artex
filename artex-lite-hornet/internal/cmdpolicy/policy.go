// Package cmdpolicy decides which external commands the agent may run.
//
// Commands run as an argument vector with no shell, so there are no pipes,
// redirections or substitutions to hide a target in. On top of that:
//
//  1. Built-in deny list (code, not configuration, so it cannot be switched
//     off): shells and interpreters, programs that run other programs,
//     destructive and system-changing programs, package managers, remote
//     shells, and brute-force tools.
//  2. Allow list: well-known recon and test tools plus read-only text tools.
//     The operator can add programs in [exec] allow; the deny list still wins.
//  3. Every argument that names a target (URL, IP, host:port, CIDR, or a host
//     name that resolves) must pass the scope gate. Flags that read targets
//     from a file or pick random targets are refused, because their targets
//     cannot be checked.
//  4. Files stay in the workspace: the value of an output flag (-o, -oN,
//     --output, -O, -D, -c, ...) must be a relative path, and no argument may
//     climb out with "..". Commands run in the workspace's work directory, so
//     relative paths land there. Reading absolute paths (a wordlist) is allowed.
package cmdpolicy

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/scope"
)

var builtinDeny = set(
	// shells and interpreters
	"sh", "bash", "zsh", "dash", "fish", "ksh", "csh", "tcsh", "cmd", "powershell", "pwsh",
	"python", "python2", "python3", "py", "perl", "ruby", "irb", "node", "nodejs", "deno", "bun",
	"php", "lua", "tclsh", "java", "osascript", "wscript", "cscript", "mshta",
	// programs that run other programs or escape to a shell
	"env", "xargs", "nohup", "nice", "ionice", "timeout", "watch", "time", "strace", "ltrace", "gdb",
	"sudo", "doas", "su", "runas", "awk", "gawk", "mawk", "sed", "find", "vi", "vim", "nvim", "less",
	"more", "man", "busybox", "expect", "script", "rundll32", "regsvr32", "start", "open", "xdg-open",
	// destructive or system-changing
	"rm", "rmdir", "del", "erase", "rd", "mv", "move", "dd", "shred", "wipe", "truncate", "format",
	"mkfs", "fdisk", "parted", "diskpart", "shutdown", "reboot", "halt", "poweroff", "init",
	"systemctl", "service", "kill", "killall", "pkill", "taskkill", "chmod", "chown", "chattr",
	"icacls", "takeown", "mount", "umount", "iptables", "ip6tables", "nft", "ufw", "netsh", "route",
	"reg", "crontab", "at", "schtasks", "useradd", "userdel", "usermod", "passwd", "net",
	// package managers and code fetchers
	"apt", "apt-get", "dpkg", "yum", "dnf", "rpm", "pacman", "apk", "brew", "pip", "pip3", "pipx",
	"npm", "npx", "yarn", "pnpm", "gem", "go", "cargo", "winget", "choco", "scoop", "git",
	// remote shells and raw relays
	"ssh", "scp", "sftp", "telnet", "nc", "ncat", "netcat", "socat", "rdesktop", "xfreerdp", "psexec",
	// brute force and mass scanning
	"hydra", "medusa", "ncrack", "patator", "john", "hashcat", "masscan", "zmap",
)

var builtinAllow = set(
	// recon and testing
	"nmap", "httpx", "nuclei", "ffuf", "subfinder", "katana", "naabu", "dalfox", "sqlmap", "nikto",
	"whatweb", "gobuster", "feroxbuster", "dirb", "wpscan", "sslscan", "testssl", "openssl", "curl",
	"wget", "dig", "nslookup", "host", "whois", "traceroute", "tracert", "ping",
	// read-only text helpers
	"cat", "head", "tail", "grep", "wc", "sort", "uniq", "jq", "base64", "xxd", "file", "strings",
	"sha256sum", "md5sum", "echo", "ls", "dir", "type",
)

// flags whose targets cannot be checked: target lists read from files, and
// randomly chosen targets. Case matters: curl -L (follow redirects) is fine,
// nuclei/httpx -l (target list) is not.
var uncheckableFlags = set("-iL", "-iR", "--input-file", "-l", "-list", "--list", "-targets", "--targets-file", "-tl")

// outputFlags take a file to write as their value, across the allowed tools
// (curl, wget, nmap, httpx, nuclei, ffuf, katana, naabu, gobuster, ...).
var outputFlags = set("-o", "-oN", "-oX", "-oG", "-oA", "-oS", "-oJ", "--output", "-output", "--output-dir",
	"-output-dir", "-O", "--output-document", "-D", "--dump-header", "-c", "--cookie-jar", "--trace",
	"--trace-ascii", "--stderr", "--libcurl", "-a", "--append-output", "-json-export", "-markdown-export",
	"-sarif-export", "-store-response-dir", "-srd", "-sr", "-od", "--log-file", "-log", "--save")

// Policy holds the allow list for one run.
type Policy struct {
	allow map[string]bool
	gate  *scope.Gate
}

// New returns a policy; extra adds programs to the built-in allow list.
func New(gate *scope.Gate, extra []string) *Policy {
	allow := map[string]bool{}
	for k := range builtinAllow {
		allow[k] = true
	}
	for _, p := range extra {
		allow[Program(p)] = true
	}
	return &Policy{allow: allow, gate: gate}
}

// Program normalizes argv[0] to the name the lists use: base name, lower
// case, no .exe/.cmd/.bat/.com, and testssl.sh as testssl.
func Program(argv0 string) string {
	name := strings.ToLower(filepath.Base(strings.ReplaceAll(argv0, `\`, "/")))
	for _, ext := range []string{".exe", ".com", ".cmd", ".bat"} {
		name = strings.TrimSuffix(name, ext)
	}
	if name == "testssl.sh" {
		return "testssl"
	}
	if strings.HasPrefix(name, "mkfs.") {
		return "mkfs"
	}
	return name
}

// Verdict is the policy's answer for one command.
type Verdict struct {
	Allowed bool
	ByScope bool   // denied because an argument is out of scope
	Reason  string // one line
	Program string
	Targets []string // checked target arguments
}

var scriptExt = set(".sh", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".js", ".py", ".pl", ".rb", ".php", ".jar", ".hta")

// Check decides whether argv may run.
func (p *Policy) Check(ctx context.Context, argv []string) Verdict {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return Verdict{Reason: "empty command"}
	}
	prog := Program(argv[0])
	v := Verdict{Program: prog}
	if builtinDeny[prog] {
		v.Reason = fmt.Sprintf("%s is on the built-in deny list (shells, interpreters, destructive or system tools, package managers, remote shells, brute forcing)", prog)
		return v
	}
	if ext := strings.ToLower(filepath.Ext(prog)); scriptExt[ext] && prog != "testssl" {
		v.Reason = "running script files is not allowed"
		return v
	}
	if !p.allow[prog] {
		v.Reason = fmt.Sprintf("%s is not on the allow list; the operator can add it under [exec] allow in artex-lite.toml", prog)
		return v
	}
	args := argv[1:]
	for i, arg := range args {
		flag, value, hasValue := arg, "", false
		if j := strings.IndexByte(flag, '='); j > 0 && strings.HasPrefix(arg, "-") {
			flag, value, hasValue = arg[:j], arg[j+1:], true
		}
		if uncheckableFlags[flag] {
			v.Reason = fmt.Sprintf("flag %s reads or picks targets that cannot be checked against the scope; pass targets as arguments", arg)
			return v
		}
		if outputFlags[flag] {
			if !hasValue && i+1 < len(args) {
				value = args[i+1]
			}
			if value != "" && !strings.HasPrefix(value, "-") {
				if reason := outsideWorkDir(value); reason != "" {
					v.Reason = fmt.Sprintf("output %s %q: %s", flag, value, reason)
					return v
				}
			}
		}
		if climbsOut(arg) && !strings.Contains(arg, "://") {
			v.Reason = fmt.Sprintf("argument %d (%q) uses \"..\"; files must stay inside the workspace", i+1, arg)
			return v
		}
		for _, tok := range tokens(arg) {
			target, reason, ok := p.checkToken(ctx, tok)
			if !ok {
				v.ByScope = true
				v.Reason = fmt.Sprintf("argument %d (%q): %s", i+1, arg, reason)
				return v
			}
			if target != "" {
				v.Targets = append(v.Targets, target)
			}
		}
	}
	v.Allowed = true
	v.Reason = "allowed program, every target argument in scope"
	return v
}

// tokens splits an argument into the parts that may name a target:
// "--url=http://x" -> "http://x"; "a,b" -> "a", "b".
func tokens(arg string) []string {
	if i := strings.IndexByte(arg, '='); i > 0 && strings.HasPrefix(arg, "-") {
		arg = arg[i+1:]
	}
	if strings.Contains(arg, "://") {
		return []string{arg}
	}
	var out []string
	for _, t := range strings.Split(arg, ",") {
		if t = strings.TrimSpace(t); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// checkToken returns the target a token names ("" if none), and whether it
// may be contacted.
func (p *Policy) checkToken(ctx context.Context, tok string) (target, reason string, ok bool) {
	if strings.HasPrefix(tok, "-") {
		return "", "", true
	}
	if strings.Contains(tok, "://") {
		u, err := url.Parse(tok)
		if err != nil || u.Host == "" {
			return "", "unparseable URL", false
		}
		return decide(p.gate.Check(ctx, u.Host))
	}
	if pre, err := netip.ParsePrefix(tok); err == nil {
		d := p.gate.CheckPrefix(pre)
		return d.Target, d.Reason, d.Allowed
	}
	if _, err := netip.ParseAddr(strings.Trim(tok, "[]")); err == nil {
		return decide(p.gate.Check(ctx, tok))
	}
	if host, _, err := net.SplitHostPort(tok); err == nil {
		if _, err := netip.ParseAddr(host); err == nil {
			return decide(p.gate.Check(ctx, tok))
		}
	}
	if looksLikeIPRange(tok) {
		return "", "address ranges must be written as CIDR (e.g. 10.0.0.0/24)", false
	}
	if !hostLike(tok) {
		return "", "", true
	}
	d := p.gate.Check(ctx, tok)
	if d.Allowed {
		return d.Target, "", true
	}
	if strings.Contains(d.Reason, "does not resolve") {
		return "", "", true // not a reachable host name (a file name, a keyword)
	}
	return d.Target, d.Reason, false
}

// outsideWorkDir explains why an output path would land outside the work
// directory, or returns "".
func outsideWorkDir(p string) string {
	switch {
	case p == "-" || p == "/dev/null" || strings.EqualFold(p, "nul"):
		return "" // stdout or discard
	case strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) || strings.HasPrefix(p, "~"):
		return "absolute paths are not allowed; write a relative path (commands run in the workspace's work directory)"
	case len(p) >= 2 && p[1] == ':':
		return "drive paths are not allowed; write a relative path (commands run in the workspace's work directory)"
	case climbsOut(p):
		return `".." is not allowed; files must stay inside the workspace`
	}
	return ""
}

// climbsOut reports a ".." path segment.
func climbsOut(p string) bool {
	for _, seg := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return true
		}
	}
	return false
}

func decide(d scope.Decision) (string, string, bool) { return d.Target, d.Reason, d.Allowed }

// hostLike reports tokens that could be host names: letters, digits, dots and
// hyphens, at least one dot, an alphabetic last label.
func hostLike(t string) bool {
	if h, _, err := net.SplitHostPort(t); err == nil {
		t = h
	}
	t = strings.TrimSuffix(strings.ToLower(t), ".")
	if !strings.Contains(t, ".") || strings.ContainsAny(t, `/\:*?"<>|`) {
		return false
	}
	labels := strings.Split(t, ".")
	last := labels[len(labels)-1]
	if last == "" {
		return false
	}
	for _, c := range last {
		if c < 'a' || c > 'z' {
			return false
		}
	}
	for _, l := range labels {
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// looksLikeIPRange catches nmap-style ranges such as 10.0.0.1-50 or 10.0.0.*.
func looksLikeIPRange(t string) bool {
	parts := strings.Split(t, ".")
	if len(parts) != 4 {
		return false
	}
	special := false
	for _, p := range parts {
		for _, c := range p {
			switch {
			case c >= '0' && c <= '9':
			case c == '-' || c == '*' || c == ',':
				special = true
			default:
				return false
			}
		}
	}
	return special
}

func set(xs ...string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}
