package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/Autumn-27/norma/tool"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/browser"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/guard"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/store"
)

const (
	maxExecOutput   = 256 << 10
	defaultExecTime = 120 * time.Second
	maxExecTime     = 600 * time.Second
)

type execInput struct {
	Command        []string `json:"command"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

func (r *run) classifyExec(ctx context.Context) guard.Classifier {
	return func(input json.RawMessage) (guard.Action, error) {
		var v execInput
		if err := json.Unmarshal(input, &v); err != nil {
			return guard.Action{}, err
		}
		if len(v.Command) == 0 {
			return guard.Action{}, errors.New("command is required")
		}
		verdict := r.policy.Check(ctx, v.Command)
		a := guard.Action{
			Class:   guard.Exec,
			Key:     "run_command " + verdict.Program,
			Summary: "run " + strings.Join(v.Command, " "),
		}
		if !verdict.Allowed {
			a.Deny, a.DenyBy = verdict.Reason, "rule"
			if verdict.ByScope {
				a.DenyBy = "scope"
			}
		}
		return a, nil
	}
}

func (r *run) execTool(ctx context.Context, nodeID int64) tool.CoreTool {
	t := tool.Build(tool.Spec{
		Name: "run_command",
		Description: "Run an allowed security tool (nmap, httpx, nuclei, ffuf, curl, ...) as an argument list, without a shell: " +
			"no pipes, redirection or chaining. Every target argument must be in scope. Commands run in the workspace's work directory: " +
			"write and read files there with relative paths (absolute paths and \"..\" are refused for output files). Output is recorded as an exchange you can quote.",
		Schema: obj(map[string]any{
			"command":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 1, "description": `program and arguments, e.g. ["nmap", "-sV", "-p", "80,443", "192.168.56.10"]`},
			"timeout_seconds": map[string]any{"type": "integer", "minimum": 1, "maximum": int(maxExecTime / time.Second)},
		}, "command"),
		Run: func(ctx context.Context, input json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			v, err := decode[execInput](input)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			timeout := defaultExecTime
			if v.TimeoutSeconds > 0 {
				timeout = min(time.Duration(v.TimeoutSeconds)*time.Second, maxExecTime)
			}
			return r.runCommand(ctx, nodeID, v.Command, timeout)
		},
	})
	return r.guard.Wrap(t, nodeID, r.classifyExec(ctx))
}

func (r *run) runCommand(ctx context.Context, nodeID int64, argv []string, timeout time.Duration) (tool.Result, error) {
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return tool.Errorf(fmt.Sprintf("%s is not installed or not on PATH", argv[0])), nil
	}
	proxyAddr, err := r.execProxy()
	if err != nil {
		return tool.Errorf("cannot start the scope proxy: " + err.Error()), nil
	}
	if err := os.MkdirAll(r.WorkDir, 0o700); err != nil {
		return tool.Errorf(err.Error()), nil
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := argv[1:]
	if runtime.GOOS == "windows" {
		args = windowsNull(args)
	}
	cmd := exec.CommandContext(cctx, path, args...)
	cmd.Dir = r.WorkDir
	cmd.Env = execEnv(proxyAddr)
	cmd.Stdin = nil
	out := &capped{max: maxExecOutput}
	cmd.Stdout, cmd.Stderr = out, out
	cmd.WaitDelay = 5 * time.Second
	started := time.Now()
	runErr := cmd.Run()
	exit := 0
	var exitErr *exec.ExitError
	switch {
	case errors.As(runErr, &exitErr):
		exit = exitErr.ExitCode()
	case runErr != nil:
		exit = -1
		fmt.Fprintf(out, "\n[could not run: %v]", runErr)
	}
	if cctx.Err() == context.DeadlineExceeded {
		fmt.Fprintf(out, "\n[stopped after %s]", timeout)
	}
	if out.dropped > 0 {
		fmt.Fprintf(out, "\n[%d more bytes of output were not kept]", out.dropped)
	}
	sha, err := r.blobs.Put(out.buf.Bytes())
	if err != nil {
		return tool.Errorf(err.Error()), nil
	}
	id, err := r.eng.RecordExchange(ctx, store.Exchange{
		NodeID: nodeID, Source: "exec", Method: "EXEC", URL: strings.Join(argv, " "), Host: "",
		Status: exit, RespBodySHA: sha, StartedAt: started, Duration: time.Since(started),
	})
	if err != nil {
		return tool.Errorf(err.Error()), nil
	}
	r.logf("[worker #%d] ran %s -> exit %d (exchange %d)", nodeID, strings.Join(argv, " "), exit, id)
	text := out.buf.String()
	if len(text) > maxBodyToModel {
		text = text[:maxBodyToModel] + fmt.Sprintf("\n[... %d more bytes stored; use search_exchange or read_exchange with exchange_id %d]", len(text)-maxBodyToModel, id)
	}
	return tool.Text(fmt.Sprintf("exchange_id: %d\nexit status %d\n\n%s", id, exit, text)), nil
}

// execProxy starts (once) the scope proxy that commands are pointed at.
// Proxy-aware tools then cannot reach out-of-scope hosts even through
// redirects; the argument check covers the targets of the rest.
func (r *run) execProxy() (string, error) {
	r.execProxyOnce.Do(func() {
		p, err := browser.StartProxy(r.Gate, r.Limiter, func(target, reason string) {
			r.logf("[run_command] BLOCKED %s: %s", target, reason)
		})
		r.execProxyErr = err
		if err == nil {
			r.execProxyP = p
		}
	})
	if r.execProxyErr != nil {
		return "", r.execProxyErr
	}
	return r.execProxyP.Addr(), nil
}

// execEnv is a minimal environment: enough to run tools, nothing secret
// (no API keys), and every proxy variable pointing at the scope proxy.
func execEnv(proxyAddr string) []string {
	keep := []string{"PATH", "HOME", "USER", "LANG", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "WINDIR",
		"USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "COMSPEC", "PATHEXT"}
	var env []string
	for _, k := range keep {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	proxy := "http://" + proxyAddr
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		env = append(env, k+"="+proxy)
	}
	env = append(env, "NO_PROXY=", "no_proxy=")
	if runtime.GOOS != "windows" {
		env = append(env, "TERM=dumb")
	}
	return env
}

// capped keeps at most max bytes and counts the rest.
type capped struct {
	buf     bytes.Buffer
	max     int
	dropped int
}

func (c *capped) Write(p []byte) (int, error) {
	room := c.max - c.buf.Len()
	switch {
	case room <= 0:
		c.dropped += len(p)
	case len(p) > room:
		c.buf.Write(p[:room])
		c.dropped += len(p) - room
	default:
		c.buf.Write(p)
	}
	return len(p), nil
}

// windowsNull maps /dev/null to NUL, which Windows tools understand.
func windowsNull(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		if a == "/dev/null" {
			a = "NUL"
		}
		out[i] = a
	}
	return out
}
