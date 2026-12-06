// Command artex-lite-hornet is the ARTEX Lite Hornet CLI.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/config"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/doctor"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/scope"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/store"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/version"
)

const usage = `artex-lite-hornet: agentic security testing in one binary.
Use it only on systems you own or are explicitly authorized to test.

Usage:
  artex-lite-hornet init  [-dir DIR] [-name NAME] [-mode lab|engagement]
  artex-lite-hornet scope check [-config FILE] TARGET...
  artex-lite-hornet run      [-config FILE] [-target HOST] [-max-rounds N] [-no-browser] [-headless] [-allow-shell] [-no-ui] [-ui-port N]
  artex-lite-hornet findings [-config FILE]
  artex-lite-hornet report   [-config FILE] [-o FILE]
  artex-lite-hornet audit    [-config FILE]
  artex-lite-hornet ui       [-config FILE] [-port N]     read-only UI for a past run
  artex-lite-hornet doctor   [-config FILE]
  artex-lite-hornet version
`

// exitDenied is the exit code of "scope check" when any target is denied.
const exitDenied = 3

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	ctx := context.Background()
	var err error
	code := 0
	switch args[0] {
	case "init":
		err = cmdInit(ctx, args[1:], stdout)
	case "scope":
		code, err = cmdScope(ctx, args[1:], stdout)
	case "doctor":
		err = cmdDoctor(ctx, args[1:], stdout)
	case "run":
		err = cmdRun(ctx, args[1:], stdout)
	case "findings":
		err = cmdFindings(ctx, args[1:], stdout)
	case "report":
		err = cmdReport(ctx, args[1:], stdout)
	case "audit":
		err = cmdAudit(ctx, args[1:], stdout)
	case "ui":
		err = cmdUI(ctx, args[1:], stdout)
	case "version", "-version", "--version":
		fmt.Fprintf(stdout, "artex-lite-hornet %s (%s/%s, %s)\n", version.Version, runtime.GOOS, runtime.GOARCH, runtime.Version())
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		if code == 0 {
			code = 1
		}
	}
	return code
}

func cmdInit(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	dir := fs.String("dir", ".", "workspace directory")
	name := fs.String("name", "", "engagement name (default: directory name)")
	mode := fs.String("mode", string(scope.ModeEngagement), "lab or engagement")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *mode != string(scope.ModeLab) && *mode != string(scope.ModeEngagement) {
		return fmt.Errorf("-mode must be %q or %q", scope.ModeLab, scope.ModeEngagement)
	}
	abs, err := filepath.Abs(*dir)
	if err != nil {
		return err
	}
	if *name == "" {
		*name = filepath.Base(abs)
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return err
	}
	path, err := config.WriteTemplate(abs, *name, *mode)
	if err != nil {
		return err
	}
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.DataDir(), 0o700); err != nil {
		return err
	}
	st, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		return err
	}
	defer st.Close()
	fmt.Fprintf(out, "created %s\ncreated %s\n\nnext: add targets to [scope] include, then run `artex-lite-hornet scope check <host>`\n", path, cfg.DBPath())
	return nil
}

func cmdScope(ctx context.Context, args []string, out io.Writer) (int, error) {
	if len(args) == 0 || args[0] != "check" {
		return 2, errors.New("usage: artex-lite-hornet scope check [-config FILE] TARGET...")
	}
	fs := flag.NewFlagSet("scope check", flag.ContinueOnError)
	cfgPath := fs.String("config", config.FileName, "config file")
	if err := fs.Parse(args[1:]); err != nil {
		return 2, err
	}
	if fs.NArg() == 0 {
		return 2, errors.New("give at least one target")
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return 1, err
	}
	gate, err := scope.New(cfg.ScopeSpec(), nil)
	if err != nil {
		return 1, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	code := 0
	for _, t := range fs.Args() {
		d := gate.Check(ctx, t)
		fmt.Fprintln(out, d)
		if !d.Allowed {
			code = exitDenied
		}
	}
	return code, nil
}

func cmdDoctor(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	cfgPath := fs.String("config", config.FileName, "config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	fmt.Fprintf(out, "artex-lite-hornet %s (%s/%s)\n\n", version.Version, runtime.GOOS, runtime.GOARCH)

	cfg, err := config.Load(*cfgPath)
	switch {
	case errors.Is(err, os.ErrNotExist):
		fmt.Fprintf(out, "config     not found (%s); run `artex-lite-hornet init`\n", *cfgPath)
	case err != nil:
		fmt.Fprintf(out, "config     INVALID: %v\n", err)
	default:
		fmt.Fprintf(out, "config     %s\n", filepath.Join(cfg.Dir, config.FileName))
		fmt.Fprintf(out, "engagement %s (mode %s)\n", cfg.Engagement.Name, cfg.Engagement.Mode)
		if _, err := scope.New(cfg.ScopeSpec(), nil); err != nil {
			fmt.Fprintf(out, "scope      NOT READY: %v\n", err)
		} else {
			fmt.Fprintf(out, "scope      %d include, %d exclude rules\n", len(cfg.Scope.Include), len(cfg.Scope.Exclude))
		}
		if os.Getenv(cfg.LLM.APIKeyEnv) == "" && cfg.LLM.Provider != "ollama" {
			fmt.Fprintf(out, "llm key    %s is not set\n", cfg.LLM.APIKeyEnv)
		} else {
			fmt.Fprintf(out, "llm key    set (%s)\n", cfg.LLM.APIKeyEnv)
		}
		if st, err := store.Open(ctx, cfg.DBPath()); err != nil {
			fmt.Fprintf(out, "database   ERROR: %v\n", err)
		} else {
			v, _ := st.Version(ctx)
			fmt.Fprintf(out, "database   %s (schema v%d)\n", cfg.DBPath(), v)
			st.Close()
		}
	}

	fmt.Fprintln(out, "\noptional tools (used only if installed):")
	for _, t := range doctor.FindTools() {
		where := "not found"
		if t.Path != "" {
			where = t.Path
		}
		fmt.Fprintf(out, "  %-10s %-28s %s\n", t.Name, t.Purpose, where)
		if t.Warning != "" {
			fmt.Fprintf(out, "  %-10s %-28s WARNING: %s\n", "", "", t.Warning)
		}
	}
	browser := doctor.FindBrowser()
	if browser == "" {
		browser = "not found (install Chrome or Edge for authenticated testing)"
	}
	fmt.Fprintf(out, "  %-10s %-28s %s\n", "browser", "authenticated testing (CDP)", browser)
	return nil
}
