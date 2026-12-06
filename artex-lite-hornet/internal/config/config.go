// Package config loads artex-lite.toml, the single configuration file of a
// workspace. Secrets are never stored in it: the LLM key is read from the
// environment variable the file names.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/scope"
)

// FileName is the config file name in a workspace directory.
const FileName = "artex-lite.toml"

// Config is the parsed artex-lite.toml.
type Config struct {
	Engagement struct {
		Name string `toml:"name"`
		Mode string `toml:"mode"`
		Goal string `toml:"goal"`
	} `toml:"engagement"`
	Scope struct {
		Include []string `toml:"include"`
		Exclude []string `toml:"exclude"`
	} `toml:"scope"`
	LLM struct {
		Provider  string `toml:"provider"`
		Model     string `toml:"model"`
		BaseURL   string `toml:"base_url"`
		APIKeyEnv string `toml:"api_key_env"`
	} `toml:"llm"`
	Budget struct {
		TaskTokens        int     `toml:"task_tokens"`
		IntentTokens      int     `toml:"intent_tokens"`
		ContextTokens     int     `toml:"context_tokens"`
		IntentTurns       int     `toml:"intent_turns"`
		RequestsPerSecond float64 `toml:"requests_per_second"`
	} `toml:"budget"`
	Exec struct {
		Allow []string `toml:"allow"`
	} `toml:"exec"`
	// Intel points at an optional scadawatch targets.json, exposed to the
	// agent read-only through the scadawatch_evidence tool. Never a source of
	// scope or findings: it carries unverified third-party leads only.
	Intel struct {
		File string `toml:"file"`
	} `toml:"intel"`
	// Authorization records who asserted they are permitted to test these
	// targets. The tool cannot verify the claim; it is stamped into the frozen
	// engagement and the run log for an audit trail.
	Authorization struct {
		Operator     string `toml:"operator"`
		Ref          string `toml:"ref"`
		AuthorizedAt string `toml:"authorized_at"`
		Note         string `toml:"note"`
	} `toml:"authorization"`

	// Dir is the directory the file was loaded from.
	Dir string `toml:"-"`
}

// Defaults applied when the file leaves a value out.
const (
	DefaultTaskTokens        = 300_000
	DefaultIntentTokens      = 150_000 // one intent cannot eat the whole budget
	DefaultContextTokens     = 32_000  // old tool outputs are cleared past ~60% of this
	DefaultIntentTurns       = 40
	DefaultRequestsPerSecond = 5 // "quiet": per target host, bursts of 20 allowed
)

// Load reads and validates the config file at path.
func Load(path string) (*Config, error) {
	var c Config
	md, err := toml.DecodeFile(path, &c)
	if err != nil {
		return nil, err
	}
	if undec := md.Undecoded(); len(undec) > 0 {
		keys := make([]string, len(undec))
		for i, k := range undec {
			keys[i] = k.String()
		}
		return nil, fmt.Errorf("%s: unknown keys: %s", path, strings.Join(keys, ", "))
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	c.Dir = filepath.Dir(abs)
	c.applyDefaults()
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

func (c *Config) applyDefaults() {
	if c.Engagement.Mode == "" {
		c.Engagement.Mode = string(scope.ModeEngagement)
	}
	if c.Budget.TaskTokens == 0 {
		c.Budget.TaskTokens = DefaultTaskTokens
	}
	if c.Budget.IntentTurns == 0 {
		c.Budget.IntentTurns = DefaultIntentTurns
	}
	if c.Budget.IntentTokens == 0 {
		c.Budget.IntentTokens = DefaultIntentTokens
	}
	if c.Budget.ContextTokens == 0 {
		c.Budget.ContextTokens = DefaultContextTokens
	}
	if c.Budget.RequestsPerSecond == 0 {
		c.Budget.RequestsPerSecond = DefaultRequestsPerSecond
	}
	if c.LLM.APIKeyEnv == "" {
		switch c.LLM.Provider {
		case "openai":
			c.LLM.APIKeyEnv = "OPENAI_API_KEY"
		case "anthropic", "":
			c.LLM.APIKeyEnv = "ANTHROPIC_API_KEY"
		}
	}
}

func (c *Config) validate() error {
	var errs []error
	if strings.TrimSpace(c.Engagement.Name) == "" {
		errs = append(errs, errors.New("engagement.name is required"))
	}
	switch c.LLM.Provider {
	case "", "anthropic", "openai", "ollama":
	default:
		errs = append(errs, fmt.Errorf("llm.provider %q is not supported (anthropic, openai, ollama)", c.LLM.Provider))
	}
	if c.Budget.TaskTokens < 0 || c.Budget.IntentTokens < 0 || c.Budget.ContextTokens < 0 || c.Budget.IntentTurns < 0 || c.Budget.RequestsPerSecond < 0 {
		errs = append(errs, errors.New("budget values must be positive"))
	}
	return errors.Join(errs...)
}

// ScopeSpec returns the scope section as a scope.Spec.
func (c *Config) ScopeSpec() scope.Spec {
	return scope.Spec{
		Mode:    scope.Mode(c.Engagement.Mode),
		Include: c.Scope.Include,
		Exclude: c.Scope.Exclude,
	}
}

// IntelPath is the absolute path of the scadawatch intel file, or "" when none
// is configured. A relative path is resolved against the config directory.
func (c *Config) IntelPath() string {
	f := strings.TrimSpace(c.Intel.File)
	if f == "" {
		return ""
	}
	if filepath.IsAbs(f) {
		return f
	}
	return filepath.Join(c.Dir, f)
}

// DataDir is where the workspace keeps its database and evidence files.
func (c *Config) DataDir() string { return filepath.Join(c.Dir, ".artex-lite") }

// DBPath is the workspace database path.
func (c *Config) DBPath() string { return filepath.Join(c.DataDir(), "workspace.db") }

// Template returns a commented starter config.
func Template(name, mode string) string {
	includeHint := `# include = ["app.example.com", "*.api.example.com", "203.0.113.0/24"]`
	if mode == string(scope.ModeLab) {
		includeHint = `# include = ["localhost", "127.0.0.1", "192.168.56.0/24"]`
	}
	return fmt.Sprintf(`# ARTEX Lite Hornet workspace configuration.
# Test only systems you own or are explicitly authorized to test.

[engagement]
name = %q
# "engagement": authorized real targets. "lab": loopback and private ranges only.
mode = %q
goal = ""

[scope]
# Nothing runs until at least one include rule is set. Exclude always wins.
# Forms: host name, *.domain (subdomains only), IP address, CIDR range.
%s
include = []
exclude = []

[llm]
provider = "anthropic"   # anthropic | openai | ollama
model = ""
base_url = ""            # optional, e.g. http://localhost:11434 for ollama
# api_key_env = "ANTHROPIC_API_KEY"   # the key itself is never stored here

[budget]
task_tokens = %d     # whole engagement; the run pauses when reached
intent_tokens = %d   # one task; it ends as exhausted when reached
context_tokens = %d   # older tool outputs are dropped from the prompt past ~60%% of this
intent_turns = %d
requests_per_second = %d   # per target host; short bursts are allowed

[exec]
# Extra programs run_command may use, beyond the built-in allow list
# (nmap, httpx, nuclei, ffuf, curl, ...). Shells, interpreters and
# destructive tools stay blocked whatever is listed here.
allow = []

# [intel]
# Optional scadawatch targets.json, exposed read-only via the
# scadawatch_evidence tool. Leads only; never scope or findings.
# file = "targets.json"

# [authorization]
# Who asserted permission to test these targets. Recorded for the audit
# trail; artex cannot verify it. The sw2artex bridge fills this in.
# operator = ""
# ref = ""
# authorized_at = ""
`, name, mode, includeHint, DefaultTaskTokens, DefaultIntentTokens, DefaultContextTokens, DefaultIntentTurns, DefaultRequestsPerSecond)
}

// WriteTemplate creates dir/artex-lite.toml; it refuses to overwrite.
func WriteTemplate(dir, name, mode string) (string, error) {
	path := filepath.Join(dir, FileName)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("%s already exists; not overwriting", path)
		}
		return "", err
	}
	defer f.Close()
	_, err = f.WriteString(Template(name, mode))
	return path, err
}
