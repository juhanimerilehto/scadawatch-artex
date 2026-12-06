package engine

import (
	"errors"
	"fmt"
	"os"

	"github.com/Autumn-27/norma/llm"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/config"
)

// NewProvider builds the LLM provider from the [llm] section. The model
// endpoint is not a target, so it is not routed through the scope gate.
func NewProvider(c *config.Config) (llm.Provider, error) {
	if c.LLM.Model == "" {
		return nil, errors.New("llm.model is not set in artex-lite.toml")
	}
	cfg := llm.Config{Model: c.LLM.Model, BaseURL: c.LLM.BaseURL}
	switch c.LLM.Provider {
	case "", "anthropic":
		cfg.Format = llm.FormatAnthropic
	case "openai":
		cfg.Format = llm.FormatOpenAI
	case "ollama":
		cfg.Format = llm.FormatOpenAI
		if cfg.BaseURL == "" {
			cfg.BaseURL = "http://localhost:11434/v1"
		}
		cfg.APIKey = "ollama"
	default:
		return nil, fmt.Errorf("unsupported llm.provider %q", c.LLM.Provider)
	}
	if cfg.APIKey == "" {
		cfg.APIKey = os.Getenv(c.LLM.APIKeyEnv)
		if cfg.APIKey == "" {
			return nil, fmt.Errorf("set %s to your API key", c.LLM.APIKeyEnv)
		}
	}
	return llm.NewProvider(cfg)
}
