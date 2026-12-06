package engine

import (
	"strings"
	"testing"
)

// Child processes get an allow-listed environment: API keys and other secrets
// in the operator's environment never reach them, and every proxy variable
// points at the scope proxy.
func TestExecEnvDropsSecrets(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-secret")
	t.Setenv("ZAI_API_KEY", "zai-secret")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")
	t.Setenv("HTTPS_PROXY", "http://evil.example:8080")
	env := execEnv("127.0.0.1:4567")
	joined := strings.Join(env, "\n")
	for _, secret := range []string{"sk-ant-secret", "zai-secret", "aws-secret", "evil.example"} {
		if strings.Contains(joined, secret) {
			t.Fatalf("child environment leaks %q:\n%s", secret, joined)
		}
	}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		if !strings.Contains(joined, k+"=http://127.0.0.1:4567\n") && !strings.HasSuffix(joined, k+"=http://127.0.0.1:4567") {
			t.Fatalf("%s does not point at the scope proxy:\n%s", k, joined)
		}
	}
	if !strings.Contains(joined, "NO_PROXY=\n") {
		t.Fatalf("NO_PROXY must be cleared:\n%s", joined)
	}
}
