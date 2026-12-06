package engine

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/norma/tool"
)

const maxDecodeOutput = 8000

// decodeTool decodes common encodings locally, so a worker does not reach for
// python or jq (and an approval prompt) just to read a token.
func (r *run) decodeTool(nodeID int64) tool.CoreTool {
	type in struct {
		Value    string `json:"value"`
		Encoding string `json:"encoding"`
	}
	t := tool.Build(tool.Spec{
		Name: "decode",
		Description: "Decode a value locally: base64, base64url, url (percent-encoding), hex, or jwt (header and payload; the signature is not checked). " +
			"encoding \"auto\" (default) recognises a JWT and otherwise tries url, base64url, base64 and hex. Sends nothing to the target.",
		Schema: obj(map[string]any{
			"value":    str("the encoded text"),
			"encoding": map[string]any{"type": "string", "enum": []string{"auto", "jwt", "base64", "base64url", "url", "hex"}},
		}, "value"),
		Run: func(_ context.Context, input json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			v, err := decode[in](input)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			out, err := decodeValue(strings.TrimSpace(v.Value), v.Encoding)
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			if len(out) > maxDecodeOutput {
				out = out[:maxDecodeOutput] + fmt.Sprintf("\n[... %d more bytes]", len(out)-maxDecodeOutput)
			}
			return tool.Text(out), nil
		},
	})
	return r.guard.Wrap(t, nodeID, internal("decode"))
}

func decodeValue(v, enc string) (string, error) {
	if v == "" {
		return "", fmt.Errorf("value is empty")
	}
	switch enc {
	case "", "auto":
		if out, err := decodeJWT(v); err == nil {
			return "jwt:\n" + out, nil
		}
		if strings.Contains(v, "%") || strings.Contains(v, "+") && !looksBase64(v) {
			if s, err := url.QueryUnescape(v); err == nil && s != v {
				return "url:\n" + s, nil
			}
		}
		if b, err := b64(v); err == nil {
			return "base64:\n" + show(b), nil
		}
		if b, err := hex.DecodeString(v); err == nil {
			return "hex:\n" + show(b), nil
		}
		return "", fmt.Errorf("not recognised as jwt, url, base64 or hex; name the encoding")
	case "jwt":
		return decodeJWT(v)
	case "base64", "base64url":
		b, err := b64(v)
		if err != nil {
			return "", err
		}
		return show(b), nil
	case "url":
		return url.QueryUnescape(v)
	case "hex":
		b, err := hex.DecodeString(strings.TrimPrefix(v, "0x"))
		if err != nil {
			return "", err
		}
		return show(b), nil
	}
	return "", fmt.Errorf("unknown encoding %q", enc)
}

// b64 accepts standard or URL alphabets, padded or not.
func b64(v string) ([]byte, error) {
	v = strings.TrimRight(v, "=")
	if strings.ContainsAny(v, "-_") {
		return base64.RawURLEncoding.DecodeString(v)
	}
	return base64.RawStdEncoding.DecodeString(v)
}

func looksBase64(v string) bool {
	_, err := b64(v)
	return err == nil && len(v)%4 != 1
}

func decodeJWT(v string) (string, error) {
	v = strings.TrimPrefix(strings.TrimPrefix(v, "Bearer "), "bearer ")
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("a JWT has three dot-separated parts, got %d", len(parts))
	}
	var b strings.Builder
	for i, name := range []string{"header", "payload"} {
		raw, err := b64(parts[i])
		if err != nil || !json.Valid(raw) {
			return "", fmt.Errorf("JWT %s is not base64url JSON", name)
		}
		var pretty bytes.Buffer
		_ = json.Indent(&pretty, raw, "", "  ")
		fmt.Fprintf(&b, "%s: %s\n", name, pretty.String())
	}
	sig, _ := b64(parts[2])
	fmt.Fprintf(&b, "signature: %d bytes (not verified)", len(sig))
	return b.String(), nil
}

// show prints decoded bytes as text when they are text, else as hex.
func show(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	return fmt.Sprintf("[%d bytes, not text] %s", len(b), hex.EncodeToString(b))
}
