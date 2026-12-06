package engine

import (
	"strings"
	"testing"
)

func TestDecodeValue(t *testing.T) {
	jwt := "eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.eyJkYXRhIjp7ImlkIjoxLCJyb2xlIjoiYWRtaW4ifX0."
	cases := []struct{ in, enc, want string }{
		{jwt, "", `"alg": "none"`},
		{"Bearer " + jwt, "jwt", `"role": "admin"`},
		{"%27%29%20OR%201%3D1--", "", "') OR 1=1--"},
		{"aGVsbG8gd29ybGQ=", "", "hello world"},
		{"aGk_Pz8-", "base64url", "hi???"[:2]},
		{"68656c6c6f", "hex", "hello"},
		{"0xff00", "hex", "[2 bytes, not text] ff00"},
	}
	for _, c := range cases {
		got, err := decodeValue(c.in, c.enc)
		if err != nil || !strings.Contains(got, c.want) {
			t.Errorf("decodeValue(%q, %q) = %q, %v; want %q", c.in, c.enc, got, err, c.want)
		}
	}
	if _, err := decodeValue("a.b.c", "jwt"); err == nil {
		t.Error("garbage JWT must fail")
	}
	if _, err := decodeValue("!!!", ""); err == nil {
		t.Error("undecodable value must fail")
	}
	if _, err := decodeValue("x", "rot13"); err == nil {
		t.Error("unknown encoding must fail")
	}
}
