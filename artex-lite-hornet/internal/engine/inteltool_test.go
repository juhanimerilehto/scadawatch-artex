package engine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sampleIntel = `{
  "source": "map.json",
  "targets": [
    {"ip": "192.0.2.10", "priority": "P1", "org": "Example Oy", "asn": "AS64500",
     "country": "FI", "hostnames": ["plc.example.fi"],
     "services": [{"port": 502, "transport": "tcp", "protocol": "Modbus",
       "unauthenticated": true, "product": "BMX", "version": "v2.1",
       "reasons": "CISA KEV: CVE-2021-22779"}],
     "cves": [{"cve": "CVE-2021-22779", "cvss": 9.8, "epss": 0.61, "kev": true,
       "exploit_count": 1, "poc_count": 3}]},
    {"ip": "192.0.2.11", "priority": "P2", "services": [], "cves": []}
  ]
}`

func intelRun(t *testing.T, body string) (*run, func()) {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "targets.json")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	r := &run{}
	r.IntelFile = p
	return r, func() {}
}

func callIntel(t *testing.T, r *run, ip string) (string, bool) {
	t.Helper()
	tl := r.scadawatchEvidenceTool(1)
	arg, _ := json.Marshal(map[string]string{"ip": ip})
	res, err := tl.Call(context.Background(), arg, nil)
	if err != nil {
		t.Fatalf("tool returned go error: %v", err)
	}
	return res.Flatten(), res.IsError
}

func TestIntelListsHosts(t *testing.T) {
	r, done := intelRun(t, sampleIntel)
	defer done()
	out, isErr := callIntel(t, r, "")
	if isErr {
		t.Fatalf("listing should not error: %s", out)
	}
	for _, want := range []string{"192.0.2.10", "192.0.2.11", "UNVERIFIED"} {
		if !strings.Contains(out, want) {
			t.Errorf("list output missing %q:\n%s", want, out)
		}
	}
}

func TestIntelHostDetail(t *testing.T) {
	r, done := intelRun(t, sampleIntel)
	defer done()
	out, isErr := callIntel(t, r, "192.0.2.10")
	if isErr {
		t.Fatalf("detail should not error: %s", out)
	}
	for _, want := range []string{"Modbus/502/tcp", "unauthenticated", "CVE-2021-22779",
		"CISA KEV", "1 public exploit", "UNVERIFIED"} {
		if !strings.Contains(out, want) {
			t.Errorf("detail missing %q:\n%s", want, out)
		}
	}
}

func TestIntelUnknownHostErrors(t *testing.T) {
	r, done := intelRun(t, sampleIntel)
	defer done()
	out, isErr := callIntel(t, r, "203.0.113.9")
	if !isErr {
		t.Fatalf("unknown host should error, got: %s", out)
	}
	if !strings.Contains(out, "192.0.2.10") {
		t.Errorf("error should list known hosts: %s", out)
	}
}

func TestIntelMissingFileErrors(t *testing.T) {
	r := &run{}
	r.IntelFile = filepath.Join(t.TempDir(), "absent.json")
	out, isErr := callIntel(t, r, "")
	if !isErr {
		t.Fatalf("missing file should error, got: %s", out)
	}
}
