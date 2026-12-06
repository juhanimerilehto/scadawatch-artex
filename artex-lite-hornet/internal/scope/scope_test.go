package scope

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

// fakeResolver maps host names to fixed answers.
type fakeResolver struct {
	answers map[string][]string
}

func (f *fakeResolver) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	raw, ok := f.answers[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	out := make([]netip.Addr, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, nil
}

func mustGate(t *testing.T, spec Spec, r Resolver) *Gate {
	t.Helper()
	g, err := New(spec, r)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return g
}

func TestNewRejects(t *testing.T) {
	cases := []struct {
		name string
		spec Spec
		want string
	}{
		{"no include", Spec{}, "no include rules"},
		{"only blanks", Spec{Include: []string{" ", ""}}, "no include rules"},
		{"url", Spec{Include: []string{"https://example.com/app"}}, "looks like a URL"},
		{"path", Spec{Include: []string{"example.com/app"}}, "looks like a URL"},
		{"inner wildcard", Spec{Include: []string{"app.*.example.com"}}, "leading *."},
		{"bare wildcard", Spec{Include: []string{"*.com"}}, "wildcard"},
		{"garbage", Spec{Include: []string{"exa mple"}}, "not a CIDR"},
		{"lab public range", Spec{Mode: ModeLab, Include: []string{"8.8.8.0/24"}}, "lab mode"},
		{"lab range spills public", Spec{Mode: ModeLab, Include: []string{"10.0.0.0/7"}}, "lab mode"},
		{"bad mode", Spec{Mode: "yolo", Include: []string{"example.com"}}, "unknown scope mode"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := New(c.spec, &fakeResolver{})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to contain %q", err, c.want)
			}
		})
	}
}

// TestFrozenSetModel proves the frozen-set scope model:
// 1. Targets are resolved once at Freeze()
// 2. Addresses in the frozen set are allowed with no per-dial check
// 3. Addresses NOT in the frozen set are denied
func TestFrozenSetModel(t *testing.T) {
	r := &fakeResolver{answers: map[string][]string{
		"app.example.com":  {"93.184.216.34"},
		"api.example.com":  {"93.184.216.35"},
		"evil.example.com": {"93.184.216.99"}, // not in declared targets
	}}
	g := mustGate(t, Spec{
		Include: []string{"*.example.com", "198.51.100.0/24"},
	}, r)

	// Freeze with declared targets
	targets := []string{"app.example.com", "api.example.com", "198.51.100.10"}
	frozen, decisions, err := g.Freeze(context.Background(), targets)
	if err != nil {
		t.Fatalf("Freeze: %v", err)
	}

	for _, d := range decisions {
		if !d.Allowed {
			t.Errorf("declared target %q was denied: %v", d.Target, d)
		}
	}
	if _, ok := frozen.Host("app.example.com"); !ok {
		t.Fatal("declared hostname was not pinned")
	}
	if frozen.Contains(netip.MustParseAddr("198.51.100.20")) == false {
		t.Fatal("address inside a compiled CIDR is not in the frozen set")
	}

	// Check the frozen set contains the expected addresses
	expectedAddrs := []netip.Addr{
		netip.MustParseAddr("93.184.216.34"), // app.example.com
		netip.MustParseAddr("93.184.216.35"), // api.example.com
		netip.MustParseAddr("198.51.100.10"), // direct IP
	}
	for _, addr := range expectedAddrs {
		if !frozen.Contains(addr) {
			t.Errorf("frozen set missing declared address %s", addr)
		}
	}

	// Address NOT in frozen set should be denied
	evilAddr := netip.MustParseAddr("93.184.216.99")
	if frozen.Contains(evilAddr) {
		t.Errorf("frozen set contains undeclared address %s", evilAddr)
	}
}

// TestFrozenSetFastPath proves dials within the frozen set are fast (no per-dial DNS check).
func TestFrozenSetFastPath(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "ok")
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())

	resolveCount := 0
	r := &fakeResolver{answers: map[string][]string{
		"target.lab": {"127.0.0.1"},
	}}
	countingResolver := &countingResolver{base: r, count: &resolveCount}

	g := mustGate(t, Spec{Mode: ModeLab, Include: []string{"target.lab"}}, countingResolver)

	// Freeze (this resolves once)
	_, _, err := g.Freeze(context.Background(), []string{"target.lab"})
	if err != nil {
		t.Fatalf("Freeze: %v", err)
	}
	freezeResolves := resolveCount

	// Make multiple requests using the frozen set
	client := &http.Client{Transport: &http.Transport{DialContext: g.DialContext(nil)}}
	for i := 0; i < 5; i++ {
		resp, err := client.Get("http://target.lab:" + port + "/")
		if err != nil {
			t.Fatalf("request %d failed: %v", i, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(body) != "ok" {
			t.Fatalf("request %d: body = %q", i, body)
		}
	}

	if resolveCount != freezeResolves {
		t.Errorf("resolver called %d times, want %d (freeze only; dials must not re-resolve)", resolveCount, freezeResolves)
	}
}

// TestUndeclaredTargetBlocked proves undeclared targets are denied even in lab mode.
func TestUndeclaredTargetBlocked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("undeclared target reached the server")
	}))
	defer srv.Close()

	g := mustGate(t, Spec{Mode: ModeLab, Include: []string{"192.168.56.0/24"}}, &fakeResolver{})
	_, _, err := g.Freeze(context.Background(), []string{"192.168.56.10"})
	if err != nil {
		t.Fatalf("Freeze: %v", err)
	}

	client := &http.Client{Transport: &http.Transport{DialContext: g.DialContext(nil)}}
	_, err = client.Get(srv.URL) // 127.0.0.1 is not in the frozen set
	if err == nil || !IsDenied(err) {
		t.Fatalf("err = %v, want a scope denial", err)
	}
}

// TestLabMode proves lab mode constraints are enforced during Freeze.
func TestLabMode(t *testing.T) {
	r := &fakeResolver{answers: map[string][]string{
		"juice.lab":  {"127.0.0.1"},
		"escape.lab": {"93.184.216.34"}, // public address
		"localhost":  {"127.0.0.1", "::1"},
	}}
	g := mustGate(t, Spec{Mode: ModeLab, Include: []string{"juice.lab", "escape.lab", "localhost", "192.168.56.0/24"}}, r)

	targets := []string{"juice.lab", "escape.lab", "localhost", "192.168.56.20"}
	_, decisions, err := g.Freeze(context.Background(), targets)
	if err == nil {
		t.Fatal("Freeze succeeded with a public lab target")
	}
	if g.IsFrozen() {
		t.Fatal("a refused freeze must not install the set")
	}
	byTarget := map[string]Decision{}
	for _, d := range decisions {
		byTarget[d.Target] = d
	}
	for _, name := range []string{"juice.lab", "localhost", "192.168.56.20", "192.168.56.0/24"} {
		if d, ok := byTarget[name]; !ok || !d.Allowed {
			t.Errorf("%q should be allowed in lab mode: %v", name, d)
		}
	}
	if d := byTarget["escape.lab"]; d.Allowed {
		t.Errorf("escape.lab should be denied (resolves to a public address): %v", d)
	}
}

// TestAddressTricks proves address encoding tricks are still blocked.
func TestAddressTricks(t *testing.T) {
	r := &fakeResolver{answers: map[string][]string{
		"nat64.example.com":     {"64:ff9b::a00:5"}, // NAT64 of 10.0.0.5
		"sixtofour.example.com": {"2002:7f00:1::1"}, // 6to4 of 127.0.0.1
		"public6.example.com":   {"2606:4700::6810:84e5"},
	}}
	g := mustGate(t, Spec{Include: []string{"*.example.com"}}, r)

	// Try freezing various address tricks
	trickTargets := []string{
		"2130706433",            // non-standard form of 127.0.0.1
		"127.1",                 // short form
		"0x7f.0.0.1",            // hex
		"nat64.example.com",     // embeds private address
		"sixtofour.example.com", // embeds loopback
	}
	_, decisions, err := g.Freeze(context.Background(), trickTargets)
	if err == nil {
		t.Fatal("Freeze succeeded with address tricks")
	}
	if g.IsFrozen() {
		t.Fatal("refused freeze installed a set")
	}
	for _, d := range decisions {
		if d.Allowed {
			t.Errorf("%q should be denied (address trick): %v", d.Target, d)
		}
	}

	g2 := mustGate(t, Spec{Include: []string{"*.example.com"}}, r)
	_, decisions2, err := g2.Freeze(context.Background(), []string{"public6.example.com"})
	if err != nil {
		t.Fatalf("public IPv6 freeze: %v", err)
	}
	if len(decisions2) == 0 || !decisions2[0].Allowed {
		t.Errorf("public6.example.com denied: %v", decisions2)
	}
}

// TestCheckPrefix validates CIDR range checking still works.
func TestCheckPrefix(t *testing.T) {
	g := mustGate(t, Spec{
		Include: []string{"198.51.100.0/24"},
		Exclude: []string{"198.51.100.66"},
	}, &fakeResolver{})

	cases := []struct {
		prefix string
		allow  bool
		reason string
	}{
		{"198.51.100.0/28", true, "inside included range"},
		{"198.51.100.64/30", false, "overlaps an exclude rule"},
		{"198.51.200.0/24", false, "not inside any included range"},
	}
	for _, c := range cases {
		d := g.CheckPrefix(netip.MustParsePrefix(c.prefix))
		if d.Allowed != c.allow || !strings.Contains(d.Reason, c.reason) {
			t.Errorf("CheckPrefix(%q) = %v, want allow=%v with reason containing %q", c.prefix, d, c.allow, c.reason)
		}
	}
}

// countingResolver wraps a resolver and counts calls.
type countingResolver struct {
	base  Resolver
	count *int
}

func (c *countingResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	*c.count++
	return c.base.LookupNetIP(ctx, network, host)
}

// TestFreezeIdempotency proves calling Freeze twice fails.
func TestFreezeIdempotency(t *testing.T) {
	r := &fakeResolver{answers: map[string][]string{
		"app.example.com": {"93.184.216.34"},
	}}
	g := mustGate(t, Spec{Include: []string{"*.example.com"}}, r)

	_, _, err := g.Freeze(context.Background(), []string{"app.example.com"})
	if err != nil {
		t.Fatalf("first Freeze: %v", err)
	}

	_, _, err = g.Freeze(context.Background(), []string{"app.example.com"})
	if err == nil {
		t.Fatal("second Freeze should fail")
	}
	if !strings.Contains(err.Error(), "already frozen") {
		t.Errorf("err = %v, want 'already frozen'", err)
	}
}

// TestDialBeforeFreeze proves dialing before Freeze fails.
func TestDialBeforeFreeze(t *testing.T) {
	g := mustGate(t, Spec{Include: []string{"192.168.1.0/24"}}, &fakeResolver{})

	dialer := g.DialContext(nil)
	_, err := dialer(context.Background(), "tcp", "192.168.1.1:80")
	if err == nil {
		t.Fatal("dial before Freeze should fail")
	}
	if !strings.Contains(err.Error(), "not frozen") {
		t.Errorf("err = %v, want 'not frozen'", err)
	}
}
