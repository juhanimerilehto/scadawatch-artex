package browser

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/doctor"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/recorder"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/scope"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/store"
)

func TestBrowserWithRealChrome(t *testing.T) {
	if testing.Short() {
		t.Skip("starts Chrome")
	}
	exe := doctor.FindBrowser()
	if exe == "" {
		t.Skip("no Chrome or Edge installed")
	}

	var outsideHits atomic.Int32
	outside := serverOn(t, "127.0.0.2", false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outsideHits.Add(1)
	}))
	inside := serverOn(t, "127.0.0.1", false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("X-Powered-By", "TestShop")
			fmt.Fprintf(w, `<html><head><title>Test Shop</title></head><body>
<h1>Welcome to the test shop</h1>
<img src="%s/pixel.png">
<form action="/search" method="get"><input name="q" id="q"><button id="go" type="submit">Search</button></form>
<a href="/about">About</a>
<script>fetch('/api/items').then(r => r.text()).then(t => document.title = 'Test Shop (' + t + ')')</script>
</body></html>`, outside.URL)
		case "/api/items":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"items":3}`)
		case "/search":
			fmt.Fprintf(w, "<html><body>Results for %s</body></html>", r.URL.Query().Get("q"))
		default:
			http.NotFound(w, r)
		}
	}))

	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "ws.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	include := []string{"127.0.0.1/32"}
	eng, err := st.CreateEngagement(ctx, "b", store.ModeLab, "", include, nil)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := scope.New(scope.Spec{Mode: scope.ModeLab, Include: include}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := gate.Freeze(ctx, nil); err != nil {
		t.Fatal(err)
	}
	blobs := recorder.NewBlobs(filepath.Join(dir, "blobs"))
	b := New(eng, gate, blobs, Options{ExecPath: exe, ProfileDir: filepath.Join(dir, "profile"), Headless: true, Logf: t.Logf})
	defer b.Close()
	b.SetNode(0)

	out, err := b.Navigate(ctx, inside.URL+"/")
	if err != nil {
		t.Fatalf("navigate: %v", err)
	}
	var doc, api int64
	for _, x := range out.Exchanges {
		switch {
		case strings.HasSuffix(x.URL, "/") && x.Status == 200:
			doc = x.ID
		case strings.HasSuffix(x.URL, "/api/items"):
			api = x.ID
		}
	}
	if doc == 0 || api == 0 {
		t.Fatalf("exchanges = %+v, want the document and the fetch", out.Exchanges)
	}
	if outsideHits.Load() != 0 {
		t.Fatal("the out-of-scope image was fetched")
	}
	if len(out.Blocked) != 1 || !strings.Contains(out.Blocked[0], "127.0.0.2") {
		t.Errorf("blocked = %v, want only the page's out-of-scope image (no browser background noise)", out.Blocked)
	}
	for id, quote := range map[int64]string{doc: "X-Powered-By: TestShop", api: `{"items":3}`} {
		if ok, err := recorder.VerifyQuote(ctx, eng, blobs, id, quote); !ok || err != nil {
			t.Errorf("quote %q not verifiable in exchange %d (%v)", quote, id, err)
		}
	}

	page, err := b.Page(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		Text  string `json:"text"`
		Forms []struct {
			Fields []struct{ Name string } `json:"fields"`
		} `json:"forms"`
	}
	if err := json.Unmarshal([]byte(page), &p); err != nil || !strings.Contains(p.Text, "Welcome to the test shop") ||
		len(p.Forms) != 1 || p.Forms[0].Fields[0].Name != "q" {
		t.Fatalf("page = %s (%v)", page, err)
	}

	if _, err := b.Fill(ctx, "#q", "hello"); err != nil {
		t.Fatalf("fill: %v", err)
	}
	out, err = b.Click(ctx, "#go")
	if err != nil {
		t.Fatalf("click: %v", err)
	}
	if !strings.Contains(out.URL, "/search?q=hello") {
		t.Fatalf("after submit URL = %s", out.URL)
	}

	if _, err := b.Navigate(ctx, outside.URL+"/"); !scope.IsDenied(err) {
		t.Fatalf("navigate out of scope: err = %v, want a scope denial", err)
	}
	if outsideHits.Load() != 0 {
		t.Fatal("out-of-scope server was reached")
	}
}
