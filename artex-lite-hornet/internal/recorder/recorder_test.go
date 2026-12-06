package recorder

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/scope"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/store"
)

func setup(t *testing.T, include ...string) (*Recorder, *store.Engagement, *Blobs) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "ws.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	eng, err := st.CreateEngagement(ctx, "lab", store.ModeLab, "", include, nil)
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
	blobs := NewBlobs(filepath.Join(dir, "blobs"))
	return New(eng, gate, blobs, Options{}), eng, blobs
}

func TestRecordsAndVerifies(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "Express")
		w.Write([]byte("<html>Welcome, guest</html>"))
	}))
	defer srv.Close()
	rec, eng, blobs := setup(t, "127.0.0.0/8")
	ctx := context.Background()

	req, _ := http.NewRequest("POST", srv.URL+"/login", strings.NewReader("user=a"))
	res, err := rec.Do(ctx, 0, req)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != 200 || !strings.Contains(string(res.Body), "guest") {
		t.Fatalf("result = %+v", res)
	}
	for quote, want := range map[string]bool{
		"X-Powered-By: Express": true,
		"Welcome, guest":        true,
		"HTTP 200 OK":           true,
		"Welcome, admin":        false,
		"   ":                   false,
	} {
		ok, err := VerifyQuote(ctx, eng, blobs, res.ExchangeID, quote)
		if err != nil || ok != want {
			t.Errorf("VerifyQuote(%q) = %v %v, want %v", quote, ok, err, want)
		}
	}
	x, _ := eng.Exchange(ctx, res.ExchangeID)
	if reqBody, _ := blobs.Get(x.ReqBodySHA); string(reqBody) != "user=a" {
		t.Fatalf("request body = %q", reqBody)
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/", http.StatusFound)
	}))
	defer srv.Close()
	rec, _, _ := setup(t, "127.0.0.0/8")
	req, _ := http.NewRequest("GET", srv.URL, nil)
	res, err := rec.Do(context.Background(), 0, req)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != http.StatusFound || res.Header.Get("Location") == "" {
		t.Fatalf("redirect should come back to the agent, got %d", res.Status)
	}
}

func TestOutOfScopeIsDeniedAndNotRecorded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("request reached an out-of-scope server")
	}))
	defer srv.Close()
	rec, eng, _ := setup(t, "192.168.56.0/24")
	req, _ := http.NewRequest("GET", srv.URL, nil)
	_, err := rec.Do(context.Background(), 0, req)
	if !scope.IsDenied(err) {
		t.Fatalf("err = %v, want a scope denial", err)
	}
	if _, err := eng.Exchange(context.Background(), 1); err == nil {
		t.Fatal("a denied request was recorded as an exchange")
	}
}
