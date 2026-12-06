// Package recorder sends the agent's HTTP requests and keeps them as evidence.
//
// Every request dials through the scope gate (scope.Gate.DialContext), so an
// out-of-scope target is never contacted, redirects included: redirects are not
// followed automatically, each hop is its own recorded exchange. Request and
// response bodies are stored content-addressed next to the database.
package recorder

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/ratelimit"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/scope"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/store"
)

// MaxBody is the most response bytes kept per exchange.
const MaxBody = 2 << 20

// Blobs is a content-addressed file store.
type Blobs struct{ dir string }

// NewBlobs returns a blob store rooted at dir.
func NewBlobs(dir string) *Blobs { return &Blobs{dir: dir} }

// Put stores data and returns its sha256. Empty data stores nothing and returns "".
func (b *Blobs) Put(data []byte) (string, error) {
	if len(data) == 0 {
		return "", nil
	}
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	path := b.path(sha)
	if _, err := os.Stat(path); err == nil {
		return sha, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return "", err
	}
	return sha, os.Rename(tmp, path)
}

// Get returns the blob for sha ("" returns nil).
func (b *Blobs) Get(sha string) ([]byte, error) {
	if sha == "" {
		return nil, nil
	}
	if len(sha) != 64 || strings.Trim(sha, "0123456789abcdef") != "" {
		return nil, fmt.Errorf("bad blob id %q", sha)
	}
	return os.ReadFile(b.path(sha))
}

// Size returns the stored size of a blob, or -1 if it is missing.
func (b *Blobs) Size(sha string) int64 {
	if len(sha) < 2 {
		return -1
	}
	fi, err := os.Stat(b.path(sha))
	if err != nil {
		return -1
	}
	return fi.Size()
}

func (b *Blobs) path(sha string) string { return filepath.Join(b.dir, sha[:2], sha) }

// Recorder sends and records HTTP requests for one engagement.
type Recorder struct {
	eng     *store.Engagement
	blobs   *Blobs
	client  *http.Client
	limiter *ratelimit.PerHost
}

// Options configure a Recorder.
type Options struct {
	// InsecureTLS skips certificate checks (lab targets with self-signed certs).
	InsecureTLS bool
	// Timeout bounds one request, response body included. Default 30s.
	Timeout time.Duration
	// Limiter paces requests per host; nil means no limit.
	Limiter *ratelimit.PerHost
}

// New returns a Recorder whose requests are confined by gate.
func New(eng *store.Engagement, gate *scope.Gate, blobs *Blobs, opt Options) *Recorder {
	if opt.Timeout == 0 {
		opt.Timeout = 30 * time.Second
	}
	tr := &http.Transport{
		Proxy:                 nil, // never route through an environment proxy
		DialContext:           gate.DialContext(&net.Dialer{Timeout: 10 * time.Second}),
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: opt.InsecureTLS}, //nolint:gosec // lab option
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: opt.Timeout,
		MaxIdleConnsPerHost:   4,
	}
	return &Recorder{
		eng:     eng,
		blobs:   blobs,
		limiter: opt.Limiter,
		client: &http.Client{
			Transport:     tr,
			Timeout:       opt.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// Result is what the agent sees of one exchange.
type Result struct {
	ExchangeID int64
	Status     int
	Header     http.Header
	Body       []byte
	Truncated  bool
}

// Do sends req and records it under nodeID. A scope denial returns an error
// for which scope.IsDenied is true, and nothing is recorded.
func (r *Recorder) Do(ctx context.Context, nodeID int64, req *http.Request) (*Result, error) {
	var reqBody []byte
	if req.Body != nil {
		var err error
		if reqBody, err = io.ReadAll(io.LimitReader(req.Body, MaxBody+1)); err != nil {
			return nil, err
		}
		req.Body.Close()
		if len(reqBody) > MaxBody {
			return nil, fmt.Errorf("request body larger than %d bytes", MaxBody)
		}
		req.Body = io.NopCloser(bytes.NewReader(reqBody))
		req.ContentLength = int64(len(reqBody))
	}
	req = req.WithContext(ctx)
	if err := r.limiter.Wait(ctx, req.URL.Hostname()); err != nil {
		return nil, err
	}
	started := time.Now()
	resp, err := r.client.Do(req)
	if err != nil {
		var denied *scope.DeniedError
		if errors.As(err, &denied) {
			return nil, denied
		}
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	truncated := len(body) > MaxBody
	if truncated {
		body = body[:MaxBody]
	}
	duration := time.Since(started)

	reqSHA, err := r.blobs.Put(reqBody)
	if err != nil {
		return nil, err
	}
	respSHA, err := r.blobs.Put(body)
	if err != nil {
		return nil, err
	}
	reqHeaders := req.Header.Clone()
	if req.Host != "" {
		reqHeaders.Set("Host", req.Host)
	}
	id, err := r.eng.RecordExchange(ctx, store.Exchange{
		NodeID: nodeID, Source: "http", Method: req.Method, URL: req.URL.String(), Host: req.URL.Hostname(),
		Status: resp.StatusCode, ReqHeaders: reqHeaders, RespHeaders: resp.Header,
		ReqBodySHA: reqSHA, RespBodySHA: respSHA, StartedAt: started, Duration: duration,
	})
	if err != nil {
		return nil, err
	}
	return &Result{ExchangeID: id, Status: resp.StatusCode, Header: resp.Header, Body: body, Truncated: truncated}, nil
}

// ResponseText renders a stored exchange's response the way quotes are
// checked against it: status line, "Name: value" header lines, blank line, body.
func ResponseText(x *store.Exchange, body []byte) string {
	var b strings.Builder
	if x.Source == "exec" {
		fmt.Fprintf(&b, "exit status %d\n\n", x.Status)
		b.Write(body)
		return b.String()
	}
	fmt.Fprintf(&b, "HTTP %d %s\n", x.Status, http.StatusText(x.Status))
	names := make([]string, 0, len(x.RespHeaders))
	for k := range x.RespHeaders {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		for _, v := range x.RespHeaders[k] {
			fmt.Fprintf(&b, "%s: %s\n", k, v)
		}
	}
	b.WriteString("\n")
	b.Write(body)
	return b.String()
}

// VerifyQuote reports whether quote occurs verbatim in the stored response of
// exchange id. This is what makes a finding "verified".
func VerifyQuote(ctx context.Context, eng *store.Engagement, blobs *Blobs, id int64, quote string) (bool, error) {
	if strings.TrimSpace(quote) == "" {
		return false, nil
	}
	x, err := eng.Exchange(ctx, id)
	if err != nil {
		return false, err
	}
	body, err := blobs.Get(x.RespBodySHA)
	if err != nil {
		return false, err
	}
	return strings.Contains(ResponseText(x, body), quote), nil
}
