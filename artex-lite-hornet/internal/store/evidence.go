package store

// Evidence, findings, the tool-call audit chain and LLM usage.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Info is an engagement's metadata.
type Info struct {
	ID        int64
	Name      string
	Mode      string
	Goal      string
	State     string
	CreatedAt time.Time
}

// Info returns the engagement's metadata.
func (e *Engagement) Info(ctx context.Context) (Info, error) {
	var in Info
	var created int64
	err := e.s.db.QueryRowContext(ctx, `SELECT id, name, mode, goal, state, created_at FROM engagement WHERE id = ?`, e.ID).
		Scan(&in.ID, &in.Name, &in.Mode, &in.Goal, &in.State, &created)
	in.CreatedAt = time.UnixMilli(created)
	return in, err
}

// SetState sets the engagement state (draft, running, paused, done).
func (e *Engagement) SetState(ctx context.Context, state string) error {
	_, err := e.s.db.ExecContext(ctx, `UPDATE engagement SET state = ? WHERE id = ?`, state, e.ID)
	return err
}

// Nodes returns nodes of one kind, optionally filtered by state, oldest first.
func (e *Engagement) Nodes(ctx context.Context, kind string, states ...string) ([]Node, error) {
	q := `SELECT id FROM node WHERE engagement_id = ? AND kind = ?`
	args := []any{e.ID, kind}
	if len(states) > 0 {
		q += ` AND state IN (` + strings.TrimSuffix(strings.Repeat("?,", len(states)), ",") + `)`
		for _, s := range states {
			args = append(args, s)
		}
	}
	rows, err := e.s.db.QueryContext(ctx, q+` ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	out := make([]Node, 0, len(ids))
	for _, id := range ids {
		n, err := e.Node(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, *n)
	}
	return out, nil
}

// Exchange is one recorded request/response.
type Exchange struct {
	ID          int64
	NodeID      int64
	Source      string // http, browser, exec
	Method      string
	URL         string
	Host        string
	Status      int
	ReqHeaders  map[string][]string
	RespHeaders map[string][]string
	ReqBodySHA  string
	RespBodySHA string
	StartedAt   time.Time
	Duration    time.Duration
}

// RecordExchange stores x and returns its id.
func (e *Engagement) RecordExchange(ctx context.Context, x Exchange) (int64, error) {
	reqH, _ := json.Marshal(nonNil(x.ReqHeaders))
	respH, _ := json.Marshal(nonNil(x.RespHeaders))
	res, err := e.s.db.ExecContext(ctx, `INSERT INTO exchange
(engagement_id, node_id, source, method, url, host, status, req_headers, resp_headers, req_body_sha, resp_body_sha, started_at, duration_ms)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULLIF(?, ''), NULLIF(?, ''), ?, ?)`,
		e.ID, nullID(x.NodeID), x.Source, x.Method, x.URL, x.Host, x.Status, string(reqH), string(respH),
		x.ReqBodySHA, x.RespBodySHA, x.StartedAt.UnixMilli(), x.Duration.Milliseconds())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ExchangeRef names a stored response for search.
type ExchangeRef struct {
	ID          int64
	Method      string
	URL         string
	RespBodySHA string
}

// FindExchanges returns the newest exchanges whose URL contains urlPart (case
// insensitive), one per distinct response body, at most limit.
func (e *Engagement) FindExchanges(ctx context.Context, urlPart string, limit int) ([]ExchangeRef, error) {
	esc := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(urlPart)
	rows, err := e.s.db.QueryContext(ctx, `SELECT id, method, url, COALESCE(resp_body_sha, '') FROM exchange
WHERE engagement_id = ? AND url LIKE ? ESCAPE '\' ORDER BY id DESC`, e.ID, "%"+esc+"%")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExchangeRef
	seen := map[string]bool{}
	for rows.Next() && len(out) < limit {
		var x ExchangeRef
		if err := rows.Scan(&x.ID, &x.Method, &x.URL, &x.RespBodySHA); err != nil {
			return nil, err
		}
		if x.RespBodySHA != "" && seen[x.RespBodySHA] {
			continue
		}
		seen[x.RespBodySHA] = true
		out = append(out, x)
	}
	return out, rows.Err()
}

// RequestRef is a recorded request for the workers' "already fetched" list.
type RequestRef struct {
	ID          int64
	Method      string
	URL         string
	Status      int
	RespBodySHA string
}

// RecentRequests returns the newest HTTP and browser exchanges, one per
// method and URL (the latest), at most limit.
func (e *Engagement) RecentRequests(ctx context.Context, limit int) ([]RequestRef, error) {
	rows, err := e.s.db.QueryContext(ctx, `SELECT id, method, url, COALESCE(status, 0), COALESCE(resp_body_sha, '')
FROM exchange WHERE engagement_id = ? AND source IN ('http', 'browser') ORDER BY id DESC`, e.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RequestRef
	seen := map[string]bool{}
	for rows.Next() && len(out) < limit {
		var x RequestRef
		if err := rows.Scan(&x.ID, &x.Method, &x.URL, &x.Status, &x.RespBodySHA); err != nil {
			return nil, err
		}
		if k := x.Method + " " + x.URL; !seen[k] {
			seen[k] = true
			out = append(out, x)
		}
	}
	return out, rows.Err()
}

// Exchange returns one exchange of this engagement.
func (e *Engagement) Exchange(ctx context.Context, id int64) (*Exchange, error) {
	var (
		x               Exchange
		node            sql.NullInt64
		status          sql.NullInt64
		reqH, respH     string
		reqSHA, respSHA sql.NullString
		started         int64
		duration        sql.NullInt64
	)
	err := e.s.db.QueryRowContext(ctx, `SELECT id, node_id, source, method, url, host, status, req_headers, resp_headers,
req_body_sha, resp_body_sha, started_at, duration_ms FROM exchange WHERE id = ? AND engagement_id = ?`, id, e.ID).
		Scan(&x.ID, &node, &x.Source, &x.Method, &x.URL, &x.Host, &status, &reqH, &respH, &reqSHA, &respSHA, &started, &duration)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("exchange %d: %w", id, ErrNotFound)
	}
	if err != nil {
		return nil, err
	}
	x.NodeID, x.Status = node.Int64, int(status.Int64)
	_ = json.Unmarshal([]byte(reqH), &x.ReqHeaders)
	_ = json.Unmarshal([]byte(respH), &x.RespHeaders)
	x.ReqBodySHA, x.RespBodySHA = reqSHA.String, respSHA.String
	x.StartedAt = time.UnixMilli(started)
	x.Duration = time.Duration(duration.Int64) * time.Millisecond
	return &x, nil
}

// Evidence binds a finding to an exchange and the verbatim quote that proves it.
type Evidence struct {
	ExchangeID int64
	Quote      string
}

// Finding is a reported issue.
type Finding struct {
	ID          int64
	NodeID      int64
	Title       string
	Severity    string
	Status      string // candidate, verified, dismissed
	Fingerprint string
	Description string
	CreatedAt   time.Time
	Evidence    []Evidence
}

// ErrDuplicateFinding means a finding with the same fingerprint exists.
var ErrDuplicateFinding = errors.New("duplicate finding")

// AddFinding stores a finding with its evidence. On a duplicate fingerprint it
// returns the existing id and ErrDuplicateFinding.
func (e *Engagement) AddFinding(ctx context.Context, f Finding) (int64, error) {
	tx, err := e.s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var existing int64
	err = tx.QueryRowContext(ctx, `SELECT id FROM finding WHERE engagement_id = ? AND fingerprint = ?`, e.ID, f.Fingerprint).Scan(&existing)
	if err == nil {
		return existing, ErrDuplicateFinding
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO finding (engagement_id, node_id, title, severity, status, fingerprint, description, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, e.ID, nullID(f.NodeID), f.Title, f.Severity, f.Status, f.Fingerprint, f.Description, e.s.nowMS())
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	for _, ev := range f.Evidence {
		if _, err := tx.ExecContext(ctx, `INSERT INTO finding_evidence (finding_id, exchange_id, quote)
SELECT ?, id, ? FROM exchange WHERE id = ? AND engagement_id = ? ON CONFLICT DO NOTHING`, id, ev.Quote, ev.ExchangeID, e.ID); err != nil {
			return 0, err
		}
	}
	return id, tx.Commit()
}

// Findings returns all findings with their evidence, most severe first.
func (e *Engagement) Findings(ctx context.Context) ([]Finding, error) {
	rows, err := e.s.db.QueryContext(ctx, `SELECT id, node_id, title, severity, status, fingerprint, description, created_at
FROM finding WHERE engagement_id = ?
ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id`, e.ID)
	if err != nil {
		return nil, err
	}
	var out []Finding
	for rows.Next() {
		var f Finding
		var node sql.NullInt64
		var created int64
		if err := rows.Scan(&f.ID, &node, &f.Title, &f.Severity, &f.Status, &f.Fingerprint, &f.Description, &created); err != nil {
			rows.Close()
			return nil, err
		}
		f.NodeID, f.CreatedAt = node.Int64, time.UnixMilli(created)
		out = append(out, f)
	}
	rows.Close()
	for i := range out {
		evRows, err := e.s.db.QueryContext(ctx, `SELECT exchange_id, quote FROM finding_evidence WHERE finding_id = ? ORDER BY exchange_id`, out[i].ID)
		if err != nil {
			return nil, err
		}
		for evRows.Next() {
			var ev Evidence
			if err := evRows.Scan(&ev.ExchangeID, &ev.Quote); err != nil {
				evRows.Close()
				return nil, err
			}
			out[i].Evidence = append(out[i].Evidence, ev)
		}
		evRows.Close()
	}
	return out, nil
}

// ToolCall is one audited tool invocation.
type ToolCall struct {
	ID         int64
	NodeID     int64
	Tool       string
	Input      json.RawMessage
	Decision   string // allow, deny, ask (ask is recorded only if never resolved)
	DecidedBy  string // scope, rule, human, system
	Reason     string
	OutputSHA  string
	StartedAt  time.Time
	FinishedAt time.Time
	PrevHash   string
	Hash       string
}

// GenesisHash is the prev_hash of an engagement's first audit row.
const GenesisHash = "genesis"

// AppendToolCall appends c to the engagement's audit chain. Rows are written
// once, after the call finished or was denied, and chained by hash.
func (e *Engagement) AppendToolCall(ctx context.Context, c ToolCall) (int64, error) {
	if len(c.Input) == 0 || !json.Valid(c.Input) {
		c.Input = json.RawMessage(`{}`)
	}
	tx, err := e.s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	prev := GenesisHash
	err = tx.QueryRowContext(ctx, `SELECT hash FROM tool_call WHERE engagement_id = ? ORDER BY id DESC LIMIT 1`, e.ID).Scan(&prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	c.PrevHash = prev
	c.Hash = auditHash(e.ID, c)
	var finished sql.NullInt64
	if !c.FinishedAt.IsZero() {
		finished = sql.NullInt64{Int64: c.FinishedAt.UnixMilli(), Valid: true}
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO tool_call
(engagement_id, node_id, tool, input, decision, decided_by, reason, output_sha, started_at, finished_at, prev_hash, hash)
VALUES (?, ?, ?, ?, ?, ?, ?, NULLIF(?, ''), ?, ?, ?, ?)`,
		e.ID, nullID(c.NodeID), c.Tool, string(c.Input), c.Decision, c.DecidedBy, c.Reason, c.OutputSHA,
		c.StartedAt.UnixMilli(), finished, c.PrevHash, c.Hash)
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	return id, tx.Commit()
}

func auditHash(engagementID int64, c ToolCall) string {
	finished := int64(0)
	if !c.FinishedAt.IsZero() {
		finished = c.FinishedAt.UnixMilli()
	}
	h := sha256.New()
	for _, part := range []string{
		c.PrevHash, strconv.FormatInt(engagementID, 10), strconv.FormatInt(c.NodeID, 10), c.Tool, string(c.Input),
		c.Decision, c.DecidedBy, c.Reason, c.OutputSHA,
		strconv.FormatInt(c.StartedAt.UnixMilli(), 10), strconv.FormatInt(finished, 10),
	} {
		h.Write([]byte(strconv.Itoa(len(part))))
		h.Write([]byte{':'})
		h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ToolCalls returns the audit log in order.
func (e *Engagement) ToolCalls(ctx context.Context) ([]ToolCall, error) {
	rows, err := e.s.db.QueryContext(ctx, `SELECT id, node_id, tool, input, decision, decided_by, reason, output_sha,
started_at, finished_at, prev_hash, hash FROM tool_call WHERE engagement_id = ? ORDER BY id`, e.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ToolCall
	for rows.Next() {
		var c ToolCall
		var node, finished sql.NullInt64
		var input string
		var out1 sql.NullString
		var started int64
		if err := rows.Scan(&c.ID, &node, &c.Tool, &input, &c.Decision, &c.DecidedBy, &c.Reason, &out1,
			&started, &finished, &c.PrevHash, &c.Hash); err != nil {
			return nil, err
		}
		c.NodeID, c.Input, c.OutputSHA = node.Int64, json.RawMessage(input), out1.String
		c.StartedAt = time.UnixMilli(started)
		if finished.Valid {
			c.FinishedAt = time.UnixMilli(finished.Int64)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// VerifyAuditChain recomputes the hash chain and reports the first break.
func (e *Engagement) VerifyAuditChain(ctx context.Context) error {
	calls, err := e.ToolCalls(ctx)
	if err != nil {
		return err
	}
	prev := GenesisHash
	for _, c := range calls {
		if c.PrevHash != prev {
			return fmt.Errorf("audit chain broken at tool_call %d: prev_hash does not match the row before it", c.ID)
		}
		if want := auditHash(e.ID, c); c.Hash != want {
			return fmt.Errorf("audit chain broken at tool_call %d: row content does not match its hash", c.ID)
		}
		prev = c.Hash
	}
	return nil
}

// AddUsage records LLM token usage.
// AddUsage records one model call: input (including cached), output, and the
// part of the input that was a cache hit.
func (e *Engagement) AddUsage(ctx context.Context, nodeID int64, model string, in, out, cacheRead int) error {
	_, err := e.s.db.ExecContext(ctx, `INSERT INTO llm_usage (engagement_id, node_id, model, input_tokens, output_tokens, cache_read_tokens, at)
VALUES (?, ?, ?, ?, ?, ?, ?)`, e.ID, nullID(nodeID), model, in, out, cacheRead, e.s.nowMS())
	return err
}

// TotalTokens returns the input+output tokens spent so far.
func (e *Engagement) TotalTokens(ctx context.Context) (int, error) {
	var n int
	err := e.s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(input_tokens + output_tokens), 0) FROM llm_usage WHERE engagement_id = ?`, e.ID).Scan(&n)
	return n, err
}

// Usage is the model use of one node; NodeID 0 is the planner.
type Usage struct {
	NodeID       int64
	Calls        int
	InputTokens  int // including CacheRead
	OutputTokens int
	CacheRead    int
}

// Total is input plus output tokens.
func (u Usage) Total() int { return u.InputTokens + u.OutputTokens }

// UsageByNode returns the model use per node, the planner (NodeID 0) first,
// then by node id.
func (e *Engagement) UsageByNode(ctx context.Context) ([]Usage, error) {
	rows, err := e.s.db.QueryContext(ctx, `SELECT COALESCE(node_id, 0), COUNT(*), SUM(input_tokens), SUM(output_tokens), SUM(cache_read_tokens)
FROM llm_usage WHERE engagement_id = ? GROUP BY COALESCE(node_id, 0) ORDER BY 1`, e.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Usage
	for rows.Next() {
		var u Usage
		if err := rows.Scan(&u.NodeID, &u.Calls, &u.InputTokens, &u.OutputTokens, &u.CacheRead); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// NodeUsage returns the model use of one node (0: the planner).
func (e *Engagement) NodeUsage(ctx context.Context, nodeID int64) (Usage, error) {
	u := Usage{NodeID: nodeID}
	err := e.s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0), COALESCE(SUM(cache_read_tokens), 0)
FROM llm_usage WHERE engagement_id = ? AND COALESCE(node_id, 0) = ?`, e.ID, nodeID).Scan(&u.Calls, &u.InputTokens, &u.OutputTokens, &u.CacheRead)
	return u, err
}

func nullID(id int64) sql.NullInt64 { return sql.NullInt64{Int64: id, Valid: id != 0} }

func nonNil(m map[string][]string) map[string][]string {
	if m == nil {
		return map[string][]string{}
	}
	return m
}

// Edge is one exploration-graph edge.
type Edge struct {
	Src, Dst int64
	Rel      string
}

// Edges returns all edges of the engagement.
func (e *Engagement) Edges(ctx context.Context) ([]Edge, error) {
	rows, err := e.s.db.QueryContext(ctx, `SELECT src_id, dst_id, rel FROM edge WHERE engagement_id = ? ORDER BY src_id, dst_id`, e.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Edge
	for rows.Next() {
		var ed Edge
		if err := rows.Scan(&ed.Src, &ed.Dst, &ed.Rel); err != nil {
			return nil, err
		}
		out = append(out, ed)
	}
	return out, rows.Err()
}

// AllNodes returns every node of the engagement, oldest first.
func (e *Engagement) AllNodes(ctx context.Context) ([]Node, error) {
	var out []Node
	for _, kind := range []string{"begin", "goal", "intent", "fact", "finding", "hint", "digest"} {
		ns, err := e.Nodes(ctx, kind)
		if err != nil {
			return nil, err
		}
		out = append(out, ns...)
	}
	return out, nil
}
