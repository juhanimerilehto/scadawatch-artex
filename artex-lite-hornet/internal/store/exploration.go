package store

// The exploration graph and intent claims. The claim protocol is ported from
// ARTEX db/exploration.go (ClaimIntentToken, HeartbeatIntentClaim,
// SettleIntentClaim): every claim gets a fresh random token, the claimer
// renews a lease with heartbeats, and every result write is fenced by the token,
// so a worker whose claim was taken over cannot overwrite the new claimer.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Claim lease defaults, as in ARTEX.
const (
	IntentClaimTTL               = 90 * time.Second
	IntentClaimHeartbeatInterval = 15 * time.Second
)

var (
	// ErrClaimLost means the caller's claim token is no longer the intent's
	// current one (the claim was reclaimed or settled); nothing was written.
	ErrClaimLost = errors.New("intent claim lost")
	// ErrStateConflict means the claim is still the caller's but the intent
	// left 'running' some other way.
	ErrStateConflict = errors.New("intent state conflict")
)

// Mode values for CreateEngagement.
const (
	ModeEngagement = "engagement"
	ModeLab        = "lab"
)

// Engagement is one test run's graph: ARTEX's task + exploration in one.
type Engagement struct {
	s  *Store
	ID int64
}

// CreateEngagement creates an engagement and records its scope rules.
func (s *Store) CreateEngagement(ctx context.Context, name, mode, goal string, include, exclude []string) (*Engagement, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `INSERT INTO engagement (name, mode, goal, created_at) VALUES (?, ?, ?, ?)`,
		name, mode, goal, s.nowMS())
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	for kind, values := range map[string][]string{"include": include, "exclude": exclude} {
		for _, v := range values {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO scope_rule (engagement_id, kind, value) VALUES (?, ?, ?)`, id, kind, v); err != nil {
				return nil, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &Engagement{s: s, ID: id}, nil
}

// OpenEngagement returns the engagement with the given name.
func (s *Store) OpenEngagement(ctx context.Context, name string) (*Engagement, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `SELECT id FROM engagement WHERE name = ?`, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("engagement %q: %w", name, ErrNotFound)
	}
	if err != nil {
		return nil, err
	}
	return &Engagement{s: s, ID: id}, nil
}

// Node is one exploration-graph node.
type Node struct {
	ID            int64
	Kind          string
	State         string
	Payload       json.RawMessage
	Priority      int
	Origin        string
	Owner         string
	BlockedReason string
	NotBefore     time.Time // zero: ready now
	CreatedAt     time.Time
	CompletedAt   time.Time // zero: not completed
}

// NewNode describes a node to add. An empty State takes the kind's initial state.
type NewNode struct {
	Kind      string
	State     string
	Payload   any // marshalled to JSON; nil means {}
	Priority  int
	Origin    string
	NotBefore time.Time
}

var initialState = map[string]string{
	"begin": "open", "goal": "open", "intent": "open",
	"fact": "confirmed", "finding": "confirmed", "hint": "active", "digest": "active",
}

// AddNode inserts a node and returns its id.
func (e *Engagement) AddNode(ctx context.Context, n NewNode) (int64, error) {
	state := n.State
	if state == "" {
		state = initialState[n.Kind]
	}
	payload := []byte("{}")
	if n.Payload != nil {
		var err error
		if payload, err = json.Marshal(n.Payload); err != nil {
			return 0, fmt.Errorf("payload: %w", err)
		}
	}
	var notBefore sql.NullInt64
	if !n.NotBefore.IsZero() {
		notBefore = sql.NullInt64{Int64: n.NotBefore.UnixMilli(), Valid: true}
	}
	now := e.s.nowMS()
	res, err := e.s.db.ExecContext(ctx, `INSERT INTO node
(engagement_id, kind, state, payload, priority, origin, not_before, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, NULLIF(?, ''), ?, ?, ?)`,
		e.ID, n.Kind, state, string(payload), n.Priority, n.Origin, notBefore, now, now)
	if err != nil {
		return 0, fmt.Errorf("add %s node: %w", n.Kind, err)
	}
	return res.LastInsertId()
}

// Node returns one node of this engagement.
func (e *Engagement) Node(ctx context.Context, id int64) (*Node, error) {
	var (
		n                            Node
		payload                      string
		origin, owner, reason        sql.NullString
		notBefore, created, complete sql.NullInt64
	)
	err := e.s.db.QueryRowContext(ctx, `SELECT id, kind, state, payload, priority, origin, owner, blocked_reason,
not_before, created_at, completed_at FROM node WHERE id = ? AND engagement_id = ?`, id, e.ID).
		Scan(&n.ID, &n.Kind, &n.State, &payload, &n.Priority, &origin, &owner, &reason, &notBefore, &created, &complete)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("node %d: %w", id, ErrNotFound)
	}
	if err != nil {
		return nil, err
	}
	n.Payload = json.RawMessage(payload)
	n.Origin, n.Owner, n.BlockedReason = origin.String, owner.String, reason.String
	n.NotBefore = msTime(notBefore)
	n.CreatedAt = msTime(created)
	n.CompletedAt = msTime(complete)
	return &n, nil
}

// AddEdge links two nodes. rel is one of spawns, derived_from, yields, proves, covers.
// Adding an existing edge is a no-op; nodes from another engagement are an error.
func (e *Engagement) AddEdge(ctx context.Context, src, dst int64, rel string) error {
	if src == dst {
		return fmt.Errorf("edge %d -> %d: a node cannot link to itself", src, dst)
	}
	res, err := e.s.db.ExecContext(ctx, `INSERT INTO edge (engagement_id, src_id, dst_id, rel, created_at)
SELECT ?, ?, ?, ?, ? WHERE
  (SELECT count(*) FROM node WHERE id IN (?, ?) AND engagement_id = ?) = 2
ON CONFLICT DO NOTHING`,
		e.ID, src, dst, rel, e.s.nowMS(), src, dst, e.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	return e.mustExist(ctx, `SELECT 1 FROM edge WHERE src_id = ? AND rel = ? AND dst_id = ? AND engagement_id = ?`,
		fmt.Sprintf("edge %d -> %d: both nodes must belong to this engagement", src, dst), src, rel, dst, e.ID)
}

// mustExist returns nil when query finds a row, otherwise an error with msg.
func (e *Engagement) mustExist(ctx context.Context, query, msg string, args ...any) error {
	var one int
	err := e.s.db.QueryRowContext(ctx, query, args...).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New(msg)
	}
	return err
}

// UpsertAsset adds an asset (or finds the existing one) and returns its id.
func (e *Engagement) UpsertAsset(ctx context.Context, typ, key string, parentID int64) (int64, error) {
	var parent sql.NullInt64
	if parentID != 0 {
		parent = sql.NullInt64{Int64: parentID, Valid: true}
	}
	var id int64
	err := e.s.db.QueryRowContext(ctx, `INSERT INTO asset (engagement_id, type, key, parent_id, created_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT (engagement_id, type, key) DO UPDATE SET parent_id = COALESCE(asset.parent_id, excluded.parent_id)
RETURNING id`, e.ID, typ, key, parent, e.s.nowMS()).Scan(&id)
	return id, err
}

// Anchor ties a node to an asset it is about. Both must belong to this engagement.
func (e *Engagement) Anchor(ctx context.Context, nodeID, assetID int64) error {
	res, err := e.s.db.ExecContext(ctx, `INSERT INTO anchor (node_id, asset_id)
SELECT n.id, a.id FROM node n, asset a
WHERE n.id = ? AND a.id = ? AND n.engagement_id = ? AND a.engagement_id = ?
ON CONFLICT DO NOTHING`, nodeID, assetID, e.ID, e.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	return e.mustExist(ctx, `SELECT 1 FROM anchor JOIN node ON node.id = anchor.node_id
WHERE anchor.node_id = ? AND anchor.asset_id = ? AND node.engagement_id = ?`,
		fmt.Sprintf("anchor %d -> asset %d: both must belong to this engagement", nodeID, assetID), nodeID, assetID, e.ID)
}

// Anchors returns the asset ids a node is anchored to.
func (e *Engagement) Anchors(ctx context.Context, nodeID int64) ([]int64, error) {
	rows, err := e.s.db.QueryContext(ctx, `SELECT asset_id FROM anchor WHERE node_id = ? ORDER BY asset_id`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// ClaimNextIntent claims the ready open intent with the highest priority
// (oldest first among equals). It returns id 0 when nothing is ready.
func (e *Engagement) ClaimNextIntent(ctx context.Context, owner string) (id int64, token string, err error) {
	token, err = newClaimToken()
	if err != nil {
		return 0, "", err
	}
	now := e.s.nowMS()
	err = e.s.db.QueryRowContext(ctx, `UPDATE node
SET state = 'running', owner = ?, claim_token = ?, heartbeat_at = ?, updated_at = ?
WHERE id = (
  SELECT id FROM node
  WHERE engagement_id = ? AND kind = 'intent' AND state = 'open' AND (not_before IS NULL OR not_before <= ?)
  ORDER BY priority DESC, id LIMIT 1)
RETURNING id`, owner, token, now, now, e.ID, now).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", nil
	}
	if err != nil {
		return 0, "", err
	}
	return id, token, nil
}

// ClaimIntent claims one specific intent. It returns "" when the intent is not
// open and ready.
func (e *Engagement) ClaimIntent(ctx context.Context, id int64, owner string) (string, error) {
	token, err := newClaimToken()
	if err != nil {
		return "", err
	}
	now := e.s.nowMS()
	res, err := e.s.db.ExecContext(ctx, `UPDATE node
SET state = 'running', owner = ?, claim_token = ?, heartbeat_at = ?, updated_at = ?
WHERE id = ? AND engagement_id = ? AND kind = 'intent' AND state = 'open' AND (not_before IS NULL OR not_before <= ?)`,
		owner, token, now, now, id, e.ID, now)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return "", nil
	}
	return token, nil
}

// Heartbeat renews the lease of the claim identified by token.
func (e *Engagement) Heartbeat(ctx context.Context, id int64, token string) error {
	now := e.s.nowMS()
	res, err := e.s.db.ExecContext(ctx, `UPDATE node SET heartbeat_at = ?
WHERE id = ? AND engagement_id = ? AND kind = 'intent' AND state = 'running' AND claim_token = ?`, now, id, e.ID, token)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("%w: heartbeat for intent %d rejected", ErrClaimLost, id)
	}
	return nil
}

var settleStates = map[string]bool{"done": true, "blocked": true, "exhausted": true, "stopped": true, "paused": true}

// Settle is the fenced write of a worker's result: it moves the running intent
// to state (done, blocked, exhausted, stopped or paused) and releases the
// claim, only while token is still the intent's current claim token.
func (e *Engagement) Settle(ctx context.Context, id int64, token, state, reason string) error {
	if !settleStates[state] {
		return fmt.Errorf("cannot settle an intent as %q", state)
	}
	now := e.s.nowMS()
	var completed sql.NullInt64
	if state != "paused" {
		completed = sql.NullInt64{Int64: now, Valid: true}
	}
	res, err := e.s.db.ExecContext(ctx, `UPDATE node
SET state = ?, blocked_reason = NULLIF(?, ''), claim_token = NULL, heartbeat_at = NULL, updated_at = ?, completed_at = ?
WHERE id = ? AND engagement_id = ? AND kind = 'intent' AND state = 'running' AND claim_token = ?`,
		state, reason, now, completed, id, e.ID, token)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 1 {
		return nil
	}
	var current sql.NullString
	err = e.s.db.QueryRowContext(ctx, `SELECT claim_token FROM node WHERE id = ? AND engagement_id = ? AND kind = 'intent'`, id, e.ID).Scan(&current)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if current.Valid && current.String == token {
		return fmt.Errorf("%w: intent %d is no longer running", ErrStateConflict, id)
	}
	return fmt.Errorf("%w: result write for intent %d rejected", ErrClaimLost, id)
}

// ReclaimExpired returns running intents whose lease is older than ttl to
// 'open', so another worker can take them. It returns how many it reopened.
func (e *Engagement) ReclaimExpired(ctx context.Context, ttl time.Duration) (int64, error) {
	now := e.s.nowMS()
	res, err := e.s.db.ExecContext(ctx, `UPDATE node
SET state = 'open', owner = NULL, claim_token = NULL, heartbeat_at = NULL, updated_at = ?
WHERE engagement_id = ? AND kind = 'intent' AND state = 'running' AND (heartbeat_at IS NULL OR heartbeat_at < ?)`,
		now, e.ID, now-ttl.Milliseconds())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ReopenPaused returns paused intents (stopped by Ctrl+C or the budget) to
// 'open' so the next run continues them. It returns how many it reopened.
func (e *Engagement) ReopenPaused(ctx context.Context) (int64, error) {
	res, err := e.s.db.ExecContext(ctx, `UPDATE node SET state = 'open', blocked_reason = NULL, updated_at = ?
WHERE engagement_id = ? AND kind = 'intent' AND state = 'paused'`, e.s.nowMS(), e.ID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DropIntent marks an open (not yet claimed) intent as deleted.
func (e *Engagement) DropIntent(ctx context.Context, id int64) error {
	res, err := e.s.db.ExecContext(ctx, `UPDATE node SET state = 'deleted', updated_at = ?
WHERE id = ? AND engagement_id = ? AND kind = 'intent' AND state = 'open'`, e.s.nowMS(), id, e.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("intent %d is not open", id)
	}
	return nil
}

// Annotate sets payload[key] = value on a node.
func (e *Engagement) Annotate(ctx context.Context, id int64, key string, value any) error {
	for _, c := range key {
		if !(c >= 'a' && c <= 'z' || c == '_') {
			return fmt.Errorf("annotation key %q: use a-z and _ only", key)
		}
	}
	v, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = e.s.db.ExecContext(ctx, `UPDATE node SET payload = json_set(payload, '$.' || ?, json(?)), updated_at = ?
WHERE id = ? AND engagement_id = ?`, key, string(v), e.s.nowMS(), id, e.ID)
	return err
}

// CountByState returns node counts by kind and state, for status output.
func (e *Engagement) CountByState(ctx context.Context) (map[string]map[string]int, error) {
	rows, err := e.s.db.QueryContext(ctx, `SELECT kind, state, count(*) FROM node WHERE engagement_id = ? GROUP BY kind, state`, e.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]int{}
	for rows.Next() {
		var kind, state string
		var c int
		if err := rows.Scan(&kind, &state, &c); err != nil {
			return nil, err
		}
		if out[kind] == nil {
			out[kind] = map[string]int{}
		}
		out[kind][state] = c
	}
	return out, rows.Err()
}

func newClaimToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func msTime(v sql.NullInt64) time.Time {
	if !v.Valid {
		return time.Time{}
	}
	return time.UnixMilli(v.Int64)
}
