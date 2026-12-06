// Package guard decides whether a tool call may run and writes every call,
// allowed or not, to the engagement's hash-chained audit log.
//
// The scope gate is not here: it sits in the network path (scope.Gate.DialContext)
// so it cannot be skipped by a tool that forgets to ask. The guard adds the
// approval policy on top:
//
//	Internal  graph writes that touch no target          always allowed
//	Read      requests that should not change state      allowed (scope still applies)
//	Write     requests that may change target state      lab mode: allowed; engagement mode: ask
//	Exec      external commands (run_command)           lab mode: ask once per program;
//	                                                     engagement mode: ask every call
//
// An operator answer of "always" allows the same tool + action + host for the
// rest of the run.
package guard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"

	"github.com/juhanimerilehto/artex-lite-hornet/internal/scope"
	"github.com/juhanimerilehto/artex-lite-hornet/internal/store"
)

// Class is how much a tool call can affect a target.
type Class int

const (
	Internal Class = iota
	Read
	Write
	Exec
)

func (c Class) String() string {
	return [...]string{"internal", "read", "write", "exec"}[c]
}

// Action describes one call for the policy and for the operator.
type Action struct {
	Class   Class
	Key     string // what an "always" answer covers, e.g. "http_request POST 127.0.0.1"
	Summary string // one line shown to the operator
	// Deny, when set, refuses the call before any approval is asked;
	// DenyBy says who decided ("rule" for built-in policy, "scope" for the gate).
	Deny   string
	DenyBy string
}

// Classifier maps a tool input to its Action.
type Classifier func(input json.RawMessage) (Action, error)

// Answer is an operator's reply to an approval request.
type Answer int

const (
	No Answer = iota
	Yes
	Always
)

// Approver asks the operator. Implementations must be safe for concurrent use.
type Approver interface {
	Approve(ctx context.Context, nodeID int64, tool string, a Action) Answer
}

// DenyAll is the approver for unattended runs: every "ask" becomes a denial.
type DenyAll struct{}

// Approve always answers No.
func (DenyAll) Approve(context.Context, int64, string, Action) Answer { return No }

// Guard holds the policy for one engagement run.
type Guard struct {
	eng      *store.Engagement
	mode     scope.Mode
	approver Approver
	now      func() time.Time

	mu     sync.Mutex
	always map[string]bool
}

// New returns a Guard. A nil approver denies everything that needs asking.
func New(eng *store.Engagement, mode scope.Mode, approver Approver) *Guard {
	if approver == nil {
		approver = DenyAll{}
	}
	return &Guard{eng: eng, mode: mode, approver: approver, now: time.Now, always: map[string]bool{}}
}

// decide applies the policy. It returns the decision, who made it and why.
func (g *Guard) decide(ctx context.Context, nodeID int64, toolName string, a Action) (allow bool, by, reason string) {
	switch {
	case a.Class == Internal:
		return true, "rule", "internal graph write"
	case a.Class == Read:
		return true, "rule", "read-only request"
	case a.Class == Write && g.mode == scope.ModeLab:
		return true, "rule", "lab mode allows state-changing requests"
	}
	g.mu.Lock()
	remembered := g.always[a.Key]
	g.mu.Unlock()
	if remembered {
		return true, "human", "operator allowed always: " + a.Key
	}
	answer := g.approver.Approve(ctx, nodeID, toolName, a)
	if answer == Yes && a.Class == Exec && g.mode == scope.ModeLab {
		answer = Always // lab mode: one approval per program
	}
	switch answer {
	case Always:
		g.mu.Lock()
		g.always[a.Key] = true
		g.mu.Unlock()
		return true, "human", "operator allowed always: " + a.Key
	case Yes:
		return true, "human", "operator allowed once"
	default:
		return false, "human", "operator denied"
	}
}

// Wrap returns t guarded by the policy and audited under nodeID. classify
// describes each call. The inner tool signals a scope denial by returning a
// *scope.DeniedError, which is audited as decided_by=scope.
func (g *Guard) Wrap(t tool.CoreTool, nodeID int64, classify Classifier) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        t.Name(),
		Description: t.Description(),
		Prompt:      t.Prompt(),
		Schema:      t.InputSchema(),
		ReadOnly:    func(json.RawMessage) bool { return false }, // serialize: one call at a time
		Concurrent:  func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed() // the guard decides inside Run
		},
		Run: func(ctx context.Context, input json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
			started := g.now()
			call := store.ToolCall{NodeID: nodeID, Tool: t.Name(), Input: input, StartedAt: started}
			a, err := classify(input)
			if err != nil {
				call.Decision, call.DecidedBy, call.Reason, call.FinishedAt = "deny", "system", "invalid input: "+err.Error(), g.now()
				g.audit(ctx, call)
				return tool.Errorf("invalid input: " + err.Error()), nil
			}
			if a.Deny != "" {
				call.Decision, call.DecidedBy, call.Reason, call.FinishedAt = "deny", a.DenyBy, a.Deny, g.now()
				g.audit(ctx, call)
				return tool.Errorf("Refused: " + a.Deny + ". Do not try to get around this; choose another approach."), nil
			}
			allow, by, reason := g.decide(ctx, nodeID, t.Name(), a)
			call.DecidedBy, call.Reason = by, reason
			if !allow {
				call.Decision, call.FinishedAt = "deny", g.now()
				g.audit(ctx, call)
				return tool.Errorf("Denied by the operator: " + a.Summary + ". Do not retry this action; choose another approach or finish."), nil
			}
			res, err := t.Call(ctx, input, tc)
			call.FinishedAt = g.now()
			var denied *scope.DeniedError
			if errors.As(err, &denied) {
				call.Decision, call.DecidedBy, call.Reason = "deny", "scope", denied.Decision.Reason
				g.audit(ctx, call)
				return tool.Errorf(fmt.Sprintf("Blocked by the scope gate: %s is out of scope (%s). Do not try to reach it another way.",
					denied.Decision.Target, denied.Decision.Reason)), nil
			}
			call.Decision = "allow"
			if err != nil {
				call.Reason += "; failed: " + err.Error()
			}
			call.OutputSHA = digest(res.Flatten())
			g.audit(ctx, call)
			return res, err
		},
	})
}

// audit writes the call; an audit failure must not be silent.
func (g *Guard) audit(ctx context.Context, c store.ToolCall) {
	if _, err := g.eng.AppendToolCall(context.WithoutCancel(ctx), c); err != nil {
		panic(fmt.Sprintf("audit log write failed, refusing to continue unaudited: %v", err))
	}
}

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
