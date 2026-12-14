package rules

import (
	"fmt"
	"strings"

	"github.com/maile456/pgvalve/internal/policy"
	"github.com/maile456/pgvalve/internal/sqlparse"
)

// LockMode documents the exact PostgreSQL lock level acquired by a statement.
type LockMode string

const (
	LockNone                 LockMode = ""
	LockRowExclusive         LockMode = "ROW EXCLUSIVE"
	LockShareUpdateExclusive LockMode = "SHARE UPDATE EXCLUSIVE"
	LockShare                LockMode = "SHARE"
	LockShareRowExclusive    LockMode = "SHARE ROW EXCLUSIVE"
	LockAccessExclusive      LockMode = "ACCESS EXCLUSIVE"
)

// Finding is a single rule violation emitted for an inspected SQL statement.
type Finding struct {
	RuleID     string        `json:"rule_id"`
	RuleName   string        `json:"rule_name"`
	Category   string        `json:"category"` // destructive | ddl-lock | hygiene | runtime
	Action     policy.Action `json:"action"`   // warn | block
	LockMode   LockMode      `json:"lock_mode,omitempty"`
	SQLState   string        `json:"sqlstate"` // 42501 (insufficient_privilege) or 55P03 (lock_not_available)
	Message    string        `json:"message"`
	Detail     string        `json:"detail,omitempty"`
	SafeFix    string        `json:"safe_fix,omitempty"`
	Table      string        `json:"table,omitempty"`
	SQLSnippet string        `json:"sql_snippet,omitempty"`
}

// RuleSpec describes a built-in rule for documentation (`pgvalve rules`) and evaluation.
type RuleSpec struct {
	ID              string
	Name            string
	Category        string
	DefaultGuard    policy.Action
	DefaultStrict   policy.Action
	DefaultReadOnly policy.Action
	LockMode        LockMode
	SQLState        string
	Summary         string
	SafeFix         string
}

// SessionState tracks per-connection PostgreSQL context across statements so rules
// understand session settings (like SET [LOCAL] lock_timeout) and transactions.
type SessionState struct {
	InTransaction     bool
	SessionLockTO     bool // SET lock_timeout = '<non-zero>'
	LocalLockTO       bool // SET LOCAL lock_timeout = '<non-zero>' (resets on tx end)
	User              string
	Database          string
	ApplicationName   string
}

// HasLockTimeout reports whether a non-zero lock_timeout is currently active.
func (s *SessionState) HasLockTimeout() bool {
	if s == nil {
		return false
	}
	return s.SessionLockTO || (s.InTransaction && s.LocalLockTO)
}

// UpdateFromStatement updates session state based on SET / BEGIN / COMMIT / ROLLBACK statements.
func (s *SessionState) UpdateFromStatement(stmt sqlparse.Statement) {
	if s == nil {
		return
	}
	switch stmt.Command {
	case "BEGIN", "START":
		s.InTransaction = true
		s.LocalLockTO = false
	case "COMMIT", "END", "ROLLBACK":
		s.InTransaction = false
		s.LocalLockTO = false
	case "SET":
		s.inspectSet(stmt.Tokens)
	case "RESET":
		// RESET lock_timeout or RESET ALL clears lock_timeout
		for i := 1; i < len(stmt.Tokens); i++ {
			u := stmt.Tokens[i].Upper
			if u == "LOCK_TIMEOUT" || u == "ALL" {
				s.SessionLockTO = false
				s.LocalLockTO = false
			}
		}
	}
}

func (s *SessionState) inspectSet(tokens []sqlparse.Token) {
	if len(tokens) < 3 {
		return
	}
	idx := 1
	isLocal := false
	if tokens[idx].Kind == sqlparse.TokWord {
		if tokens[idx].Upper == "LOCAL" {
			isLocal = true
			idx++
		} else if tokens[idx].Upper == "SESSION" {
			idx++
		}
	}
	if idx >= len(tokens) || tokens[idx].Upper != "LOCK_TIMEOUT" {
		return
	}
	// Expect '=' or 'TO' then value
	valIdx := idx + 1
	if valIdx < len(tokens) && (tokens[valIdx].Raw == "=" || tokens[valIdx].Upper == "TO") {
		valIdx++
	}
	if valIdx >= len(tokens) {
		return
	}
	val := strings.Trim(tokens[valIdx].Raw, "'\"")
	valUpper := strings.ToUpper(strings.TrimSpace(val))
	active := valUpper != "" && valUpper != "0" && valUpper != "0MS" && valUpper != "0S" && valUpper != "DEFAULT"
	if isLocal {
		s.LocalLockTO = active
	} else {
		s.SessionLockTO = active
	}
}

// Evaluator evaluates parsed SQL statements against all built-in rules and policy config.
type Evaluator struct {
	cfg *policy.Config
}

// NewEvaluator creates a rule evaluator bound to a policy Config.
func NewEvaluator(cfg *policy.Config) *Evaluator {
	if cfg == nil {
		cfg = policy.DefaultConfig(policy.ModeGuard)
	}
	return &Evaluator{cfg: cfg}
}

// Config returns the active policy config.
func (e *Evaluator) Config() *policy.Config {
	return e.cfg
}

// SetMode atomically updates the evaluator mode (used by live WebUI mode switching).
func (e *Evaluator) SetMode(m policy.Mode) {
	e.cfg.Mode = m
}

// Catalog returns all built-in rule specifications in stable order.
func Catalog() []RuleSpec {
	return allSpecs
}

// EvaluateSQL parses raw SQL (which may contain multiple semicolon-separated statements)
// and evaluates every statement against all active rules.
func (e *Evaluator) EvaluateSQL(rawSQL string, sess *SessionState) ([]sqlparse.Statement, []Finding) {
	stmts := sqlparse.SplitStatements(rawSQL)
	if len(stmts) == 0 {
		return nil, nil
	}

	var findings []Finding

	// Multi-statement write check (PV202)
	if len(stmts) > 1 {
		hasWrite := false
		for _, st := range stmts {
			if st.IsWrite {
				hasWrite = true
				break
			}
		}
		if hasWrite {
			if f, ok := e.emit(specPV202, "", rawSQL, fmt.Sprintf("%d statements batched in a single Simple Query including write/DDL operations", len(stmts))); ok {
				findings = append(findings, f)
			}
		}
	}

	for _, st := range stmts {
		stFindings := e.EvaluateStatement(st, sess)
		findings = append(findings, stFindings...)

		// Only update session state if this statement is NOT blocked
		blocked := false
		for _, f := range stFindings {
			if f.Action == policy.ActionBlock {
				blocked = true
				break
			}
		}
		if !blocked && sess != nil {
			sess.UpdateFromStatement(st)
		}
	}
	return stmts, findings
}

// EvaluateStatement evaluates a single parsed Statement against all SQL rules.
func (e *Evaluator) EvaluateStatement(stmt sqlparse.Statement, sess *SessionState) []Finding {
	if len(stmt.Tokens) == 0 {
		return nil
	}

	var findings []Finding

	// 1. Read-only mode guard (PV006) applies even to allowlisted tables!
	if stmt.IsWrite {
		if f, ok := e.emit(specPV006, stmt.TargetTable, stmt.Raw, fmt.Sprintf("Write/DDL command %s is forbidden in readonly mode", stmt.Command)); ok {
			findings = append(findings, f)
		}
	}

	// Table allowlist exempts destructive/DDL/hygiene checks (but never readonly mode)
	if e.cfg.TableAllowed(stmt.TargetTable) {
		return findings
	}

	// 2. Destructive rules (PV001-PV005)
	findings = append(findings, e.evalDestructive(stmt)...)

	// 3. Zero-downtime DDL lock rules (PV101-PV109)
	findings = append(findings, e.evalDDLLocks(stmt, sess)...)

	// 4. Query hygiene rules (PV201)
	findings = append(findings, e.evalHygiene(stmt)...)

	return findings
}

func (e *Evaluator) emit(spec RuleSpec, table, rawSQL, detail string) (Finding, bool) {
	act := e.cfg.EffectiveAction(spec.ID, spec.DefaultGuard, spec.DefaultStrict, spec.DefaultReadOnly)
	if act == policy.ActionOff {
		return Finding{}, false
	}
	snippet := strings.TrimSpace(rawSQL)
	if len(snippet) > 160 {
		snippet = snippet[:160] + "..."
	}
	return Finding{
		RuleID:     spec.ID,
		RuleName:   spec.Name,
		Category:   spec.Category,
		Action:     act,
		LockMode:   spec.LockMode,
		SQLState:   spec.SQLState,
		Message:    spec.Summary,
		Detail:     detail,
		SafeFix:    spec.SafeFix,
		Table:      table,
		SQLSnippet: snippet,
	}, true
}

// FirstBlocking returns the highest-priority blocking Finding, if any.
func FirstBlocking(findings []Finding) (*Finding, bool) {
	for i := range findings {
		if findings[i].Action == policy.ActionBlock {
			return &findings[i], true
		}
	}
	return nil, false
}

var allSpecs = []RuleSpec{
	specPV001, specPV002, specPV003, specPV004, specPV005, specPV006,
	specPV101, specPV102, specPV103, specPV104, specPV105, specPV106, specPV107, specPV108, specPV109,
	specPV201, specPV202,
	specPV301, specPV302, specPV303,
}

// Runtime specs exported for catalog & runtime detectors.
var (
	specPV301 = RuleSpec{
		ID:              "PV301",
		Name:            "n-plus-one-storm",
		Category:        "runtime",
		DefaultGuard:    policy.ActionWarn,
		DefaultStrict:   policy.ActionWarn,
		DefaultReadOnly: policy.ActionWarn,
		SQLState:        "01000",
		Summary:         "N+1 query storm detected (repeated SELECT shape with distinct parameters)",
		SafeFix:         "Batch queries with WHERE id = ANY($1) / IN (...) or eager-load via JOIN / DataLoader",
	}
	specPV302 = RuleSpec{
		ID:              "PV302",
		Name:            "redundant-duplicate-query",
		Category:        "runtime",
		DefaultGuard:    policy.ActionWarn,
		DefaultStrict:   policy.ActionWarn,
		DefaultReadOnly: policy.ActionWarn,
		SQLState:        "01000",
		Summary:         "Redundant identical SELECT repeated with the exact same parameters",
		SafeFix:         "Cache or reuse the query result within the current request/handler scope",
	}
	specPV303 = RuleSpec{
		ID:              "PV303",
		Name:            "slow-query",
		Category:        "runtime",
		DefaultGuard:    policy.ActionWarn,
		DefaultStrict:   policy.ActionWarn,
		DefaultReadOnly: policy.ActionWarn,
		SQLState:        "01000",
		Summary:         "Query execution exceeded slow_query_ms latency threshold",
		SafeFix:         "Inspect with EXPLAIN (ANALYZE, BUFFERS) and verify supporting indexes",
	}
)
