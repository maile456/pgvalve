package rules

import (
	"fmt"

	"github.com/maile456/pgvalve/internal/policy"
	"github.com/maile456/pgvalve/internal/sqlparse"
)

var (
	specPV001 = RuleSpec{
		ID:              "PV001",
		Name:            "drop-destructive",
		Category:        "destructive",
		DefaultGuard:    policy.ActionBlock,
		DefaultStrict:   policy.ActionBlock,
		DefaultReadOnly: policy.ActionBlock,
		LockMode:        LockAccessExclusive,
		SQLState:        "42501",
		Summary:         "Destructive DROP statement blocked by pgvalve",
		SafeFix:         "Verify target environment, back up data, or allowlist temporary objects in pgvalve.yaml",
	}
	specPV002 = RuleSpec{
		ID:              "PV002",
		Name:            "truncate-table",
		Category:        "destructive",
		DefaultGuard:    policy.ActionBlock,
		DefaultStrict:   policy.ActionBlock,
		DefaultReadOnly: policy.ActionBlock,
		LockMode:        LockAccessExclusive,
		SQLState:        "42501",
		Summary:         "TRUNCATE removes all rows and acquires ACCESS EXCLUSIVE lock",
		SafeFix:         "Use scoped DELETE ... WHERE in batches, or add test tables to allow_tables in pgvalve.yaml",
	}
	specPV003 = RuleSpec{
		ID:              "PV003",
		Name:            "delete-no-where",
		Category:        "destructive",
		DefaultGuard:    policy.ActionBlock,
		DefaultStrict:   policy.ActionBlock,
		DefaultReadOnly: policy.ActionBlock,
		LockMode:        LockRowExclusive,
		SQLState:        "42501",
		Summary:         "DELETE without a selective WHERE clause would wipe the entire table",
		SafeFix:         "Add an explicit selective WHERE predicate (e.g. WHERE id = $1)",
	}
	specPV004 = RuleSpec{
		ID:              "PV004",
		Name:            "update-no-where",
		Category:        "destructive",
		DefaultGuard:    policy.ActionBlock,
		DefaultStrict:   policy.ActionBlock,
		DefaultReadOnly: policy.ActionBlock,
		LockMode:        LockRowExclusive,
		SQLState:        "42501",
		Summary:         "UPDATE without a selective WHERE clause would overwrite every row",
		SafeFix:         "Add an explicit selective WHERE predicate (e.g. WHERE id = $1)",
	}
	specPV005 = RuleSpec{
		ID:              "PV005",
		Name:            "dangerous-admin-or-rce",
		Category:        "destructive",
		DefaultGuard:    policy.ActionBlock,
		DefaultStrict:   policy.ActionBlock,
		DefaultReadOnly: policy.ActionBlock,
		SQLState:        "42501",
		Summary:         "High-privilege admin mutation or COPY ... PROGRAM command execution blocked",
		SafeFix:         "Apply cluster/role changes via audited DBA runbooks outside agent/app sessions",
	}
	specPV006 = RuleSpec{
		ID:              "PV006",
		Name:            "readonly-violation",
		Category:        "destructive",
		DefaultGuard:    policy.ActionOff,
		DefaultStrict:   policy.ActionOff,
		DefaultReadOnly: policy.ActionBlock,
		SQLState:        "25006", // read_only_sql_transaction
		Summary:         "Write/DDL query blocked because pgvalve is in readonly mode",
		SafeFix:         "Run read-only SELECT queries or restart pgvalve in guard/observe mode",
	}
)

func (e *Evaluator) evalDestructive(stmt sqlparse.Statement) []Finding {
	var out []Finding
	toks := stmt.Tokens

	switch stmt.Command {
	case "DROP":
		// DROP TABLE | DATABASE | SCHEMA | OWNED | MATERIALIZED VIEW (DROP INDEX handled by PV102)
		if len(toks) >= 2 && toks[1].Kind == sqlparse.TokWord {
			obj := toks[1].Upper
			if obj == "TABLE" || obj == "DATABASE" || obj == "SCHEMA" || obj == "OWNED" || obj == "MATERIALIZED" {
				if f, ok := e.emit(specPV001, stmt.TargetTable, stmt.Raw, fmt.Sprintf("DROP %s %s permanently destroys schema and data", obj, stmt.TargetTable)); ok {
					out = append(out, f)
				}
			}
		}

	case "TRUNCATE":
		if f, ok := e.emit(specPV002, stmt.TargetTable, stmt.Raw, fmt.Sprintf("TRUNCATE %s wipes all rows under ACCESS EXCLUSIVE lock", stmt.TargetTable)); ok {
			out = append(out, f)
		}

	case "DELETE":
		whereIdx := findTopLevelKeyword(toks, "WHERE")
		if whereIdx < 0 {
			if f, ok := e.emit(specPV003, stmt.TargetTable, stmt.Raw, fmt.Sprintf("DELETE FROM %s has no WHERE clause", stmt.TargetTable)); ok {
				out = append(out, f)
			}
		} else if isTautologyWhere(toks, whereIdx) {
			if f, ok := e.emit(specPV003, stmt.TargetTable, stmt.Raw, fmt.Sprintf("DELETE FROM %s has a tautological WHERE clause (always true)", stmt.TargetTable)); ok {
				out = append(out, f)
			}
		}

	case "UPDATE":
		whereIdx := findTopLevelKeyword(toks, "WHERE")
		if whereIdx < 0 {
			if f, ok := e.emit(specPV004, stmt.TargetTable, stmt.Raw, fmt.Sprintf("UPDATE %s has no WHERE clause", stmt.TargetTable)); ok {
				out = append(out, f)
			}
		} else if isTautologyWhere(toks, whereIdx) {
			if f, ok := e.emit(specPV004, stmt.TargetTable, stmt.Raw, fmt.Sprintf("UPDATE %s has a tautological WHERE clause (always true)", stmt.TargetTable)); ok {
				out = append(out, f)
			}
		}

	case "ALTER":
		if len(toks) >= 2 && toks[1].Kind == sqlparse.TokWord {
			if toks[1].Upper == "SYSTEM" {
				if f, ok := e.emit(specPV005, "", stmt.Raw, "ALTER SYSTEM modifies server-wide postgresql.auto.conf"); ok {
					out = append(out, f)
				}
			} else if (toks[1].Upper == "ROLE" || toks[1].Upper == "USER") && hasKeyword(toks, "SUPERUSER") {
				if f, ok := e.emit(specPV005, "", stmt.Raw, "Granting SUPERUSER privilege is blocked"); ok {
					out = append(out, f)
				}
			}
		}

	case "GRANT":
		if len(toks) >= 2 && toks[1].Kind == sqlparse.TokWord && toks[1].Upper == "ALL" {
			if f, ok := e.emit(specPV005, stmt.TargetTable, stmt.Raw, "GRANT ALL assigns overly broad privileges"); ok {
				out = append(out, f)
			}
		}

	case "COPY":
		// COPY ... TO/FROM PROGRAM '...' executes arbitrary OS shell commands on the Postgres server!
		if hasKeyword(toks, "PROGRAM") {
			if f, ok := e.emit(specPV005, stmt.TargetTable, stmt.Raw, "COPY ... PROGRAM executes arbitrary OS commands on the database server"); ok {
				out = append(out, f)
			}
		}
	}

	return out
}

// findTopLevelKeyword locates a keyword at parenthesis depth 0 after CTEs.
func findTopLevelKeyword(tokens []sqlparse.Token, kw string) int {
	depth := 0
	for i, t := range tokens {
		if t.Kind == sqlparse.TokSymbol {
			if t.Raw == "(" {
				depth++
			} else if t.Raw == ")" && depth > 0 {
				depth--
			}
			continue
		}
		if depth == 0 && t.Kind == sqlparse.TokWord && t.Upper == kw {
			return i
		}
	}
	return -1
}

func hasKeyword(tokens []sqlparse.Token, kw string) bool {
	for _, t := range tokens {
		if t.Kind == sqlparse.TokWord && t.Upper == kw {
			return true
		}
	}
	return false
}

// isTautologyWhere detects trivial always-true predicates like:
//   WHERE true
//   WHERE 1 = 1
//   WHERE 'a' = 'a'
//   WHERE NOT false
func isTautologyWhere(tokens []sqlparse.Token, whereIdx int) bool {
	// Extract predicate tokens up to RETURNING / ORDER / LIMIT / ;
	end := len(tokens)
	depth := 0
	for i := whereIdx + 1; i < len(tokens); i++ {
		if tokens[i].Kind == sqlparse.TokSymbol {
			if tokens[i].Raw == "(" {
				depth++
			} else if tokens[i].Raw == ")" && depth > 0 {
				depth--
			}
		}
		if depth == 0 && tokens[i].Kind == sqlparse.TokWord {
			u := tokens[i].Upper
			if u == "RETURNING" || u == "ORDER" || u == "LIMIT" || u == "GROUP" {
				end = i
				break
			}
		}
	}
	pred := stripOuterParens(tokens[whereIdx+1 : end])
	if len(pred) == 0 {
		return false
	}

	// WHERE true
	if len(pred) == 1 && pred[0].Kind == sqlparse.TokWord && pred[0].Upper == "TRUE" {
		return true
	}
	// WHERE NOT false
	if len(pred) == 2 && pred[0].Upper == "NOT" && pred[1].Upper == "FALSE" {
		return true
	}
	// WHERE <lit> = <same lit> (e.g. 1=1, 'x'='x')
	if len(pred) == 3 && pred[1].Kind == sqlparse.TokSymbol && pred[1].Raw == "=" {
		if (pred[0].Kind == sqlparse.TokNumber || pred[0].Kind == sqlparse.TokString) &&
			pred[0].Kind == pred[2].Kind && pred[0].Raw == pred[2].Raw {
			return true
		}
	}
	// Check OR true / OR 1=1 at top level
	depth = 0
	for i := 0; i < len(pred); i++ {
		if pred[i].Kind == sqlparse.TokSymbol {
			if pred[i].Raw == "(" {
				depth++
			} else if pred[i].Raw == ")" && depth > 0 {
				depth--
			}
		}
		if depth == 0 && pred[i].Kind == sqlparse.TokWord && pred[i].Upper == "OR" {
			rhs := stripOuterParens(pred[i+1:])
			if len(rhs) == 1 && rhs[0].Upper == "TRUE" {
				return true
			}
			if len(rhs) == 3 && rhs[1].Raw == "=" && rhs[0].Kind == rhs[2].Kind &&
				(rhs[0].Kind == sqlparse.TokNumber || rhs[0].Kind == sqlparse.TokString) && rhs[0].Raw == rhs[2].Raw {
				return true
			}
		}
	}
	return false
}

func stripOuterParens(toks []sqlparse.Token) []sqlparse.Token {
	for len(toks) >= 2 && toks[0].Kind == sqlparse.TokSymbol && toks[0].Raw == "(" &&
		toks[len(toks)-1].Kind == sqlparse.TokSymbol && toks[len(toks)-1].Raw == ")" {
		// Verify the opening '(' actually matches the final ')'
		depth := 0
		matchedEnd := true
		for i := 0; i < len(toks)-1; i++ {
			if toks[i].Kind == sqlparse.TokSymbol {
				if toks[i].Raw == "(" {
					depth++
				} else if toks[i].Raw == ")" {
					depth--
					if depth == 0 {
						matchedEnd = false
						break
					}
				}
			}
		}
		if !matchedEnd {
			break
		}
		toks = toks[1 : len(toks)-1]
	}
	return toks
}
