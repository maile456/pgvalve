package rules

import (
	"fmt"
	"strings"

	"github.com/maile456/pgvalve/internal/policy"
	"github.com/maile456/pgvalve/internal/sqlparse"
)

var (
	specPV201 = RuleSpec{
		ID:              "PV201",
		Name:            "unbounded-select-star",
		Category:        "hygiene",
		DefaultGuard:    policy.ActionWarn,
		DefaultStrict:   policy.ActionWarn,
		DefaultReadOnly: policy.ActionWarn,
		SQLState:        "01000",
		Summary:         "Unbounded SELECT * without WHERE or LIMIT can pull an entire table into memory",
		SafeFix:         "Select explicit columns and add a WHERE filter or LIMIT clause",
	}
	specPV202 = RuleSpec{
		ID:              "PV202",
		Name:            "multi-statement-write",
		Category:        "hygiene",
		DefaultGuard:    policy.ActionWarn,
		DefaultStrict:   policy.ActionBlock,
		DefaultReadOnly: policy.ActionBlock,
		SQLState:        "42501",
		Summary:         "Multi-statement Simple Query batch contains write/DDL statements",
		SafeFix:         "Send individual parameterized queries via Extended Query protocol rather than semicolon-chained strings",
	}
)

func (e *Evaluator) evalHygiene(stmt sqlparse.Statement) []Finding {
	var out []Finding
	if stmt.Command != "SELECT" {
		return out
	}

	// Skip PostgreSQL system catalogs & metadata queries
	tbl := strings.ToLower(stmt.TargetTable)
	if tbl == "" || strings.HasPrefix(tbl, "pg_") || strings.HasPrefix(tbl, "pg_catalog.") || strings.HasPrefix(tbl, "information_schema.") {
		return out
	}

	// Check for top-level SELECT * FROM ... without WHERE, LIMIT, or FETCH
	if isSelectStar(stmt.Tokens) &&
		findTopLevelKeyword(stmt.Tokens, "FROM") >= 0 &&
		findTopLevelKeyword(stmt.Tokens, "WHERE") < 0 &&
		findTopLevelKeyword(stmt.Tokens, "LIMIT") < 0 &&
		findTopLevelKeyword(stmt.Tokens, "FETCH") < 0 {
		if f, ok := e.emit(specPV201, stmt.TargetTable, stmt.Raw, fmt.Sprintf("SELECT * FROM %s has no WHERE or LIMIT clause", stmt.TargetTable)); ok {
			out = append(out, f)
		}
	}

	return out
}

func isSelectStar(tokens []sqlparse.Token) bool {
	selIdx := findTopLevelKeyword(tokens, "SELECT")
	if selIdx < 0 {
		return false
	}
	fromIdx := findTopLevelKeyword(tokens, "FROM")
	if fromIdx <= selIdx {
		return false
	}
	depth := 0
	for i := selIdx + 1; i < fromIdx; i++ {
		if tokens[i].Kind == sqlparse.TokSymbol {
			if tokens[i].Raw == "(" {
				depth++
				continue
			}
			if tokens[i].Raw == ")" && depth > 0 {
				depth--
				continue
			}
			if depth == 0 && tokens[i].Raw == "*" {
				return true
			}
		}
	}
	return false
}
