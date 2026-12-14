package rules

import (
	"fmt"
	"strings"

	"github.com/maile456/pgvalve/internal/policy"
	"github.com/maile456/pgvalve/internal/sqlparse"
)

var (
	specPV101 = RuleSpec{
		ID:              "PV101",
		Name:            "create-index-not-concurrent",
		Category:        "ddl-lock",
		DefaultGuard:    policy.ActionBlock,
		DefaultStrict:   policy.ActionBlock,
		DefaultReadOnly: policy.ActionBlock,
		LockMode:        LockShare,
		SQLState:        "55P03",
		Summary:         "CREATE INDEX without CONCURRENTLY acquires SHARE lock (blocks all writes)",
		SafeFix:         "Use CREATE [UNIQUE] INDEX CONCURRENTLY ... outside a transaction block",
	}
	specPV102 = RuleSpec{
		ID:              "PV102",
		Name:            "drop-index-not-concurrent",
		Category:        "ddl-lock",
		DefaultGuard:    policy.ActionBlock,
		DefaultStrict:   policy.ActionBlock,
		DefaultReadOnly: policy.ActionBlock,
		LockMode:        LockAccessExclusive,
		SQLState:        "55P03",
		Summary:         "DROP INDEX without CONCURRENTLY acquires ACCESS EXCLUSIVE lock (blocks reads & writes)",
		SafeFix:         "Use DROP INDEX CONCURRENTLY ...",
	}
	specPV103 = RuleSpec{
		ID:              "PV103",
		Name:            "add-constraint-not-valid",
		Category:        "ddl-lock",
		DefaultGuard:    policy.ActionWarn,
		DefaultStrict:   policy.ActionBlock,
		DefaultReadOnly: policy.ActionBlock,
		LockMode:        LockAccessExclusive,
		SQLState:        "55P03",
		Summary:         "ADD CONSTRAINT (CHECK/FOREIGN KEY) without NOT VALID scans full table while holding lock",
		SafeFix:         "Run ADD CONSTRAINT ... NOT VALID, then ALTER TABLE ... VALIDATE CONSTRAINT ... (SHARE UPDATE EXCLUSIVE)",
	}
	specPV104 = RuleSpec{
		ID:              "PV104",
		Name:            "alter-column-type-rewrite",
		Category:        "ddl-lock",
		DefaultGuard:    policy.ActionWarn,
		DefaultStrict:   policy.ActionBlock,
		DefaultReadOnly: policy.ActionBlock,
		LockMode:        LockAccessExclusive,
		SQLState:        "55P03",
		Summary:         "ALTER COLUMN TYPE can trigger a full table rewrite under ACCESS EXCLUSIVE lock",
		SafeFix:         "Use expand-and-contract: add a new column, backfill in batches, swap, then drop old column",
	}
	specPV105 = RuleSpec{
		ID:              "PV105",
		Name:            "add-column-volatile-default",
		Category:        "ddl-lock",
		DefaultGuard:    policy.ActionWarn,
		DefaultStrict:   policy.ActionBlock,
		DefaultReadOnly: policy.ActionBlock,
		LockMode:        LockAccessExclusive,
		SQLState:        "55P03",
		Summary:         "ADD COLUMN with a volatile DEFAULT forces a full table rewrite under ACCESS EXCLUSIVE even on PG 11+",
		SafeFix:         "Add nullable column without volatile default, backfill in batches, then SET DEFAULT and NOT NULL",
	}
	specPV106 = RuleSpec{
		ID:              "PV106",
		Name:            "set-not-null-scan",
		Category:        "ddl-lock",
		DefaultGuard:    policy.ActionWarn,
		DefaultStrict:   policy.ActionBlock,
		DefaultReadOnly: policy.ActionBlock,
		LockMode:        LockAccessExclusive,
		SQLState:        "55P03",
		Summary:         "ALTER COLUMN SET NOT NULL scans the entire table under ACCESS EXCLUSIVE lock",
		SafeFix:         "Add CHECK (col IS NOT NULL) NOT VALID, VALIDATE CONSTRAINT, then SET NOT NULL (instant check reuse)",
	}
	specPV107 = RuleSpec{
		ID:              "PV107",
		Name:            "add-unique-without-using-index",
		Category:        "ddl-lock",
		DefaultGuard:    policy.ActionWarn,
		DefaultStrict:   policy.ActionBlock,
		DefaultReadOnly: policy.ActionBlock,
		LockMode:        LockAccessExclusive,
		SQLState:        "55P03",
		Summary:         "ADD UNIQUE / PRIMARY KEY without USING INDEX builds an index under ACCESS EXCLUSIVE lock",
		SafeFix:         "Build with CREATE UNIQUE INDEX CONCURRENTLY first, then ALTER TABLE ... ADD CONSTRAINT ... USING INDEX ...",
	}
	specPV108 = RuleSpec{
		ID:              "PV108",
		Name:            "table-rewrite-maintenance",
		Category:        "ddl-lock",
		DefaultGuard:    policy.ActionBlock,
		DefaultStrict:   policy.ActionBlock,
		DefaultReadOnly: policy.ActionBlock,
		LockMode:        LockAccessExclusive,
		SQLState:        "55P03",
		Summary:         "VACUUM FULL / CLUSTER / non-concurrent REINDEX / LOCK TABLE blocks table traffic",
		SafeFix:         "Use pg_repack instead of VACUUM FULL/CLUSTER, or REINDEX ... CONCURRENTLY",
	}
	specPV109 = RuleSpec{
		ID:              "PV109",
		Name:            "ddl-missing-lock-timeout",
		Category:        "ddl-lock",
		DefaultGuard:    policy.ActionWarn,
		DefaultStrict:   policy.ActionBlock,
		DefaultReadOnly: policy.ActionOff,
		LockMode:        LockAccessExclusive,
		SQLState:        "55P03",
		Summary:         "Table-locking DDL executed without an active session/transaction lock_timeout",
		SafeFix:         "Run SET LOCAL lock_timeout = '2s'; before ALTER TABLE so waiting DDL cannot stall all queued reads/writes",
	}
)

var volatileFunctions = map[string]bool{
	"RANDOM":           true,
	"CLOCK_TIMESTAMP":  true,
	"TIMEOFDAY":        true,
	"GEN_RANDOM_UUID":  true,
	"UUID_GENERATE_V4": true,
	"UUID_GENERATE_V1": true,
	"NEXTVAL":          true,
	"SETVAL":           true,
	"TXID_CURRENT":     true,
	"PG_CURRENT_XACT_ID": true,
}

func (e *Evaluator) evalDDLLocks(stmt sqlparse.Statement, sess *SessionState) []Finding {
	var out []Finding
	toks := stmt.Tokens

	switch stmt.Command {
	case "CREATE":
		// CREATE [UNIQUE] INDEX [CONCURRENTLY] ...
		isIndex := false
		for i := 1; i < len(toks) && i <= 3; i++ {
			if toks[i].Kind == sqlparse.TokWord && toks[i].Upper == "INDEX" {
				isIndex = true
				break
			}
		}
		if isIndex && !hasKeyword(toks, "CONCURRENTLY") {
			if f, ok := e.emit(specPV101, stmt.TargetTable, stmt.Raw, fmt.Sprintf("CREATE INDEX on %s without CONCURRENTLY holds a SHARE lock blocking all writes", stmt.TargetTable)); ok {
				out = append(out, f)
			}
		}

	case "DROP":
		// DROP INDEX [CONCURRENTLY] ...
		if len(toks) >= 2 && toks[1].Kind == sqlparse.TokWord && toks[1].Upper == "INDEX" {
			if !hasKeyword(toks, "CONCURRENTLY") {
				if f, ok := e.emit(specPV102, stmt.TargetTable, stmt.Raw, fmt.Sprintf("DROP INDEX %s without CONCURRENTLY holds ACCESS EXCLUSIVE lock", stmt.TargetTable)); ok {
					out = append(out, f)
				}
			}
		}

	case "ALTER":
		if len(toks) >= 2 && toks[1].Kind == sqlparse.TokWord && toks[1].Upper == "TABLE" {
			out = append(out, e.evalAlterTable(stmt)...)
			// Check lock_timeout guard (PV109) for any ALTER TABLE (except VALIDATE CONSTRAINT which is SHARE UPDATE EXCLUSIVE)
			if !hasSequence(toks, "VALIDATE", "CONSTRAINT") && (sess == nil || !sess.HasLockTimeout()) {
				if f, ok := e.emit(specPV109, stmt.TargetTable, stmt.Raw, fmt.Sprintf("ALTER TABLE %s acquires ACCESS EXCLUSIVE without an active lock_timeout (risks lock-queue cascade)", stmt.TargetTable)); ok {
					out = append(out, f)
				}
			}
		}

	case "VACUUM":
		if hasKeyword(toks, "FULL") {
			if f, ok := e.emit(specPV108, stmt.TargetTable, stmt.Raw, "VACUUM FULL rewrites the entire table under ACCESS EXCLUSIVE lock"); ok {
				out = append(out, f)
			}
		}

	case "CLUSTER":
		if f, ok := e.emit(specPV108, stmt.TargetTable, stmt.Raw, "CLUSTER rewrites the table under ACCESS EXCLUSIVE lock"); ok {
			out = append(out, f)
		}

	case "REINDEX":
		if !hasKeyword(toks, "CONCURRENTLY") {
			if f, ok := e.emit(specPV108, stmt.TargetTable, stmt.Raw, "REINDEX without CONCURRENTLY acquires ACCESS EXCLUSIVE / SHARE lock blocking traffic"); ok {
				out = append(out, f)
			}
		}

	case "LOCK":
		if f, ok := e.emit(specPV108, stmt.TargetTable, stmt.Raw, fmt.Sprintf("Explicit LOCK TABLE on %s stalls concurrent transactions", stmt.TargetTable)); ok {
			out = append(out, f)
		}
	}

	return out
}

func (e *Evaluator) evalAlterTable(stmt sqlparse.Statement) []Finding {
	var out []Finding
	toks := stmt.Tokens

	// PV103: ADD [CONSTRAINT <name>] CHECK (...) / FOREIGN KEY (...) without NOT VALID
	if hasKeyword(toks, "ADD") && (hasKeyword(toks, "CHECK") || hasSequence(toks, "FOREIGN", "KEY") || hasKeyword(toks, "REFERENCES")) {
		if !hasSequence(toks, "NOT", "VALID") {
			lock := LockAccessExclusive
			kind := "CHECK"
			if hasSequence(toks, "FOREIGN", "KEY") || hasKeyword(toks, "REFERENCES") {
				lock = LockShareRowExclusive
				kind = "FOREIGN KEY"
			}
			spec := specPV103
			spec.LockMode = lock
			if f, ok := e.emit(spec, stmt.TargetTable, stmt.Raw, fmt.Sprintf("Adding %s constraint on %s without NOT VALID scans the table while holding %s", kind, stmt.TargetTable, lock)); ok {
				out = append(out, f)
			}
		}
	}

	// PV104: ALTER [COLUMN] <col> [SET DATA] TYPE <new_type>
	if hasAlterColumnType(toks) {
		if f, ok := e.emit(specPV104, stmt.TargetTable, stmt.Raw, fmt.Sprintf("ALTER COLUMN TYPE on %s acquires ACCESS EXCLUSIVE and may rewrite the entire table", stmt.TargetTable)); ok {
			out = append(out, f)
		}
	}

	// PV105: ADD [COLUMN] <col> <type> ... DEFAULT <volatile_fn()>
	// Note: PG 11+ makes non-volatile constant defaults (e.g. DEFAULT 0, DEFAULT 'active') instant metadata ops!
	if hasAddColumnVolatileDefault(toks) {
		if f, ok := e.emit(specPV105, stmt.TargetTable, stmt.Raw, fmt.Sprintf("ADD COLUMN on %s uses a volatile DEFAULT expression that forces a full table rewrite even in Postgres 11+", stmt.TargetTable)); ok {
			out = append(out, f)
		}
	}

	// PV106: ALTER [COLUMN] <col> SET NOT NULL
	if hasSequence(toks, "SET", "NOT", "NULL") {
		if f, ok := e.emit(specPV106, stmt.TargetTable, stmt.Raw, fmt.Sprintf("SET NOT NULL on %s performs a full table scan under ACCESS EXCLUSIVE lock unless backed by a validated CHECK constraint", stmt.TargetTable)); ok {
			out = append(out, f)
		}
	}

	// PV107: ADD [CONSTRAINT <name>] UNIQUE (...) or PRIMARY KEY (...) without USING INDEX
	if hasKeyword(toks, "ADD") && (hasAddUniqueOrPK(toks)) && !hasSequence(toks, "USING", "INDEX") {
		if f, ok := e.emit(specPV107, stmt.TargetTable, stmt.Raw, fmt.Sprintf("Adding UNIQUE/PRIMARY KEY on %s without USING INDEX builds the index under ACCESS EXCLUSIVE lock", stmt.TargetTable)); ok {
			out = append(out, f)
		}
	}

	return out
}

func hasSequence(tokens []sqlparse.Token, words ...string) bool {
	if len(words) == 0 || len(tokens) < len(words) {
		return false
	}
	for i := 0; i <= len(tokens)-len(words); i++ {
		ok := true
		for j, w := range words {
			if tokens[i+j].Kind != sqlparse.TokWord || tokens[i+j].Upper != w {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func hasAlterColumnType(tokens []sqlparse.Token) bool {
	// Match ALTER [COLUMN] <ident> [SET DATA] TYPE
	for i := 2; i < len(tokens); i++ {
		if tokens[i].Kind == sqlparse.TokWord && tokens[i].Upper == "ALTER" {
			j := i + 1
			if j < len(tokens) && tokens[j].Upper == "COLUMN" {
				j++
			}
			j++ // column name
			if j+2 < len(tokens) && tokens[j].Upper == "SET" && tokens[j+1].Upper == "DATA" && tokens[j+2].Upper == "TYPE" {
				return true
			}
			if j < len(tokens) && tokens[j].Upper == "TYPE" {
				return true
			}
		}
	}
	return false
}

func hasAddColumnVolatileDefault(tokens []sqlparse.Token) bool {
	// Look for ADD [COLUMN] ... DEFAULT <expr> containing a volatile function call
	if !hasKeyword(tokens, "ADD") || !hasKeyword(tokens, "DEFAULT") {
		return false
	}
	// Make sure it's ADD [COLUMN], not ADD CONSTRAINT
	for i := 2; i < len(tokens); i++ {
		if tokens[i].Kind == sqlparse.TokWord && tokens[i].Upper == "ADD" {
			if i+1 < len(tokens) && tokens[i+1].Upper == "CONSTRAINT" {
				return false
			}
		}
	}
	for i := 0; i < len(tokens); i++ {
		if tokens[i].Kind == sqlparse.TokWord && tokens[i].Upper == "DEFAULT" {
			// Scan expression tokens after DEFAULT until comma or end
			for j := i + 1; j < len(tokens); j++ {
				if tokens[j].Kind == sqlparse.TokSymbol && tokens[j].Raw == "," {
					break
				}
				if tokens[j].Kind == sqlparse.TokWord {
					if volatileFunctions[tokens[j].Upper] && j+1 < len(tokens) && tokens[j+1].Raw == "(" {
						return true
					}
					// Also catch `generated ...`? No, check schema-qualified volatile functions like public.uuid_generate_v4()
					if strings.HasPrefix(tokens[j].Upper, "UUID_GENERATE_") {
						return true
					}
				}
			}
		}
	}
	return false
}

func hasAddUniqueOrPK(tokens []sqlparse.Token) bool {
	// Distinguish table-level ADD [CONSTRAINT x] UNIQUE (...) / PRIMARY KEY (...)
	// from ADD COLUMN ... UNIQUE
	for i := 2; i < len(tokens); i++ {
		if tokens[i].Kind != sqlparse.TokWord || tokens[i].Upper != "ADD" {
			continue
		}
		j := i + 1
		if j < len(tokens) && tokens[j].Upper == "CONSTRAINT" {
			j += 2 // skip CONSTRAINT <name>
		}
		if j < len(tokens) && tokens[j].Upper == "UNIQUE" {
			return true
		}
		if j+1 < len(tokens) && tokens[j].Upper == "PRIMARY" && tokens[j+1].Upper == "KEY" {
			return true
		}
		// Inline ADD [COLUMN] col type UNIQUE / PRIMARY KEY also builds an index under ACCESS EXCLUSIVE
		if j < len(tokens) && tokens[j].Upper == "COLUMN" {
			for k := j + 1; k < len(tokens); k++ {
				if tokens[k].Kind == sqlparse.TokSymbol && tokens[k].Raw == "," {
					break
				}
				if tokens[k].Upper == "UNIQUE" || (tokens[k].Upper == "PRIMARY" && k+1 < len(tokens) && tokens[k+1].Upper == "KEY") {
					return true
				}
			}
		}
	}
	return false
}
