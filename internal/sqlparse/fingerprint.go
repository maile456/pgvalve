package sqlparse

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Statement represents a single parsed SQL statement split from a raw query string.
type Statement struct {
	Raw          string   // Trimmed raw SQL slice for this statement
	Tokens       []Token  // Lexical tokens (comments stripped)
	Command      string   // Top-level SQL verb after CTEs (SELECT, INSERT, UPDATE, DELETE, ALTER, CREATE, DROP, TRUNCATE, SET, BEGIN, COMMIT, ROLLBACK, VACUUM, LOCK, REINDEX, etc.)
	TargetTable  string   // Primary table/index target if determinable (lowercase, schema-qualified when present)
	Fingerprint  string   // Canonical normalized SQL shape for grouping & N+1 detection
	FingerprintID string  // Short 12-char SHA-256 hex digest of Fingerprint
	Literals     []string // Extracted literal values (strings & numbers) for N+1 diversity in Simple Query mode
	IsWrite      bool     // True for DML/DDL/Admin mutations (anything beyond read-only SELECT/SHOW/EXPLAIN/SET/tx)
}

// SplitStatements splits a raw SQL string (which may contain multiple semicolon-separated statements)
// into individual analyzed Statements while respecting quotes, comments, and dollar-quoted blocks.
func SplitStatements(rawSQL string) []Statement {
	allTokens := Lex(rawSQL)
	if len(allTokens) == 0 {
		return nil
	}

	var stmts []Statement
	var cur []Token
	stmtStart := 0

	flush := func(endPos int) {
		if len(cur) == 0 {
			return
		}
		if endPos > len(rawSQL) {
			endPos = len(rawSQL)
		}
		if stmtStart > endPos {
			stmtStart = endPos
		}
		slice := strings.TrimSpace(rawSQL[stmtStart:endPos])
		stmts = append(stmts, analyzeStatement(slice, cur))
		cur = nil
	}

	for _, tok := range allTokens {
		if len(cur) == 0 {
			stmtStart = tok.Pos
		}
		if tok.Kind == TokSymbol && tok.Raw == ";" {
			flush(tok.Pos)
			continue
		}
		cur = append(cur, tok)
	}
	if len(cur) > 0 {
		flush(len(rawSQL))
	}
	return stmts
}

// FirstStatement is a convenience helper returning the first statement or empty Statement.
func FirstStatement(rawSQL string) Statement {
	stmts := SplitStatements(rawSQL)
	if len(stmts) == 0 {
		return Statement{Raw: strings.TrimSpace(rawSQL)}
	}
	return stmts[0]
}

func analyzeStatement(raw string, tokens []Token) Statement {
	cmd, cmdIdx := detectCommand(tokens)
	fp, literals := buildFingerprint(tokens)
	sum := sha256.Sum256([]byte(fp))
	fpID := hex.EncodeToString(sum[:6])

	return Statement{
		Raw:           raw,
		Tokens:        tokens,
		Command:       cmd,
		TargetTable:   extractTarget(tokens, cmd, cmdIdx),
		Fingerprint:   fp,
		FingerprintID: fpID,
		Literals:      literals,
		IsWrite:       isWriteCommand(tokens, cmd, cmdIdx),
	}
}

// detectCommand resolves the effective top-level SQL command, skipping leading WITH (...) CTEs.
func detectCommand(tokens []Token) (string, int) {
	if len(tokens) == 0 {
		return "", -1
	}
	idx := 0
	// Skip leading parentheses e.g. (SELECT ...)
	for idx < len(tokens) && tokens[idx].Kind == TokSymbol && tokens[idx].Raw == "(" {
		idx++
	}
	if idx >= len(tokens) || tokens[idx].Kind != TokWord {
		return "", -1
	}

	first := tokens[idx].Upper
	if first == "WITH" {
		// Walk past CTE definitions: WITH [RECURSIVE] name [(cols)] AS [NOT MATERIALIZED|MATERIALIZED] ( ... ) [, ...] <MAIN_CMD>
		i := idx + 1
		if i < len(tokens) && tokens[i].Kind == TokWord && tokens[i].Upper == "RECURSIVE" {
			i++
		}
		for i < len(tokens) {
			// Skip CTE name and optional column list until AS
			for i < len(tokens) && !(tokens[i].Kind == TokWord && tokens[i].Upper == "AS") {
				if tokens[i].Kind == TokSymbol && tokens[i].Raw == "(" {
					i = skipParens(tokens, i)
				} else {
					i++
				}
			}
			if i >= len(tokens) {
				break
			}
			i++ // consume AS
			// Optional [NOT] MATERIALIZED
			if i < len(tokens) && tokens[i].Kind == TokWord && tokens[i].Upper == "NOT" {
				i++
			}
			if i < len(tokens) && tokens[i].Kind == TokWord && tokens[i].Upper == "MATERIALIZED" {
				i++
			}
			// Consume parenthesized CTE body
			if i < len(tokens) && tokens[i].Kind == TokSymbol && tokens[i].Raw == "(" {
				i = skipParens(tokens, i)
			}
			// Another CTE?
			if i < len(tokens) && tokens[i].Kind == TokSymbol && tokens[i].Raw == "," {
				i++
				continue
			}
			if i < len(tokens) && tokens[i].Kind == TokWord {
				return tokens[i].Upper, i
			}
			break
		}
		return "WITH", idx
	}

	return first, idx
}

func skipParens(tokens []Token, openIdx int) int {
	depth := 0
	for i := openIdx; i < len(tokens); i++ {
		if tokens[i].Kind == TokSymbol {
			if tokens[i].Raw == "(" {
				depth++
			} else if tokens[i].Raw == ")" {
				depth--
				if depth == 0 {
					return i + 1
				}
			}
		}
	}
	return len(tokens)
}

func isWriteCommand(tokens []Token, cmd string, cmdIdx int) bool {
	switch cmd {
	case "", "SELECT", "VALUES", "TABLE", "SHOW", "BEGIN", "START", "COMMIT", "END", "ROLLBACK", "SAVEPOINT", "RELEASE", "SET", "RESET", "LISTEN", "UNLISTEN", "DEALLOCATE", "DISCARD", "PREPARE", "FETCH", "CLOSE", "MOVE", "DECLARE":
		// Special case: SELECT ... INTO creates a table; WITH ... (INSERT/UPDATE/DELETE) inside CTE mutates!
		if cmd == "SELECT" {
			// Check for data-modifying CTEs before cmdIdx
			for i := 0; i < cmdIdx && i < len(tokens); i++ {
				if tokens[i].Kind == TokWord {
					switch tokens[i].Upper {
					case "INSERT", "UPDATE", "DELETE":
						return true
					}
				}
			}
			// Check SELECT ... INTO (outside subqueries)
			depth := 0
			for i := cmdIdx + 1; i < len(tokens); i++ {
				if tokens[i].Kind == TokSymbol {
					if tokens[i].Raw == "(" {
						depth++
					} else if tokens[i].Raw == ")" {
						depth--
					}
				}
				if depth == 0 && tokens[i].Kind == TokWord && tokens[i].Upper == "INTO" {
					return true
				}
				if depth == 0 && tokens[i].Kind == TokWord && tokens[i].Upper == "FROM" {
					break
				}
			}
		}
		return false
	case "EXPLAIN":
		// EXPLAIN ANALYZE on a write query actually executes the write!
		for i := cmdIdx + 1; i < len(tokens); i++ {
			if tokens[i].Kind == TokWord {
				switch tokens[i].Upper {
				case "INSERT", "UPDATE", "DELETE", "MERGE", "CREATE", "DROP", "ALTER", "TRUNCATE":
					return true
				}
			}
		}
		return false
	default:
		return true
	}
}

func extractTarget(tokens []Token, cmd string, cmdIdx int) string {
	if cmdIdx < 0 || cmdIdx >= len(tokens) {
		return ""
	}
	readIdent := func(i int) string {
		if i >= len(tokens) {
			return ""
		}
		if tokens[i].Kind != TokWord && tokens[i].Kind != TokQuotedIdent {
			return ""
		}
		name := cleanIdent(tokens[i].Raw)
		if i+2 < len(tokens) && tokens[i+1].Kind == TokSymbol && tokens[i+1].Raw == "." &&
			(tokens[i+2].Kind == TokWord || tokens[i+2].Kind == TokQuotedIdent) {
			name += "." + cleanIdent(tokens[i+2].Raw)
		}
		return strings.ToLower(name)
	}

	switch cmd {
	case "DELETE":
		for i := cmdIdx + 1; i < len(tokens); i++ {
			if tokens[i].Kind == TokWord && tokens[i].Upper == "FROM" {
				j := i + 1
				if j < len(tokens) && tokens[j].Kind == TokWord && tokens[j].Upper == "ONLY" {
					j++
				}
				return readIdent(j)
			}
		}
	case "UPDATE":
		j := cmdIdx + 1
		if j < len(tokens) && tokens[j].Kind == TokWord && tokens[j].Upper == "ONLY" {
			j++
		}
		return readIdent(j)
	case "INSERT":
		for i := cmdIdx + 1; i < len(tokens); i++ {
			if tokens[i].Kind == TokWord && tokens[i].Upper == "INTO" {
				return readIdent(i + 1)
			}
		}
	case "TRUNCATE":
		j := cmdIdx + 1
		if j < len(tokens) && tokens[j].Kind == TokWord && tokens[j].Upper == "TABLE" {
			j++
		}
		if j < len(tokens) && tokens[j].Kind == TokWord && tokens[j].Upper == "ONLY" {
			j++
		}
		return readIdent(j)
	case "ALTER":
		// ALTER TABLE [IF EXISTS] [ONLY] <name>
		if cmdIdx+1 < len(tokens) && tokens[cmdIdx+1].Kind == TokWord && tokens[cmdIdx+1].Upper == "TABLE" {
			j := cmdIdx + 2
			if j+1 < len(tokens) && tokens[j].Upper == "IF" && tokens[j+1].Upper == "EXISTS" {
				j += 2
			}
			if j < len(tokens) && tokens[j].Upper == "ONLY" {
				j++
			}
			return readIdent(j)
		}
	case "DROP":
		// DROP TABLE|INDEX|DATABASE|SCHEMA [CONCURRENTLY] [IF EXISTS] <name>
		j := cmdIdx + 2
		for j < len(tokens) && tokens[j].Kind == TokWord {
			u := tokens[j].Upper
			if u == "CONCURRENTLY" || u == "IF" || u == "EXISTS" || u == "VIEW" {
				j++
				continue
			}
			break
		}
		return readIdent(j)
	case "CREATE":
		// CREATE [UNIQUE] INDEX [CONCURRENTLY] [IF NOT EXISTS] [name] ON [ONLY] <table>
		for i := cmdIdx + 1; i < len(tokens); i++ {
			if tokens[i].Kind == TokWord && tokens[i].Upper == "ON" {
				j := i + 1
				if j < len(tokens) && tokens[j].Upper == "ONLY" {
					j++
				}
				return readIdent(j)
			}
		}
	case "SELECT":
		depth := 0
		for i := cmdIdx + 1; i < len(tokens); i++ {
			if tokens[i].Kind == TokSymbol {
				if tokens[i].Raw == "(" {
					depth++
				} else if tokens[i].Raw == ")" {
					depth--
				}
			}
			if depth == 0 && tokens[i].Kind == TokWord && tokens[i].Upper == "FROM" {
				j := i + 1
				if j < len(tokens) && tokens[j].Upper == "ONLY" {
					j++
				}
				return readIdent(j)
			}
		}
	case "LOCK":
		j := cmdIdx + 1
		if j < len(tokens) && tokens[j].Upper == "TABLE" {
			j++
		}
		if j < len(tokens) && tokens[j].Upper == "ONLY" {
			j++
		}
		return readIdent(j)
	case "VACUUM", "REINDEX":
		for i := cmdIdx + 1; i < len(tokens); i++ {
			if tokens[i].Kind == TokSymbol && tokens[i].Raw == "(" {
				i = skipParens(tokens, i) - 1
				continue
			}
			if tokens[i].Kind == TokWord {
				u := tokens[i].Upper
				if u == "FULL" || u == "FREEZE" || u == "VERBOSE" || u == "ANALYZE" || u == "TABLE" || u == "INDEX" || u == "SCHEMA" || u == "DATABASE" || u == "SYSTEM" || u == "CONCURRENTLY" {
					continue
				}
				return readIdent(i)
			}
		}
	}
	return ""
}

func cleanIdent(raw string) string {
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		return strings.ReplaceAll(raw[1:len(raw)-1], `""`, `"`)
	}
	return raw
}

// buildFingerprint normalizes SQL literals, positional params, and IN (...) lists into
// a canonical shape string while also returning extracted literal values.
func buildFingerprint(tokens []Token) (string, []string) {
	var parts []string
	var literals []string

	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		switch tok.Kind {
		case TokString, TokNumber:
			parts = append(parts, "?")
			val := tok.Raw
			if len(val) > 48 {
				val = val[:48] + "..."
			}
			literals = append(literals, val)
		case TokParam:
			parts = append(parts, "?")
		case TokWord:
			// Collapse IN (?, ?, ...) -> IN (?)
			if tok.Upper == "IN" && i+1 < len(tokens) && tokens[i+1].Kind == TokSymbol && tokens[i+1].Raw == "(" {
				end := skipParens(tokens, i+1)
				// Check if contents are only literals/params/commas/null
				onlyVals := true
				var inLits []string
				for j := i + 2; j < end-1; j++ {
					k := tokens[j].Kind
					if k == TokString || k == TokNumber {
						inLits = append(inLits, tokens[j].Raw)
					} else if k == TokParam || (k == TokSymbol && tokens[j].Raw == ",") || (k == TokWord && tokens[j].Upper == "NULL") {
						continue
					} else {
						onlyVals = false
						break
					}
				}
				if onlyVals && end > i+2 {
					parts = append(parts, "IN", "(", "?", ")")
					if len(inLits) > 0 {
						literals = append(literals, strings.Join(inLits, ","))
					}
					i = end - 1
					continue
				}
			}
			if isSQLKeyword(tok.Upper) {
				parts = append(parts, tok.Upper)
			} else {
				parts = append(parts, strings.ToLower(tok.Raw))
			}
		case TokQuotedIdent:
			parts = append(parts, strings.ToLower(cleanIdent(tok.Raw)))
		case TokSymbol:
			parts = append(parts, tok.Raw)
		}
	}

	return formatFingerprint(parts), literals
}

func formatFingerprint(parts []string) string {
	var b strings.Builder
	for i, p := range parts {
		if i > 0 {
			prev := parts[i-1]
			noSpaceBefore := p == "," || p == ")" || p == "." || p == "::" || p == ";"
			noSpaceAfter := prev == "(" || prev == "." || prev == "::"
			if !noSpaceBefore && !noSpaceAfter {
				b.WriteByte(' ')
			}
		}
		b.WriteString(p)
	}
	return b.String()
}

var sqlKeywords = map[string]bool{
	"SELECT": true, "FROM": true, "WHERE": true, "AND": true, "OR": true, "NOT": true,
	"IN": true, "IS": true, "NULL": true, "TRUE": true, "FALSE": true, "AS": true,
	"JOIN": true, "LEFT": true, "RIGHT": true, "INNER": true, "OUTER": true, "FULL": true,
	"CROSS": true, "ON": true, "USING": true, "GROUP": true, "BY": true, "ORDER": true,
	"ASC": true, "DESC": true, "LIMIT": true, "OFFSET": true, "HAVING": true, "DISTINCT": true,
	"INSERT": true, "INTO": true, "VALUES": true, "UPDATE": true, "SET": true, "DELETE": true,
	"RETURNING": true, "CONFLICT": true, "DO": true, "NOTHING": true, "CREATE": true,
	"ALTER": true, "DROP": true, "TABLE": true, "INDEX": true, "UNIQUE": true, "CONCURRENTLY": true,
	"COLUMN": true, "ADD": true, "CONSTRAINT": true, "FOREIGN": true, "KEY": true, "REFERENCES": true,
	"PRIMARY": true, "CHECK": true, "DEFAULT": true, "VALID": true, "VALIDATE": true, "TYPE": true,
	"TRUNCATE": true, "CASCADE": true, "RESTRICT": true, "IF": true, "EXISTS": true, "WITH": true,
	"RECURSIVE": true, "UNION": true, "ALL": true, "CASE": true, "WHEN": true, "THEN": true,
	"ELSE": true, "END": true, "LIKE": true, "ILIKE": true, "BETWEEN": true, "ANY": true,
	"BEGIN": true, "COMMIT": true, "ROLLBACK": true, "LOCAL": true, "LOCK": true, "VACUUM": true,
	"REINDEX": true, "CLUSTER": true, "GRANT": true, "REVOKE": true, "SYSTEM": true, "DATABASE": true,
	"SCHEMA": true, "ONLY": true, "FOR": true, "SHARE": true, "NOWAIT": true, "SKIP": true,
	"LOCKED": true, "EXPLAIN": true, "ANALYZE": true,
}

func isSQLKeyword(upper string) bool {
	return sqlKeywords[upper]
}
