package sqlparse

import (
	"strings"
	"testing"
)

func TestNestedCommentsAndQuotes(t *testing.T) {
	sql := `/* outer /* nested DROP TABLE fake; */ still comment */
	-- line comment with DELETE FROM fake;
	DELETE FROM "public"."Users";`
	stmts := SplitStatements(sql)
	if len(stmts) != 1 {
		t.Fatalf("expected 1 statement, got %d", len(stmts))
	}
	if stmts[0].Command != "DELETE" {
		t.Fatalf("expected DELETE, got %q", stmts[0].Command)
	}
	if stmts[0].TargetTable != "public.users" {
		t.Fatalf("expected public.users, got %q", stmts[0].TargetTable)
	}
}

func TestDollarQuotedBodyNotSplit(t *testing.T) {
	for _, tag := range []string{"$$", "$fn$", "$body_1$"} {
		sql := `CREATE FUNCTION cleanup() RETURNS void AS ` + tag + `
		BEGIN
			DELETE FROM tmp_cache;
			DROP TABLE IF EXISTS tmp_stage;
		END;
		` + tag + ` LANGUAGE plpgsql;`
		stmts := SplitStatements(sql)
		if len(stmts) != 1 {
			t.Fatalf("tag %s: expected 1 statement (dollar-quoted body must not split on ;), got %d", tag, len(stmts))
		}
		if stmts[0].Command != "CREATE" {
			t.Fatalf("tag %s: expected CREATE, got %q", tag, stmts[0].Command)
		}
	}
}

func TestCTEDetectionAndDataModifyingCTE(t *testing.T) {
	// CTE feeding DELETE
	st1 := FirstStatement(`WITH stale AS (SELECT id FROM sessions WHERE expired = true) DELETE FROM sessions USING stale WHERE sessions.id = stale.id`)
	if st1.Command != "DELETE" || !st1.IsWrite {
		t.Fatalf("expected DELETE write for CTE, got cmd=%q isWrite=%v", st1.Command, st1.IsWrite)
	}

	// Data-modifying CTE returning via SELECT MUST still be classified as IsWrite!
	st2 := FirstStatement(`WITH gone AS (DELETE FROM users RETURNING id) SELECT * FROM gone`)
	if st2.Command != "SELECT" || !st2.IsWrite {
		t.Fatalf("data-modifying CTE must have IsWrite=true, got cmd=%q isWrite=%v", st2.Command, st2.IsWrite)
	}

	// Plain read-only CTE
	st3 := FirstStatement(`WITH active AS (SELECT id FROM users WHERE active = true) SELECT id FROM active LIMIT 10`)
	if st3.Command != "SELECT" || st3.IsWrite {
		t.Fatalf("read-only CTE should not be write, got cmd=%q isWrite=%v", st3.Command, st3.IsWrite)
	}
}

func TestSelectIntoAndExplainAnalyzeWrite(t *testing.T) {
	if !FirstStatement("SELECT * INTO backup_users FROM users").IsWrite {
		t.Fatal("SELECT INTO must be classified as write")
	}
	if !FirstStatement("EXPLAIN ANALYZE DELETE FROM users WHERE id = 1").IsWrite {
		t.Fatal("EXPLAIN ANALYZE DELETE must be classified as write")
	}
	if FirstStatement("EXPLAIN SELECT * FROM users WHERE id = 1").IsWrite {
		t.Fatal("EXPLAIN SELECT must be read-only")
	}
}

func TestFingerprintNormalizationAndInListCollapse(t *testing.T) {
	s1 := FirstStatement("SELECT id, name FROM orders WHERE user_id = 101 AND status IN ('paid', 'shipped', 'done')")
	s2 := FirstStatement("SELECT id, name FROM orders WHERE user_id = $1 AND status IN ($2)")
	if s1.Fingerprint != s2.Fingerprint {
		t.Fatalf("expected matching fingerprints:\n  s1: %s\n  s2: %s", s1.Fingerprint, s2.Fingerprint)
	}
	if s1.FingerprintID != s2.FingerprintID {
		t.Fatalf("expected matching fingerprint IDs: %s vs %s", s1.FingerprintID, s2.FingerprintID)
	}
	if len(s1.Literals) == 0 || s1.Literals[0] != "101" {
		t.Fatalf("expected extracted literal 101, got %v", s1.Literals)
	}
}

func TestMultiStatementSplit(t *testing.T) {
	stmts := SplitStatements("SELECT 1; UPDATE users SET role='admin'; -- trailing")
	if len(stmts) != 2 {
		t.Fatalf("expected 2 statements, got %d", len(stmts))
	}
	if stmts[0].Command != "SELECT" || stmts[1].Command != "UPDATE" {
		t.Fatalf("unexpected commands: %s, %s", stmts[0].Command, stmts[1].Command)
	}
	if !strings.Contains(stmts[1].Raw, "UPDATE") {
		t.Fatalf("unexpected raw slice: %q", stmts[1].Raw)
	}
}
