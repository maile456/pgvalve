package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLISubcommands(t *testing.T) {
	// version
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, &out, &errBuf, strings.NewReader("")); code != 0 || !strings.Contains(out.String(), "pgvalve ") {
		t.Fatalf("version failed: code=%d out=%q", code, out.String())
	}

	// rules
	out.Reset()
	if code := run([]string{"rules"}, &out, &errBuf, strings.NewReader("")); code != 0 || !strings.Contains(out.String(), "PV101") {
		t.Fatalf("rules failed: code=%d", code)
	}

	// demo --json
	out.Reset()
	if code := run([]string{"demo", "--json"}, &out, &errBuf, strings.NewReader("")); code != 0 || !strings.Contains(out.String(), `"blocked_count": 3`) {
		t.Fatalf("demo --json failed: code=%d err=%s out=%s", code, errBuf.String(), out.String())
	}

	// check from stdin (blocking SQL -> exit 1)
	out.Reset()
	errBuf.Reset()
	code := run([]string{"check", "--no-color", "-"}, &out, &errBuf, strings.NewReader("CREATE INDEX idx_x ON orders(user_id);"))
	if code != 1 || !strings.Contains(out.String(), "PV101") {
		t.Fatalf("check expected exit 1 with PV101, got code=%d out=%s", code, out.String())
	}

	// check clean SQL -> exit 0
	out.Reset()
	code = run([]string{"check", "--no-color", "-"}, &out, &errBuf, strings.NewReader("BEGIN; SET LOCAL lock_timeout = '2s'; ALTER TABLE orders ADD COLUMN note text DEFAULT ''; COMMIT;"))
	if code != 0 {
		t.Fatalf("clean check expected exit 0, got code=%d out=%s", code, out.String())
	}

	// init into temp dir
	tmp := t.TempDir()
	cfgFile := filepath.Join(tmp, "pgvalve.yaml")
	out.Reset()
	if code := run([]string{"init", "--out", cfgFile}, &out, &errBuf, strings.NewReader("")); code != 0 {
		t.Fatalf("init failed: code=%d err=%s", code, errBuf.String())
	}
	if _, err := os.Stat(cfgFile); err != nil {
		t.Fatalf("init did not create %s: %v", cfgFile, err)
	}
}
