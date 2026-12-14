package proxy

import (
	"bytes"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maile456/pgvalve/internal/pgwire"
	"github.com/maile456/pgvalve/internal/policy"
)

func TestSimpleAndExtendedBlockingWithoutDesync(t *testing.T) {
	backend, err := pgwire.StartMockServer(0)
	if err != nil {
		t.Fatalf("StartMockServer: %v", err)
	}
	defer backend.Close()

	p := New(Options{
		ListenAddr:   "127.0.0.1:0",
		UpstreamAddr: backend.Addr(),
		Config:       policy.DefaultConfig(policy.ModeGuard),
	})
	if err := p.Start(); err != nil {
		t.Fatalf("proxy Start: %v", err)
	}
	defer p.Close()

	client, err := pgwire.DialClient(p.Addr(), "dev", "app", "test-suite")
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer client.Close()

	// 1. Safe simple query
	res, err := client.SimpleQuery("SELECT id FROM users WHERE id = 1;")
	if err != nil || res.Error != nil || res.RowCount != 1 {
		t.Fatalf("safe simple query failed: res=%+v err=%v", res, err)
	}

	// 2. Blocked simple query (DELETE without WHERE)
	res, err = client.SimpleQuery("DELETE FROM users;")
	if err != nil {
		t.Fatalf("blocked simple query transport error: %v", err)
	}
	if res.Error == nil || res.Error['C'] != "42501" || !strings.Contains(res.Error['M'], "PV003") {
		t.Fatalf("expected native PG 42501 PV003 error, got %+v", res.Error)
	}

	// 3. Blocked Extended Query pipeline (Parse + Bind + Execute + Sync with DROP TABLE)
	res, err = client.ExtendedQuery("evil_drop", "DROP TABLE invoices;")
	if err != nil {
		t.Fatalf("blocked extended query transport error: %v", err)
	}
	if res.Error == nil || res.Error['C'] != "42501" || !strings.Contains(res.Error['M'], "PV001") {
		t.Fatalf("expected native PG 42501 PV001 error for extended block, got %+v", res.Error)
	}

	// 4. Same connection MUST immediately run Extended Query cleanly after both blocks!
	res, err = client.ExtendedQuery("get_user", "SELECT id, email FROM users WHERE id = $1", "42")
	if err != nil || res.Error != nil || res.RowCount != 1 {
		t.Fatalf("post-block recovery failed: res=%+v err=%v", res, err)
	}

	// 5. Prove upstream backend NEVER executed blocked SQL
	for _, q := range backend.ExecutedQueries() {
		u := strings.ToUpper(q)
		if strings.Contains(u, "DELETE FROM USERS") || strings.Contains(u, "DROP TABLE") {
			t.Fatalf("blocked SQL leaked to upstream backend: %q", q)
		}
	}

	snap := p.Snapshot()
	if snap.BlockedCount != 2 || snap.TotalQueries != 4 {
		t.Fatalf("unexpected snapshot counts: total=%d blocked=%d", snap.TotalQueries, snap.BlockedCount)
	}
}

func TestExtendedNPlusOneStormDetectionEndToEnd(t *testing.T) {
	backend, err := pgwire.StartMockServer(0)
	if err != nil {
		t.Fatalf("StartMockServer: %v", err)
	}
	defer backend.Close()

	p := New(Options{
		ListenAddr:   "127.0.0.1:0",
		UpstreamAddr: backend.Addr(),
		Config:       policy.DefaultConfig(policy.ModeGuard),
	})
	if err := p.Start(); err != nil {
		t.Fatalf("proxy Start: %v", err)
	}
	defer p.Close()

	client, err := pgwire.DialClient(p.Addr(), "dev", "app", "orm-test")
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer client.Close()

	for i := 1; i <= 7; i++ {
		var res *pgwire.QueryResult
		if i == 1 {
			res, err = client.ExtendedQuery("items_q", "SELECT id, sku FROM items WHERE order_id = $1", fmt.Sprintf("%d", i))
		} else {
			res, err = client.ExecutePrepared("items_q", fmt.Sprintf("%d", i))
		}
		if err != nil || res.Error != nil {
			t.Fatalf("extended query #%d failed: res=%+v err=%v", i, res, err)
		}
	}

	snap := p.Snapshot()
	if len(snap.BurstAlerts) != 1 || snap.BurstAlerts[0].RuleID != "PV301" || snap.BurstAlerts[0].Count != 7 {
		t.Fatalf("expected 1 PV301 N+1 burst alert with count 7, got %+v", snap.BurstAlerts)
	}
}

func TestReadOnlyModeAndLiveModeSwitch(t *testing.T) {
	backend, err := pgwire.StartMockServer(0)
	if err != nil {
		t.Fatalf("StartMockServer: %v", err)
	}
	defer backend.Close()

	p := New(Options{
		ListenAddr:   "127.0.0.1:0",
		UpstreamAddr: backend.Addr(),
		Config:       policy.DefaultConfig(policy.ModeReadOnly),
	})
	if err := p.Start(); err != nil {
		t.Fatalf("proxy Start: %v", err)
	}
	defer p.Close()

	client, err := pgwire.DialClient(p.Addr(), "agent", "prod", "claude-mcp")
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer client.Close()

	// INSERT blocked in readonly mode (SQLSTATE 25006)
	res, err := client.SimpleQuery("INSERT INTO events (name) VALUES ('x');")
	if err != nil || res.Error == nil || res.Error['C'] != "25006" {
		t.Fatalf("expected 25006 readonly block, got res=%+v err=%v", res, err)
	}

	// Switch live to observe mode -> INSERT now passes!
	if err := p.SetMode(policy.ModeObserve); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
	res, err = client.SimpleQuery("INSERT INTO events (name) VALUES ('x');")
	if err != nil || res.Error != nil {
		t.Fatalf("expected INSERT allowed in observe mode, got res=%+v err=%v", res, err)
	}
}

func TestConcurrentClientsRaceFree(t *testing.T) {
	backend, err := pgwire.StartMockServer(0)
	if err != nil {
		t.Fatalf("StartMockServer: %v", err)
	}
	defer backend.Close()

	p := New(Options{
		ListenAddr:   "127.0.0.1:0",
		UpstreamAddr: backend.Addr(),
		Config:       policy.DefaultConfig(policy.ModeGuard),
	})
	if err := p.Start(); err != nil {
		t.Fatalf("proxy Start: %v", err)
	}
	defer p.Close()

	const workers = 8
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			c, err := pgwire.DialClient(p.Addr(), "u", "db", fmt.Sprintf("w-%d", id))
			if err != nil {
				errCh <- err
				return
			}
			defer c.Close()
			for i := 0; i < 5; i++ {
				if _, err := c.ExtendedQuery("s", "SELECT id FROM users WHERE id = $1", fmt.Sprintf("%d", id*10+i)); err != nil {
					errCh <- err
					return
				}
			}
			res, err := c.SimpleQuery("DROP TABLE secrets;")
			if err != nil || res.Error == nil {
				errCh <- fmt.Errorf("worker %d: expected DROP block", id)
				return
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Brief settle for async publish
	time.Sleep(10 * time.Millisecond)
	snap := p.Snapshot()
	if snap.BlockedCount != workers {
		t.Fatalf("expected %d blocked DROP queries, got %d", workers, snap.BlockedCount)
	}
}

func TestRewriteDatabaseURL(t *testing.T) {
	rewritten, upAddr, upSSL, err := RewriteDatabaseURL(
		"postgresql://admin:secret@db.neon.tech:5432/prod?sslmode=require&connect_timeout=5",
		"127.0.0.1:5433",
	)
	if err != nil {
		t.Fatalf("RewriteDatabaseURL: %v", err)
	}
	if upAddr != "db.neon.tech:5432" || !upSSL {
		t.Fatalf("unexpected upstream parse: addr=%q ssl=%v", upAddr, upSSL)
	}
	if !strings.Contains(rewritten, "127.0.0.1:5433/prod") || !strings.Contains(rewritten, "sslmode=disable") || !strings.Contains(rewritten, "admin:secret@") {
		t.Fatalf("unexpected rewritten URL: %q", rewritten)
	}
}

func TestRunWrapInjectsEnv(t *testing.T) {
	backend, err := pgwire.StartMockServer(0)
	if err != nil {
		t.Fatalf("StartMockServer: %v", err)
	}
	defer backend.Close()

	p := New(Options{
		ListenAddr:   "127.0.0.1:0",
		UpstreamAddr: backend.Addr(),
		Config:       policy.DefaultConfig(policy.ModeGuard),
	})

	var stdout, stderr bytes.Buffer
	var cmd []string
	if runtime.GOOS == "windows" {
		cmd = []string{"cmd", "/c", "echo %DATABASE_URL% %PGPORT%"}
	} else {
		cmd = []string{"sh", "-c", `echo "$DATABASE_URL $PGPORT"`}
	}

	res, err := RunWrap(p, WrapOptions{
		UpstreamURL: fmt.Sprintf("postgres://user@%s/testdb", backend.Addr()),
		Command:     cmd,
		Stdout:      &stdout,
		Stderr:      &stderr,
	})
	if err != nil {
		t.Fatalf("RunWrap: %v", err)
	}
	if res.ChildExitCode != 0 {
		t.Fatalf("unexpected exit code %d, stderr=%s", res.ChildExitCode, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "127.0.0.1:") || !strings.Contains(out, "/testdb") || !strings.Contains(out, "sslmode=disable") {
		t.Fatalf("expected rewritten DATABASE_URL in child stdout, got %q", out)
	}
}
