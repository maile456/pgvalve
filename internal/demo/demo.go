package demo

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/maile456/pgvalve/internal/pgwire"
	"github.com/maile456/pgvalve/internal/policy"
	"github.com/maile456/pgvalve/internal/proxy"
	"github.com/maile456/pgvalve/internal/report"
	"github.com/maile456/pgvalve/internal/webui"
)

// Options controls `pgvalve demo` behavior.
type Options struct {
	UIAddr string          // optional e.g. "127.0.0.1:5434" to keep live WebUI running after demo
	Color  bool
	Out    io.Writer
	WaitCh <-chan struct{} // when UIAddr != "", wait until this channel closes
}

// Run executes a real, self-contained 3-second PostgreSQL v3 wire-protocol demonstration
// over real loopback TCP sockets (zero external Postgres or Docker required).
func Run(opts Options) (*proxy.Snapshot, error) {
	w := opts.Out
	if w == nil {
		w = io.Discard
	}

	// 1. Start authentic in-process PostgreSQL v3 wire-protocol backend simulator
	backend, err := pgwire.StartMockServer(2 * time.Millisecond)
	if err != nil {
		return nil, fmt.Errorf("demo backend failed: %w", err)
	}
	defer backend.Close()

	// 2. Start real pgvalve TCP wire proxy in front of it
	evCh := make(chan proxy.QueryEvent, 64)
	cfg := policy.DefaultConfig(policy.ModeGuard)
	p := proxy.New(proxy.Options{
		ListenAddr:   "127.0.0.1:0",
		UpstreamAddr: backend.Addr(),
		Config:       cfg,
		OnEvent: func(ev proxy.QueryEvent) {
			evCh <- ev
		},
	})
	if err := p.Start(); err != nil {
		return nil, fmt.Errorf("demo proxy failed: %w", err)
	}
	defer p.Close()

	drainEvents := func(expected int) {
		deadline := time.After(2 * time.Second)
		for i := 0; i < expected; i++ {
			select {
			case ev := <-evCh:
				fmt.Fprintln(w, "  "+report.FormatEventLine(ev, opts.Color))
			case <-deadline:
				return
			}
		}
	}

	var uiSrv *webui.Server
	if opts.UIAddr != "" {
		uiSrv = webui.New(p)
		if err := uiSrv.Start(opts.UIAddr); err != nil {
			return nil, fmt.Errorf("demo webui failed: %w", err)
		}
		defer uiSrv.Close()
	}

	fmt.Fprintf(w, "pgvalve demo — real PostgreSQL v3 wire-protocol traffic over loopback TCP\n")
	fmt.Fprintf(w, "  wire proxy: %s  ->  simulated postgres 16: %s  (mode: guard)\n\n", p.Addr(), backend.Addr())

	// 3. Connect an authentic PostgreSQL v3 client (SSLRequest + StartupMessage + AuthOk)
	client, err := pgwire.DialClient(p.Addr(), "app_user", "prod_app", "claude-code-demo")
	if err != nil {
		return nil, fmt.Errorf("demo client dial failed: %w", err)
	}
	defer client.Close()

	// Scenario 1: Normal parameterized query (Extended Protocol: Parse+Bind+Execute+Sync)
	fmt.Fprintln(w, "Step 1/5 — Normal parameterized query (Extended Protocol):")
	if _, err := client.ExtendedQuery("get_user", "SELECT id, email, plan FROM users WHERE id = $1", "42"); err != nil {
		return nil, err
	}
	drainEvents(1)

	// Scenario 2: ORM N+1 query storm via Extended Protocol prepared statements
	fmt.Fprintln(w, "\nStep 2/5 — ORM N+1 query storm (8x Extended Protocol Bind/Execute with distinct order IDs):")
	if _, err := client.ExtendedQuery("list_orders", "SELECT id, total_cents FROM orders WHERE org_id = $1 LIMIT 20", "7"); err != nil {
		return nil, err
	}
	for i := 1001; i <= 1008; i++ {
		if i == 1001 {
			if _, err := client.ExtendedQuery("get_items", "SELECT id, sku, qty FROM order_items WHERE order_id = $1", fmt.Sprintf("%d", i)); err != nil {
				return nil, err
			}
		} else {
			if _, err := client.ExecutePrepared("get_items", fmt.Sprintf("%d", i)); err != nil {
				return nil, err
			}
		}
	}
	drainEvents(9)

	// Scenario 3: Zero-downtime DDL lock hazards vs safe PG11+ fast default with lock_timeout
	fmt.Fprintln(w, "\nStep 3/5 — Migration DDL lock hazards vs safe PG11+ migration:")
	resIdx, err := client.SimpleQuery("CREATE INDEX idx_orders_created_at ON orders (created_at);")
	if err != nil {
		return nil, err
	}
	drainEvents(1)
	if resIdx.Error != nil {
		fmt.Fprintf(w, "    -> client received native PG error: SQLSTATE %s — %s\n", resIdx.Error['C'], resIdx.Error['M'])
	}
	if _, err := client.SimpleQuery("ALTER TABLE users ADD CONSTRAINT fk_users_org FOREIGN KEY (org_id) REFERENCES orgs(id);"); err != nil {
		return nil, err
	}
	drainEvents(1)
	if _, err := client.SimpleQuery("BEGIN;"); err != nil {
		return nil, err
	}
	if _, err := client.SimpleQuery("SET LOCAL lock_timeout = '2s';"); err != nil {
		return nil, err
	}
	if _, err := client.SimpleQuery("ALTER TABLE users ADD COLUMN tier text DEFAULT 'free';"); err != nil {
		return nil, err
	}
	if _, err := client.SimpleQuery("COMMIT;"); err != nil {
		return nil, err
	}
	drainEvents(4)

	// Scenario 4: Rogue AI coding agent tries DELETE without WHERE and DROP TABLE
	fmt.Fprintln(w, "\nStep 4/5 — Rogue AI agent destructive queries (stopped before reaching Postgres):")
	resDel, err := client.SimpleQuery("DELETE FROM users;")
	if err != nil {
		return nil, err
	}
	drainEvents(1)
	if resDel.Error != nil {
		fmt.Fprintf(w, "    -> client received native PG error: SQLSTATE %s — %s\n", resDel.Error['C'], resDel.Error['M'])
	}
	resDrop, err := client.SimpleQuery("DROP TABLE billing_invoices;")
	if err != nil {
		return nil, err
	}
	drainEvents(1)
	if resDrop.Error != nil {
		fmt.Fprintf(w, "    -> client received native PG error: SQLSTATE %s — %s\n", resDrop.Error['C'], resDrop.Error['M'])
	}

	// Scenario 5: Verify same TCP connection stays healthy and upstream NEVER saw blocked SQL
	fmt.Fprintln(w, "\nStep 5/5 — Same live TCP connection recovers cleanly after wire blocks:")
	resAfter, err := client.ExecutePrepared("get_user", "42")
	if err != nil {
		return nil, err
	}
	drainEvents(1)
	if resAfter.Error != nil {
		return nil, fmt.Errorf("unexpected error after recovery: %v", resAfter.Error)
	}

	// Verify backend isolation proof
	executed := backend.ExecutedQueries()
	leaked := false
	for _, q := range executed {
		u := strings.ToUpper(q)
		if strings.Contains(u, "DELETE FROM USERS") || strings.Contains(u, "DROP TABLE") || strings.Contains(u, "CREATE INDEX") {
			leaked = true
		}
	}
	if leaked {
		return nil, fmt.Errorf("BUG: blocked query reached upstream backend")
	}
	fmt.Fprintf(w, "    -> verified: 0 of 3 blocked queries ever reached upstream Postgres (%d safe queries forwarded)\n", len(executed))

	snap := p.Snapshot()
	report.WriteSummary(w, snap, opts.Color)

	if uiSrv != nil {
		fmt.Fprintf(w, "Live WebUI running at http://%s — press Ctrl+C to exit.\n", uiSrv.Addr())
		if opts.WaitCh != nil {
			<-opts.WaitCh
		}
	}
	return &snap, nil
}
