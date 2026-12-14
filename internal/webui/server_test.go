package webui

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/maile456/pgvalve/internal/pgwire"
	"github.com/maile456/pgvalve/internal/policy"
	"github.com/maile456/pgvalve/internal/proxy"
)

func TestWebUIEndpointsAndLiveSSE(t *testing.T) {
	backend, err := pgwire.StartMockServer(0)
	if err != nil {
		t.Fatalf("StartMockServer: %v", err)
	}
	defer backend.Close()

	p := proxy.New(proxy.Options{
		ListenAddr:   "127.0.0.1:0",
		UpstreamAddr: backend.Addr(),
		Config:       policy.DefaultConfig(policy.ModeGuard),
	})
	if err := p.Start(); err != nil {
		t.Fatalf("proxy Start: %v", err)
	}
	defer p.Close()

	srv := New(p)
	if err := srv.Start("127.0.0.1:0"); err != nil {
		t.Fatalf("webui Start: %v", err)
	}
	defer srv.Close()

	base := "http://" + srv.Addr()

	// 1. Index HTML served from go:embed
	resp, err := http.Get(base + "/")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET / failed: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// 2. Live SSE stream receives intercepted query
	sseResp, err := http.Get(base + "/api/events")
	if err != nil || sseResp.StatusCode != 200 {
		t.Fatalf("GET /api/events failed: resp=%v err=%v", sseResp, err)
	}
	defer sseResp.Body.Close()

	gotEvent := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "data: ") {
				gotEvent <- line
				return
			}
		}
	}()

	// Trigger a real PG wire query through proxy
	client, err := pgwire.DialClient(p.Addr(), "u", "db", "ui-test")
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer client.Close()
	if _, err := client.SimpleQuery("DELETE FROM users;"); err != nil {
		t.Fatalf("SimpleQuery: %v", err)
	}

	select {
	case line := <-gotEvent:
		if !strings.Contains(line, "PV003") {
			t.Fatalf("expected PV003 in SSE event, got %s", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SSE event")
	}

	// 3. POST /api/mode switches proxy mode live
	modeResp, err := http.Post(base+"/api/mode", "application/json", bytes.NewBufferString(`{"mode":"readonly"}`))
	if err != nil || modeResp.StatusCode != 200 {
		t.Fatalf("POST /api/mode failed: %v %v", modeResp, err)
	}
	modeResp.Body.Close()
	if p.Mode() != policy.ModeReadOnly {
		t.Fatalf("expected readonly mode, got %s", p.Mode())
	}

	// 4. GET /api/state reflects updated state, then POST /api/reset clears it
	stResp, err := http.Get(base + "/api/state")
	if err != nil {
		t.Fatalf("GET /api/state: %v", err)
	}
	var snap proxy.Snapshot
	if err := json.NewDecoder(stResp.Body).Decode(&snap); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	stResp.Body.Close()
	if snap.BlockedCount != 1 || snap.Mode != policy.ModeReadOnly {
		t.Fatalf("unexpected state snapshot: blocked=%d mode=%s", snap.BlockedCount, snap.Mode)
	}

	rstResp, err := http.Post(base+"/api/reset", "application/json", nil)
	if err != nil || rstResp.StatusCode != 200 {
		t.Fatalf("POST /api/reset failed: %v %v", rstResp, err)
	}
	rstResp.Body.Close()
	if p.Snapshot().TotalQueries != 0 {
		t.Fatalf("expected 0 queries after reset, got %d", p.Snapshot().TotalQueries)
	}
}
