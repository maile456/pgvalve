package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/maile456/pgvalve/internal/nplus1"
	"github.com/maile456/pgvalve/internal/policy"
	"github.com/maile456/pgvalve/internal/proxy"
	"github.com/maile456/pgvalve/internal/rules"
)

func TestWriteSARIFAndJSON(t *testing.T) {
	snap := proxy.Snapshot{
		Mode:         policy.ModeGuard,
		ListenAddr:   "127.0.0.1:5433",
		UpstreamAddr: "127.0.0.1:5432",
		TotalQueries: 10,
		BlockedCount: 1,
		WarnedCount:  1,
		RecentEvents: []proxy.QueryEvent{
			{
				ID:       1,
				Protocol: "simple",
				SQL:      "DELETE FROM users;",
				Action:   "block",
				Findings: []rules.Finding{
					{
						RuleID:   "PV003",
						RuleName: "delete-no-where",
						Action:   policy.ActionBlock,
						SQLState: "42501",
						Message:  "DELETE without WHERE",
						SafeFix:  "Add WHERE",
					},
				},
			},
		},
		BurstAlerts: []nplus1.BurstAlert{
			{
				RuleID:         "PV301",
				Fingerprint:    "SELECT * FROM items WHERE order_id = ?",
				Count:          8,
				DistinctParams: 8,
				WindowMS:       15,
			},
		},
	}

	var sarifBuf bytes.Buffer
	if err := WriteSARIF(&sarifBuf, snap, "ci-suite"); err != nil {
		t.Fatalf("WriteSARIF: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(sarifBuf.Bytes(), &parsed); err != nil {
		t.Fatalf("SARIF invalid JSON: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", parsed["version"])
	}
	if !strings.Contains(sarifBuf.String(), "PV003") || !strings.Contains(sarifBuf.String(), "PV301") {
		t.Fatalf("SARIF missing expected rule IDs: %s", sarifBuf.String())
	}

	var jsonBuf bytes.Buffer
	if err := WriteJSON(&jsonBuf, snap); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	if !strings.Contains(jsonBuf.String(), `"blocked_count": 1`) {
		t.Fatalf("JSON report missing blocked_count: %s", jsonBuf.String())
	}

	var textBuf bytes.Buffer
	WriteSummary(&textBuf, snap, false)
	if !strings.Contains(textBuf.String(), "BLOCKED QUERIES (1)") || !strings.Contains(textBuf.String(), "PV301") {
		t.Fatalf("Summary text missing sections:\n%s", textBuf.String())
	}
}
