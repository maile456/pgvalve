package demo

import (
	"bytes"
	"strings"
	"testing"
)

func TestDemoEndToEnd(t *testing.T) {
	var buf bytes.Buffer
	snap, err := Run(Options{
		Color: false,
		Out:   &buf,
	})
	if err != nil {
		t.Fatalf("demo.Run failed: %v", err)
	}
	if snap.BlockedCount != 3 {
		t.Fatalf("expected 3 blocked queries in demo, got %d", snap.BlockedCount)
	}
	if len(snap.BurstAlerts) != 1 || snap.BurstAlerts[0].RuleID != "PV301" || snap.BurstAlerts[0].Count != 8 {
		t.Fatalf("expected 1 PV301 N+1 alert (count=8) in demo, got %+v", snap.BurstAlerts)
	}
	out := buf.String()
	for _, want := range []string{"PV101", "PV003", "PV001", "PV301", "0 of 3 blocked queries ever reached upstream Postgres"} {
		if !strings.Contains(out, want) {
			t.Fatalf("demo output missing %q:\n%s", want, out)
		}
	}
}
