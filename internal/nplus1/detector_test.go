package nplus1

import (
	"fmt"
	"testing"
	"time"

	"github.com/maile456/pgvalve/internal/policy"
	"github.com/maile456/pgvalve/internal/sqlparse"
)

func TestNPlusOneStormDistinctParams(t *testing.T) {
	cfg := policy.DefaultConfig(policy.ModeGuard)
	cfg.NPlusOneThreshold = 5
	cfg.NPlusOneDistinct = 3
	cfg.NPlusOneWindowMS = 500
	det := NewDetector(cfg)

	stmt := sqlparse.FirstStatement("SELECT id, sku FROM order_items WHERE order_id = $1")
	base := time.Now()
	triggeredCount := 0
	for i := 1; i <= 8; i++ {
		f, newly := det.Record(stmt, []string{fmt.Sprintf("%d", 100+i)}, 2*time.Millisecond, false, base.Add(time.Duration(i)*10*time.Millisecond))
		if newly && f != nil {
			triggeredCount++
			if f.RuleID != "PV301" {
				t.Fatalf("expected PV301 N+1 storm, got %s", f.RuleID)
			}
		}
	}
	if triggeredCount != 1 {
		t.Fatalf("expected exactly 1 coalesced N+1 burst alert, got %d", triggeredCount)
	}
	alerts := det.Alerts()
	if len(alerts) != 1 || alerts[0].Count != 8 || alerts[0].DistinctParams != 8 {
		t.Fatalf("unexpected N+1 alert summary: %+v", alerts)
	}
}

func TestRedundantDuplicateIdenticalParams(t *testing.T) {
	cfg := policy.DefaultConfig(policy.ModeGuard)
	cfg.NPlusOneThreshold = 4
	cfg.NPlusOneDistinct = 3
	det := NewDetector(cfg)

	stmt := sqlparse.FirstStatement("SELECT * FROM feature_flags WHERE org_id = $1")
	base := time.Now()
	for i := 0; i < 6; i++ {
		det.Record(stmt, []string{"org_99"}, time.Millisecond, false, base.Add(time.Duration(i)*5*time.Millisecond))
	}
	alerts := det.Alerts()
	if len(alerts) != 1 || alerts[0].RuleID != "PV302" {
		t.Fatalf("expected PV302 redundant duplicate alert, got %+v", alerts)
	}
}

func TestTrivialPingsIgnoredAndWindowExpiry(t *testing.T) {
	cfg := policy.DefaultConfig(policy.ModeGuard)
	cfg.NPlusOneThreshold = 3
	cfg.NPlusOneWindowMS = 100
	det := NewDetector(cfg)

	ping := sqlparse.FirstStatement("SELECT 1")
	base := time.Now()
	for i := 0; i < 10; i++ {
		if f, _ := det.Record(ping, nil, time.Millisecond, false, base.Add(time.Duration(i)*time.Millisecond)); f != nil {
			t.Fatalf("SELECT 1 ping must be ignored, got %+v", f)
		}
	}

	// Spaced out beyond sliding window -> must NOT trigger N+1
	stmt := sqlparse.FirstStatement("SELECT id FROM users WHERE id = $1")
	for i := 0; i < 6; i++ {
		if f, _ := det.Record(stmt, []string{fmt.Sprintf("%d", i)}, time.Millisecond, false, base.Add(time.Duration(i)*250*time.Millisecond)); f != nil {
			t.Fatalf("spaced-out queries outside window must not trigger N+1, got %+v", f)
		}
	}
}

func TestTopFingerprintsPercentiles(t *testing.T) {
	det := NewDetector(policy.DefaultConfig(policy.ModeGuard))
	s1 := sqlparse.FirstStatement("SELECT id FROM users WHERE id = 1")
	s2 := sqlparse.FirstStatement("SELECT id FROM users WHERE id = 2")
	now := time.Now()
	det.Record(s1, nil, 10*time.Millisecond, false, now)
	det.Record(s2, nil, 50*time.Millisecond, false, now.Add(time.Second))

	top := det.TopFingerprints(5)
	if len(top) != 1 || top[0].Count != 2 || top[0].MaxMS < 49 {
		t.Fatalf("unexpected TopFingerprints: %+v", top)
	}
}
