package nplus1

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/maile456/pgvalve/internal/policy"
	"github.com/maile456/pgvalve/internal/rules"
	"github.com/maile456/pgvalve/internal/sqlparse"
)

// BurstAlert records a detected N+1 storm or redundant duplicate burst.
type BurstAlert struct {
	RuleID         string        `json:"rule_id"` // PV301 (N+1) or PV302 (redundant duplicate)
	FingerprintID  string        `json:"fingerprint_id"`
	Fingerprint    string        `json:"fingerprint"`
	Table          string        `json:"table,omitempty"`
	Count          int           `json:"count"`
	DistinctParams int           `json:"distinct_params"`
	WindowMS       int64         `json:"window_ms"`
	SampleParams   []string      `json:"sample_params,omitempty"`
	FirstSeen      time.Time     `json:"first_seen"`
	LastSeen       time.Time     `json:"last_seen"`
	TotalDuration  time.Duration `json:"total_duration_ns"`
	TotalMS        float64       `json:"total_ms"`
}

// FingerprintStats aggregates latency and execution metrics per canonical SQL shape.
type FingerprintStats struct {
	FingerprintID string  `json:"fingerprint_id"`
	Fingerprint   string  `json:"fingerprint"`
	Command       string  `json:"command"`
	Table         string  `json:"table,omitempty"`
	Count         int     `json:"count"`
	BlockedCount  int     `json:"blocked_count"`
	TotalMS       float64 `json:"total_ms"`
	P50MS         float64 `json:"p50_ms"`
	P95MS         float64 `json:"p95_ms"`
	MaxMS         float64 `json:"max_ms"`
	NPlusOneHits  int     `json:"n_plus_one_hits"`
	DuplicateHits int     `json:"duplicate_hits"`
}

type sample struct {
	at       time.Time
	paramKey string
	dur      time.Duration
}

type fpBucket struct {
	fpID          string
	fingerprint   string
	command       string
	table         string
	count         int
	blockedCount  int
	totalDur      time.Duration
	maxDur        time.Duration
	latencies     []float64 // bounded reservoir up to 1024 samples
	window        []sample
	nPlusOneHits  int
	duplicateHits int
	activeAlert   *BurstAlert
}

// Detector tracks query fingerprints over a sliding time window to detect
// real N+1 query storms (same SELECT shape, distinct bound/literal params),
// redundant duplicate queries (same shape, identical params), and latency profiles.
type Detector struct {
	mu        sync.Mutex
	threshold int
	window    time.Duration
	minDist   int
	buckets   map[string]*fpBucket
	alerts    []*BurstAlert
}

// NewDetector creates a Detector configured from policy.Config.
func NewDetector(cfg *policy.Config) *Detector {
	if cfg == nil {
		cfg = policy.DefaultConfig(policy.ModeGuard)
	}
	thresh := cfg.NPlusOneThreshold
	if thresh < 2 {
		thresh = 5
	}
	winMS := cfg.NPlusOneWindowMS
	if winMS < 10 {
		winMS = 500
	}
	dist := cfg.NPlusOneDistinct
	if dist < 1 {
		dist = 3
	}
	return &Detector{
		threshold: thresh,
		window:    time.Duration(winMS) * time.Millisecond,
		minDist:   dist,
		buckets:   make(map[string]*fpBucket),
	}
}

// Reset clears all accumulated stats and alerts.
func (d *Detector) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.buckets = make(map[string]*fpBucket)
	d.alerts = nil
}

// Record observes an executed (or blocked) statement, updates latency stats,
// and returns a runtime Finding if this execution triggered or escalated a burst alert.
// `newlyTriggered` is true only on the first trigger of a burst window (subsequent calls
// within the same window update the existing alert count without duplicating alerts).
func (d *Detector) Record(stmt sqlparse.Statement, boundParams []string, dur time.Duration, blocked bool, now time.Time) (*rules.Finding, bool) {
	if stmt.Fingerprint == "" {
		return nil, false
	}
	if now.IsZero() {
		now = time.Now()
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	b, ok := d.buckets[stmt.FingerprintID]
	if !ok {
		b = &fpBucket{
			fpID:        stmt.FingerprintID,
			fingerprint: stmt.Fingerprint,
			command:     stmt.Command,
			table:       stmt.TargetTable,
		}
		d.buckets[stmt.FingerprintID] = b
	}

	b.count++
	if blocked {
		b.blockedCount++
		return nil, false
	}

	ms := float64(dur.Microseconds()) / 1000.0
	b.totalDur += dur
	if dur > b.maxDur {
		b.maxDur = dur
	}
	if len(b.latencies) < 1024 {
		b.latencies = append(b.latencies, ms)
	}

	// Only run N+1 / duplicate burst detection on non-trivial SELECT queries with a FROM table
	if stmt.Command != "SELECT" || isTrivialPing(stmt) {
		return nil, false
	}

	// Determine parameter signature: prefer Extended Query bound params, fall back to SQL literals
	pVals := boundParams
	if len(pVals) == 0 {
		pVals = stmt.Literals
	}
	paramKey := strings.Join(pVals, "|")

	// Append to sliding window & prune expired entries
	cutoff := now.Add(-d.window)
	b.window = append(b.window, sample{at: now, paramKey: paramKey, dur: dur})
	trim := 0
	for trim < len(b.window) && b.window[trim].at.Before(cutoff) {
		trim++
	}
	if trim > 0 {
		b.window = b.window[trim:]
	}

	if len(b.window) < d.threshold {
		// Window fell below threshold; next burst will start a fresh alert
		if b.activeAlert != nil && now.Sub(b.activeAlert.LastSeen) > d.window {
			b.activeAlert = nil
		}
		return nil, false
	}

	// Compute distinct parameter signatures and total duration in window
	distinctMap := make(map[string]struct{}, len(b.window))
	var sampleParams []string
	var winDur time.Duration
	for _, s := range b.window {
		winDur += s.dur
		if _, seen := distinctMap[s.paramKey]; !seen {
			distinctMap[s.paramKey] = struct{}{}
			if s.paramKey != "" && len(sampleParams) < 5 {
				sampleParams = append(sampleParams, s.paramKey)
			}
		}
	}
	distinctCount := len(distinctMap)

	// Classify: N+1 storm (varying parameters/keys) vs Redundant duplicate (identical parameters)
	ruleID := "PV302"
	ruleName := "redundant-duplicate-query"
	msg := fmt.Sprintf("Redundant query repeated %dx in %dms with identical parameters", len(b.window), d.window.Milliseconds())
	safeFix := "Memoize or cache this query result within the request scope"
	if distinctCount >= d.minDist {
		ruleID = "PV301"
		ruleName = "n-plus-one-storm"
		msg = fmt.Sprintf("N+1 query storm: %dx identical SELECTs in %dms across %d distinct parameter sets", len(b.window), d.window.Milliseconds(), distinctCount)
		safeFix = "Batch with WHERE id = ANY($1) / IN (...) or eager-load via JOIN / DataLoader"
	}

	firstAt := b.window[0].at
	spanMS := now.Sub(firstAt).Milliseconds()
	if spanMS < 1 {
		spanMS = 1
	}

	newlyTriggered := false
	if b.activeAlert != nil && b.activeAlert.RuleID == ruleID && now.Sub(b.activeAlert.LastSeen) <= d.window {
		// Escalate existing active burst alert in place
		b.activeAlert.Count = max(b.activeAlert.Count+1, len(b.window))
		b.activeAlert.DistinctParams = max(b.activeAlert.DistinctParams, distinctCount)
		b.activeAlert.LastSeen = now
		b.activeAlert.WindowMS = now.Sub(b.activeAlert.FirstSeen).Milliseconds()
		if b.activeAlert.WindowMS < 1 {
			b.activeAlert.WindowMS = 1
		}
		b.activeAlert.TotalDuration += dur
		b.activeAlert.TotalMS = float64(b.activeAlert.TotalDuration.Microseconds()) / 1000.0
		if len(b.activeAlert.SampleParams) < 5 && paramKey != "" && !slices.Contains(b.activeAlert.SampleParams, paramKey) {
			b.activeAlert.SampleParams = append(b.activeAlert.SampleParams, paramKey)
		}
	} else {
		newlyTriggered = true
		if ruleID == "PV301" {
			b.nPlusOneHits++
		} else {
			b.duplicateHits++
		}
		alert := &BurstAlert{
			RuleID:         ruleID,
			FingerprintID:  b.fpID,
			Fingerprint:    b.fingerprint,
			Table:          b.table,
			Count:          len(b.window),
			DistinctParams: distinctCount,
			WindowMS:       spanMS,
			SampleParams:   sampleParams,
			FirstSeen:      firstAt,
			LastSeen:       now,
			TotalDuration:  winDur,
			TotalMS:        float64(winDur.Microseconds()) / 1000.0,
		}
		b.activeAlert = alert
		d.alerts = append(d.alerts, alert)
	}

	detail := fmt.Sprintf("shape: %s", b.fingerprint)
	if len(sampleParams) > 0 {
		detail += fmt.Sprintf(" | sample params: [%s]", strings.Join(sampleParams, ", "))
	}

	return &rules.Finding{
		RuleID:     ruleID,
		RuleName:   ruleName,
		Category:   "runtime",
		Action:     policy.ActionWarn,
		SQLState:   "01000",
		Message:    msg,
		Detail:     detail,
		SafeFix:    safeFix,
		Table:      b.table,
		SQLSnippet: b.fingerprint,
	}, newlyTriggered
}

// Alerts returns a snapshot of all detected N+1 and duplicate burst alerts.
func (d *Detector) Alerts() []BurstAlert {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]BurstAlert, len(d.alerts))
	for i, a := range d.alerts {
		cp := *a
		cp.SampleParams = append([]string(nil), a.SampleParams...)
		out[i] = cp
	}
	return out
}

// TopFingerprints returns query fingerprint stats sorted by total time descending.
func (d *Detector) TopFingerprints(limit int) []FingerprintStats {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]FingerprintStats, 0, len(d.buckets))
	for _, b := range d.buckets {
		p50, p95 := percentiles(b.latencies)
		out = append(out, FingerprintStats{
			FingerprintID: b.fpID,
			Fingerprint:   b.fingerprint,
			Command:       b.command,
			Table:         b.table,
			Count:         b.count,
			BlockedCount:  b.blockedCount,
			TotalMS:       float64(b.totalDur.Microseconds()) / 1000.0,
			P50MS:         p50,
			P95MS:         p95,
			MaxMS:         float64(b.maxDur.Microseconds()) / 1000.0,
			NPlusOneHits:  b.nPlusOneHits,
			DuplicateHits: b.duplicateHits,
		})
	}
	slices.SortFunc(out, func(a, b FingerprintStats) int {
		if a.Count != b.Count && a.TotalMS == b.TotalMS {
			if a.Count > b.Count {
				return -1
			}
			return 1
		}
		if a.TotalMS > b.TotalMS {
			return -1
		}
		if a.TotalMS < b.TotalMS {
			return 1
		}
		return strings.Compare(a.FingerprintID, b.FingerprintID)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func isTrivialPing(stmt sqlparse.Statement) bool {
	if stmt.TargetTable == "" {
		// e.g. SELECT 1, SELECT version(), SELECT current_database()
		return true
	}
	tbl := strings.ToLower(stmt.TargetTable)
	return strings.HasPrefix(tbl, "pg_") || strings.HasPrefix(tbl, "pg_catalog.") || strings.HasPrefix(tbl, "information_schema.")
}

func percentiles(vals []float64) (p50, p95 float64) {
	if len(vals) == 0 {
		return 0, 0
	}
	cp := make([]float64, len(vals))
	copy(cp, vals)
	slices.Sort(cp)
	p50 = cp[(len(cp)-1)*50/100]
	p95 = cp[(len(cp)-1)*95/100]
	return p50, p95
}
