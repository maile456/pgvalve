package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/maile456/pgvalve/internal/proxy"
	"github.com/maile456/pgvalve/internal/rules"
)

const (
	cReset  = "\033[0m"
	cBold   = "\033[1m"
	cDim    = "\033[2m"
	cRed    = "\033[31m"
	cGreen  = "\033[32m"
	cYellow = "\033[33m"
	cCyan   = "\033[36m"
	cMag    = "\033[35m"
)

// FormatEventLine renders a concise one-line log entry for live proxy streaming.
func FormatEventLine(ev proxy.QueryEvent, color bool) string {
	badge := "[ALLOW]"
	if ev.Action == "block" {
		badge = "[BLOCK]"
	} else if ev.Action == "warn" {
		badge = "[WARN] "
	}
	if color {
		switch ev.Action {
		case "block":
			badge = cBold + cRed + "[BLOCK]" + cReset
		case "warn":
			badge = cBold + cYellow + "[WARN] " + cReset
		default:
			badge = cGreen + "[ALLOW]" + cReset
		}
	}

	proto := "Q"
	if ev.Protocol == "extended" {
		proto = "E"
	}

	sql := compactSQL(ev.SQL, 96)
	var tags []string
	for _, f := range ev.Findings {
		t := f.RuleID
		if f.LockMode != "" {
			t += "/" + string(f.LockMode)
		}
		tags = append(tags, t)
	}
	extra := ""
	if len(tags) > 0 {
		extra = "  " + strings.Join(tags, ", ")
		if color {
			if ev.Action == "block" {
				extra = "  " + cRed + strings.Join(tags, ", ") + cReset
			} else {
				extra = "  " + cYellow + strings.Join(tags, ", ") + cReset
			}
		}
	}

	return fmt.Sprintf("%s %s %6.2fms  %s%s", badge, proto, ev.DurationMS, sql, extra)
}

// WriteSummary renders a crisp human-readable terminal audit report from a Snapshot.
func WriteSummary(w io.Writer, snap proxy.Snapshot, color bool) {
	bold := func(s string) string {
		if !color {
			return s
		}
		return cBold + s + cReset
	}
	dim := func(s string) string {
		if !color {
			return s
		}
		return cDim + s + cReset
	}
	red := func(s string) string {
		if !color {
			return s
		}
		return cBold + cRed + s + cReset
	}
	yel := func(s string) string {
		if !color {
			return s
		}
		return cBold + cYellow + s + cReset
	}
	grn := func(s string) string {
		if !color {
			return s
		}
		return cBold + cGreen + s + cReset
	}
	cyn := func(s string) string {
		if !color {
			return s
		}
		return cCyan + s + cReset
	}

	fmt.Fprintln(w)
	fmt.Fprintln(w, bold("======================================================================"))
	fmt.Fprintf(w, "%s  mode=%s  listen=%s -> upstream=%s\n", bold("pgvalve audit summary"), cyn(string(snap.Mode)), snap.ListenAddr, snap.UpstreamAddr)
	fmt.Fprintln(w, bold("======================================================================"))

	statusLine := fmt.Sprintf("  Queries: %d  |  Blocked: %s  |  Warned: %s  |  N+1/Dup Bursts: %d",
		snap.TotalQueries,
		red(fmt.Sprintf("%d", snap.BlockedCount)),
		yel(fmt.Sprintf("%d", snap.WarnedCount)),
		len(snap.BurstAlerts),
	)
	if snap.BlockedCount == 0 && snap.WarnedCount == 0 && len(snap.BurstAlerts) == 0 {
		statusLine = fmt.Sprintf("  Queries: %d  |  %s", snap.TotalQueries, grn("0 findings — all clear"))
	}
	fmt.Fprintln(w, statusLine)

	// 1. Blocked & Warned SQL Findings (deduplicated by event)
	var blockedEvs, warnedEvs []proxy.QueryEvent
	for _, ev := range snap.RecentEvents {
		if ev.Action == "block" {
			blockedEvs = append(blockedEvs, ev)
		} else if ev.Action == "warn" {
			// Skip repetitive per-query PV301/PV302 rows because BurstAlerts section shows the clean aggregated cluster
			hasNonBurst := false
			for _, f := range ev.Findings {
				if f.RuleID != "PV301" && f.RuleID != "PV302" {
					hasNonBurst = true
					break
				}
			}
			if hasNonBurst {
				warnedEvs = append(warnedEvs, ev)
			}
		}
	}

	if len(blockedEvs) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, red(fmt.Sprintf("BLOCKED QUERIES (%d) — stopped at PostgreSQL wire layer:", len(blockedEvs))))
		for _, ev := range blockedEvs {
			for _, f := range ev.Findings {
				if f.Action != "block" {
					continue
				}
				lockTag := ""
				if f.LockMode != "" {
					lockTag = fmt.Sprintf(" [%s]", f.LockMode)
				}
				fmt.Fprintf(w, "  %s %s%s (SQLSTATE %s)\n", red("✗ "+f.RuleID), bold(f.Message), lockTag, f.SQLState)
				fmt.Fprintf(w, "    SQL: %s\n", dim(compactSQL(ev.SQL, 120)))
				if f.SafeFix != "" {
					fmt.Fprintf(w, "    Fix: %s\n", cyn(f.SafeFix))
				}
			}
		}
	}

	if len(snap.BurstAlerts) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, yel(fmt.Sprintf("N+1 & DUPLICATE QUERY BURSTS (%d):", len(snap.BurstAlerts))))
		for _, a := range snap.BurstAlerts {
			label := "N+1 STORM"
			if a.RuleID == "PV302" {
				label = "REDUNDANT DUP"
			}
			fmt.Fprintf(w, "  %s [%s] %dx in %dms (%d distinct param sets, %.1fms total)\n",
				yel("! "+a.RuleID), label, a.Count, a.WindowMS, a.DistinctParams, a.TotalMS)
			fmt.Fprintf(w, "    Shape:  %s\n", dim(compactSQL(a.Fingerprint, 120)))
			if len(a.SampleParams) > 0 {
				fmt.Fprintf(w, "    Params: [%s]\n", strings.Join(a.SampleParams, ", "))
			}
		}
	}

	if len(warnedEvs) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, yel(fmt.Sprintf("DDL LOCK & HYGIENE WARNINGS (%d):", len(warnedEvs))))
		for _, ev := range warnedEvs {
			for _, f := range ev.Findings {
				if f.RuleID == "PV301" || f.RuleID == "PV302" || f.Action == "block" {
					continue
				}
				lockTag := ""
				if f.LockMode != "" {
					lockTag = fmt.Sprintf(" [%s]", f.LockMode)
				}
				fmt.Fprintf(w, "  %s %s%s\n", yel("! "+f.RuleID), f.Message, lockTag)
				fmt.Fprintf(w, "    SQL: %s\n", dim(compactSQL(ev.SQL, 120)))
				if f.SafeFix != "" {
					fmt.Fprintf(w, "    Fix: %s\n", cyn(f.SafeFix))
				}
			}
		}
	}

	if len(snap.TopQueries) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, bold("TOP QUERY FINGERPRINTS:"))
		fmt.Fprintf(w, "  %-5s %-7s %-8s %-8s %-8s  %s\n", "COUNT", "BLOCKED", "TOTALms", "P50ms", "P95ms", "FINGERPRINT")
		limit := len(snap.TopQueries)
		if limit > 8 {
			limit = 8
		}
		for _, q := range snap.TopQueries[:limit] {
			fmt.Fprintf(w, "  %-5d %-7d %-8.2f %-8.2f %-8.2f  %s\n",
				q.Count, q.BlockedCount, q.TotalMS, q.P50MS, q.P95MS, compactSQL(q.Fingerprint, 72))
		}
	}
	fmt.Fprintln(w)
}

// WriteJSON serializes a Snapshot as pretty-printed JSON.
func WriteJSON(w io.Writer, snap proxy.Snapshot) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(snap)
}

// WriteSARIF writes a valid SARIF 2.1.0 report suitable for GitHub Code Scanning / CI upload.
func WriteSARIF(w io.Writer, snap proxy.Snapshot, artifactURI string) error {
	if artifactURI == "" {
		artifactURI = "postgres-session"
	}

	type sarifMsg struct {
		Text string `json:"text"`
	}
	type sarifRule struct {
		ID               string   `json:"id"`
		Name             string   `json:"name"`
		ShortDescription sarifMsg `json:"shortDescription"`
		Help             sarifMsg `json:"help"`
	}
	type sarifArtifactLoc struct {
		URI string `json:"uri"`
	}
	type sarifPhysicalLoc struct {
		ArtifactLocation sarifArtifactLoc `json:"artifactLocation"`
	}
	type sarifLoc struct {
		PhysicalLocation sarifPhysicalLoc `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID    string     `json:"ruleId"`
		Level     string     `json:"level"`
		Message   sarifMsg   `json:"message"`
		Locations []sarifLoc `json:"locations"`
	}

	catalog := rules.Catalog()
	sRules := make([]sarifRule, 0, len(catalog))
	for _, spec := range catalog {
		sRules = append(sRules, sarifRule{
			ID:               spec.ID,
			Name:             spec.Name,
			ShortDescription: sarifMsg{Text: spec.Summary},
			Help:             sarifMsg{Text: spec.SafeFix},
		})
	}

	var results []sarifResult
	for _, ev := range snap.RecentEvents {
		for _, f := range ev.Findings {
			if f.RuleID == "PV301" || f.RuleID == "PV302" {
				continue // emit aggregated burst alerts below
			}
			lvl := "warning"
			if f.Action == "block" {
				lvl = "error"
			}
			txt := fmt.Sprintf("%s | SQL: %s", f.Message, compactSQL(ev.SQL, 160))
			if f.SafeFix != "" {
				txt += " | Fix: " + f.SafeFix
			}
			results = append(results, sarifResult{
				RuleID:  f.RuleID,
				Level:   lvl,
				Message: sarifMsg{Text: txt},
				Locations: []sarifLoc{{
					PhysicalLocation: sarifPhysicalLoc{
						ArtifactLocation: sarifArtifactLoc{URI: artifactURI},
					},
				}},
			})
		}
	}
	for _, a := range snap.BurstAlerts {
		results = append(results, sarifResult{
			RuleID: a.RuleID,
			Level:  "warning",
			Message: sarifMsg{Text: fmt.Sprintf("%dx repeated query in %dms (%d distinct params): %s",
				a.Count, a.WindowMS, a.DistinctParams, a.Fingerprint)},
			Locations: []sarifLoc{{
				PhysicalLocation: sarifPhysicalLoc{
					ArtifactLocation: sarifArtifactLoc{URI: artifactURI},
				},
			}},
		})
	}
	if results == nil {
		results = []sarifResult{}
	}

	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "pgvalve",
						"informationUri": "https://github.com/maile456/pgvalve",
						"version":        "0.1.0",
						"rules":          sRules,
					},
				},
				"results": results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

// WriteCheckFindings renders offline `pgvalve check <file.sql>` results.
func WriteCheckFindings(w io.Writer, source string, totalStmts int, findings []rules.Finding, color bool) {
	red := func(s string) string {
		if !color {
			return s
		}
		return cBold + cRed + s + cReset
	}
	yel := func(s string) string {
		if !color {
			return s
		}
		return cBold + cYellow + s + cReset
	}
	grn := func(s string) string {
		if !color {
			return s
		}
		return cBold + cGreen + s + cReset
	}
	cyn := func(s string) string {
		if !color {
			return s
		}
		return cCyan + s + cReset
	}
	dim := func(s string) string {
		if !color {
			return s
		}
		return cDim + s + cReset
	}

	blocks, warns := 0, 0
	for _, f := range findings {
		if f.Action == "block" {
			blocks++
		} else {
			warns++
		}
	}

	fmt.Fprintf(w, "pgvalve check: %s (%d statements)\n", source, totalStmts)
	if len(findings) == 0 {
		fmt.Fprintf(w, "  %s\n", grn("✓ 0 findings — migration looks safe"))
		return
	}
	for _, f := range findings {
		lockTag := ""
		if f.LockMode != "" {
			lockTag = fmt.Sprintf(" [%s]", f.LockMode)
		}
		if f.Action == "block" {
			fmt.Fprintf(w, "  %s %s%s\n", red("✗ BLOCK "+f.RuleID), f.Message, lockTag)
		} else {
			fmt.Fprintf(w, "  %s %s%s\n", yel("! WARN  "+f.RuleID), f.Message, lockTag)
		}
		if f.SQLSnippet != "" {
			fmt.Fprintf(w, "    SQL: %s\n", dim(compactSQL(f.SQLSnippet, 120)))
		}
		if f.SafeFix != "" {
			fmt.Fprintf(w, "    Fix: %s\n", cyn(f.SafeFix))
		}
	}
	fmt.Fprintf(w, "\nSummary: %d blocked, %d warnings\n", blocks, warns)
}

func compactSQL(s string, maxLen int) string {
	s = strings.Join(strings.Fields(s), " ")
	if maxLen > 3 && len(s) > maxLen {
		return s[:maxLen-3] + "..."
	}
	return s
}
