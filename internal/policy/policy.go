package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Mode represents a top-level enforcement preset.
type Mode string

const (
	ModeObserve  Mode = "observe"  // Never block; record and report all findings
	ModeGuard    Mode = "guard"    // Default: block destructive DML/DDL & high-impact table locks; warn on others
	ModeStrict   Mode = "strict"   // Block all destructive + lock-hazard DDL (including missing lock_timeout)
	ModeReadOnly Mode = "readonly" // Block ALL writes, DML, and DDL (ideal for AI agents)
)

// Action defines what pgvalve does when a rule triggers.
type Action string

const (
	ActionOff   Action = "off"
	ActionWarn  Action = "warn"
	ActionBlock Action = "block"
)

// Config holds full runtime policy configuration for pgvalve.
type Config struct {
	Mode              Mode              `json:"mode"`
	NPlusOneThreshold int               `json:"n_plus_one_threshold"`
	NPlusOneWindowMS  int               `json:"n_plus_one_window_ms"`
	NPlusOneDistinct  int               `json:"n_plus_one_distinct"`
	SlowQueryMS       int               `json:"slow_query_ms"`
	AllowTables       []string          `json:"allow_tables"` // glob patterns exempt from destructive/DDL rules (e.g. tmp_*)
	Rules             map[string]Action `json:"rules"`        // per-rule overrides by ID (e.g. "PV109": "block")
}

// DefaultConfig returns a balanced Config initialized for the requested Mode.
func DefaultConfig(mode Mode) *Config {
	if !ValidMode(mode) {
		mode = ModeGuard
	}
	return &Config{
		Mode:              mode,
		NPlusOneThreshold: 5,
		NPlusOneWindowMS:  500,
		NPlusOneDistinct:  3,
		SlowQueryMS:       200,
		AllowTables:       []string{},
		Rules:             make(map[string]Action),
	}
}

// ValidMode checks whether a Mode string is recognized.
func ValidMode(m Mode) bool {
	switch m {
	case ModeObserve, ModeGuard, ModeStrict, ModeReadOnly:
		return true
	default:
		return false
	}
}

// ParseMode normalizes and validates a mode string.
func ParseMode(s string) (Mode, error) {
	m := Mode(strings.ToLower(strings.TrimSpace(s)))
	if !ValidMode(m) {
		return "", fmt.Errorf("invalid mode %q (expected: observe, guard, strict, readonly)", s)
	}
	return m, nil
}

// TableAllowed reports whether a target table matches any configured allowlist pattern.
func (c *Config) TableAllowed(table string) bool {
	if table == "" || len(c.AllowTables) == 0 {
		return false
	}
	t := strings.ToLower(table)
	// Also check unqualified table name if schema-qualified (e.g. public.tmp_foo -> tmp_foo)
	short := t
	if dot := strings.LastIndexByte(t, '.'); dot >= 0 {
		short = t[dot+1:]
	}
	for _, pat := range c.AllowTables {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p == "" {
			continue
		}
		if matched, _ := filepath.Match(p, t); matched {
			return true
		}
		if matched, _ := filepath.Match(p, short); matched {
			return true
		}
	}
	return false
}

// EffectiveAction resolves the action for a given rule ID considering:
// 1) Observe mode always downgrades blocks to warnings
// 2) Explicit per-rule overrides in Config.Rules
// 3) Mode defaults provided by the rule definition
func (c *Config) EffectiveAction(ruleID string, defaultGuard, defaultStrict, defaultReadOnly Action) Action {
	var act Action
	switch c.Mode {
	case ModeObserve:
		act = defaultGuard
		if act == ActionBlock {
			act = ActionWarn
		}
	case ModeGuard:
		act = defaultGuard
	case ModeStrict:
		act = defaultStrict
	case ModeReadOnly:
		act = defaultReadOnly
	default:
		act = defaultGuard
	}

	if override, ok := c.Rules[strings.ToUpper(ruleID)]; ok {
		act = override
	} else if override, ok := c.Rules[ruleID]; ok {
		act = override
	}

	if c.Mode == ModeObserve && act == ActionBlock {
		return ActionWarn
	}
	return act
}

// LoadFile loads a policy file in either JSON or minimal YAML subset (zero external dependencies).
func LoadFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseConfig(data)
}

// ParseConfig parses JSON or clean YAML policy text without third-party dependencies.
func ParseConfig(data []byte) (*Config, error) {
	trimmed := strings.TrimSpace(string(data))
	cfg := DefaultConfig(ModeGuard)
	if trimmed == "" {
		return cfg, nil
	}

	// JSON support
	if strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("invalid JSON config: %w", err)
		}
		if !ValidMode(cfg.Mode) {
			return nil, fmt.Errorf("invalid mode %q in config", cfg.Mode)
		}
		if cfg.Rules == nil {
			cfg.Rules = make(map[string]Action)
		}
		return cfg, nil
	}

	// Zero-dependency YAML subset parser for pgvalve.yaml:
	// supports top-level scalars, allow_tables list, and rules map.
	section := ""
	lines := strings.Split(trimmed, "\n")
	for lineNo, rawLine := range lines {
		line := stripYAMLComment(rawLine)
		if strings.TrimSpace(line) == "" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		content := strings.TrimSpace(line)

		if indent == 0 {
			section = ""
			k, v, ok := splitYAMLKV(content)
			if !ok {
				return nil, fmt.Errorf("config line %d: invalid syntax %q", lineNo+1, content)
			}
			switch k {
			case "mode":
				m, err := ParseMode(unquoteYAML(v))
				if err != nil {
					return nil, fmt.Errorf("config line %d: %w", lineNo+1, err)
				}
				cfg.Mode = m
			case "n_plus_one_threshold":
				n, err := strconv.Atoi(unquoteYAML(v))
				if err != nil || n < 2 {
					return nil, fmt.Errorf("config line %d: n_plus_one_threshold must be >= 2", lineNo+1)
				}
				cfg.NPlusOneThreshold = n
			case "n_plus_one_window_ms":
				n, err := strconv.Atoi(unquoteYAML(v))
				if err != nil || n < 10 {
					return nil, fmt.Errorf("config line %d: n_plus_one_window_ms must be >= 10", lineNo+1)
				}
				cfg.NPlusOneWindowMS = n
			case "n_plus_one_distinct":
				n, err := strconv.Atoi(unquoteYAML(v))
				if err != nil || n < 1 {
					return nil, fmt.Errorf("config line %d: n_plus_one_distinct must be >= 1", lineNo+1)
				}
				cfg.NPlusOneDistinct = n
			case "slow_query_ms":
				n, err := strconv.Atoi(unquoteYAML(v))
				if err != nil || n < 1 {
					return nil, fmt.Errorf("config line %d: slow_query_ms must be >= 1", lineNo+1)
				}
				cfg.SlowQueryMS = n
			case "allow_tables":
				if v != "" && strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
					inner := strings.TrimSpace(v[1 : len(v)-1])
					if inner != "" {
						for _, item := range strings.Split(inner, ",") {
							cfg.AllowTables = append(cfg.AllowTables, unquoteYAML(item))
						}
					}
				} else {
					section = "allow_tables"
				}
			case "rules":
				section = "rules"
			default:
				return nil, fmt.Errorf("config line %d: unknown key %q", lineNo+1, k)
			}
			continue
		}

		// Nested section entries
		switch section {
		case "allow_tables":
			if !strings.HasPrefix(content, "-") {
				return nil, fmt.Errorf("config line %d: expected list item under allow_tables", lineNo+1)
			}
			val := unquoteYAML(strings.TrimSpace(strings.TrimPrefix(content, "-")))
			if val != "" {
				cfg.AllowTables = append(cfg.AllowTables, val)
			}
		case "rules":
			k, v, ok := splitYAMLKV(content)
			if !ok {
				return nil, fmt.Errorf("config line %d: expected rule: action under rules", lineNo+1)
			}
			act := Action(strings.ToLower(unquoteYAML(v)))
			if act != ActionOff && act != ActionWarn && act != ActionBlock {
				return nil, fmt.Errorf("config line %d: invalid action %q (expected off, warn, block)", lineNo+1, act)
			}
			cfg.Rules[strings.ToUpper(k)] = act
		default:
			return nil, fmt.Errorf("config line %d: unexpected indented line %q", lineNo+1, content)
		}
	}

	return cfg, nil
}

func stripYAMLComment(line string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			inDouble = !inDouble
		} else if c == '#' && !inSingle && !inDouble {
			return line[:i]
		}
	}
	return line
}

func splitYAMLKV(s string) (string, string, bool) {
	idx := strings.IndexByte(s, ':')
	if idx <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(s[:idx]), strings.TrimSpace(s[idx+1:]), true
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// StarterYAML returns a clean, annotated default pgvalve.yaml template.
func StarterYAML() string {
	return `# pgvalve configuration — PostgreSQL Wire-Protocol Safety Valve
# Modes:
#   observe  - never block; audit, profile, and warn on all findings
#   guard    - default; block destructive DML/DDL & unsafe table locks, warn on N+1/hygiene
#   strict   - block all destructive queries & DDL lock hazards (incl. missing lock_timeout)
#   readonly - block ALL writes, DML, and DDL (ideal for AI coding agents)
mode: guard

# Runtime N+1 & latency profiling thresholds
n_plus_one_threshold: 5
n_plus_one_window_ms: 500
n_plus_one_distinct: 3
slow_query_ms: 200

# Tables exempt from destructive & DDL rules (supports glob patterns)
allow_tables:
  - tmp_*
  - _prisma_migrations

# Override individual rules: off | warn | block
rules:
  PV001: block  # DROP TABLE / DATABASE / SCHEMA
  PV002: block  # TRUNCATE TABLE
  PV003: block  # DELETE without WHERE (or tautology WHERE 1=1)
  PV004: block  # UPDATE without WHERE (or tautology WHERE 1=1)
  PV101: block  # CREATE INDEX without CONCURRENTLY (SHARE lock blocks writes)
  PV102: block  # DROP INDEX without CONCURRENTLY (ACCESS EXCLUSIVE lock)
  PV103: warn   # ADD CONSTRAINT CHECK / FOREIGN KEY without NOT VALID
  PV109: warn   # DDL without session/tx lock_timeout
  PV201: warn   # Unbounded SELECT * without WHERE or LIMIT
`
}
