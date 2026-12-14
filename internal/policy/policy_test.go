package policy

import (
	"testing"
)

func TestParseYAMLAndOverrides(t *testing.T) {
	cfg, err := ParseConfig([]byte(StarterYAML()))
	if err != nil {
		t.Fatalf("StarterYAML failed to parse: %v", err)
	}
	if cfg.Mode != ModeGuard || cfg.NPlusOneThreshold != 5 || cfg.SlowQueryMS != 200 {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}
	if !cfg.TableAllowed("tmp_imports") || !cfg.TableAllowed("public.tmp_stage") || cfg.TableAllowed("users") {
		t.Fatalf("unexpected TableAllowed behavior for allow_tables=%v", cfg.AllowTables)
	}
	if cfg.EffectiveAction("PV001", ActionWarn, ActionBlock, ActionBlock) != ActionBlock {
		t.Fatal("expected PV001 override to block")
	}
}

func TestParseJSONAndObserveDowngrade(t *testing.T) {
	raw := `{"mode":"observe","n_plus_one_threshold":4,"rules":{"PV001":"block"}}`
	cfg, err := ParseConfig([]byte(raw))
	if err != nil {
		t.Fatalf("JSON parse failed: %v", err)
	}
	// Observe mode MUST downgrade even explicit block overrides to warn
	if act := cfg.EffectiveAction("PV001", ActionBlock, ActionBlock, ActionBlock); act != ActionWarn {
		t.Fatalf("observe mode must downgrade block to warn, got %s", act)
	}
}

func TestInvalidConfigRejected(t *testing.T) {
	if _, err := ParseConfig([]byte("mode: bogus\n")); err == nil {
		t.Fatal("expected error for invalid mode")
	}
	if _, err := ParseConfig([]byte("rules:\n  PV001: explode\n")); err == nil {
		t.Fatal("expected error for invalid rule action")
	}
}
