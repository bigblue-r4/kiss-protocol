package logepoch

import (
	"encoding/json"
	"os"
	"testing"
)

// The operator's transition-record template (docs/ops) names the same epochs
// and record type as the code: Epoch 5 (the live BLAKE3 log) to
// FirstSHA256Epoch.
func TestTransitionTemplateMatchesCode(t *testing.T) {
	b, err := os.ReadFile("../../docs/ops/epoch6-transition.template.json")
	if err != nil {
		t.Fatal(err)
	}
	var tpl struct {
		Type string `json:"type"`
		From struct {
			Epoch uint64 `json:"epoch"`
			Alg   string `json:"alg"`
		} `json:"from"`
		To struct {
			Epoch uint64 `json:"epoch"`
		} `json:"to"`
	}
	if err := json.Unmarshal(b, &tpl); err != nil {
		t.Fatal(err)
	}
	if tpl.Type != TransitionType || tpl.From.Epoch != FirstSHA256Epoch-1 || tpl.From.Alg != AlgBLAKE3 || tpl.To.Epoch != FirstSHA256Epoch {
		t.Fatalf("template %+v does not match the code (type %s, %d → %d)", tpl, TransitionType, FirstSHA256Epoch-1, FirstSHA256Epoch)
	}
	c, err := os.ReadFile("../../docs/ops/witness-epoch6.config.snippet.json")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		LogEpoch   uint64 `json:"log_epoch"`
		LogHashAlg string `json:"log_hash_alg"`
	}
	if err := json.Unmarshal(c, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.LogEpoch != FirstSHA256Epoch || CheckEpochAlg(cfg.LogEpoch, cfg.LogHashAlg) != nil {
		t.Fatalf("config snippet %+v does not open a valid first SHA-2 epoch", cfg)
	}
}
