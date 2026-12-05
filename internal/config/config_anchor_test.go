package config

import (
	"os"
	"path/filepath"
	"testing"
)

// Public anchoring of sha-384 heads is off unless the config turns it on.
func TestAnchorPublicSHA384DefaultOff(t *testing.T) {
	for body, want := range map[string]bool{
		`{}`:                             false,
		`{"anchor_public_sha384":false}`: false,
		`{"anchor_public_sha384":true}`:  true,
	} {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.AnchorPolicy().PublicSHA384; got != want {
			t.Errorf("%s: PublicSHA384 = %v, want %v", body, got, want)
		}
	}
	if DefaultConfig().AnchorPolicy().PublicSHA384 {
		t.Error("default config anchors sha-384 heads publicly")
	}
}
