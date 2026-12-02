package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bigblue-r4/kiss-protocol/internal/epochsim"
)

func TestTransitionMode(t *testing.T) {
	dir := t.TempDir()
	s, err := epochsim.Build(dir, 6, 2)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, v any) string {
		b, _ := json.Marshal(v)
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	bundle := write("bundle.json", s.Bundle)
	final := write("final.json", s.FinalE3Head)
	earlier := write("earlier.json", s.EarlierE3Head)
	args := func(head string) []string {
		return []string{"--transition", bundle, "--prev-head", head,
			"--operator-pubkey", s.Op.Hex(), "--prev-pubkey", s.E3.Hex(), "--pubkey", s.E4.Hex()}
	}
	var out, errb bytes.Buffer
	if rc := run(args(final), &out, &errb); rc != 0 {
		t.Fatalf("honest transition: rc %d\n%s%s", rc, out.String(), errb.String())
	}
	out.Reset()
	// An earlier Epoch 3 head (the old log cut back) does not close the epoch.
	if rc := run(args(earlier), &out, &errb); rc != 1 || !strings.Contains(out.String(), "[epoch-boundary]") {
		t.Fatalf("earlier head: rc %d: %s", rc, out.String())
	}
	out.Reset()
	// A record re-signed by an unknown key.
	b := s.Bundle
	_ = b.Record.Sign(epochsim.NewSigner().Priv)
	forged := write("forged.json", b)
	a := args(final)
	a[1] = forged
	if rc := run(a, &out, &errb); rc != 1 || !strings.Contains(out.String(), "[transition-signature]") {
		t.Fatalf("forged record: rc %d: %s", rc, out.String())
	}
	if rc := run([]string{"--transition", bundle}, &out, &errb); rc != 2 {
		t.Fatalf("missing keys: rc %d", rc)
	}
}
