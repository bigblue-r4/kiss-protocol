package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bigblue-r4/kiss-protocol/internal/accept"
	"github.com/bigblue-r4/kiss-protocol/internal/config"
	"github.com/bigblue-r4/kiss-protocol/internal/epochsim"
	"github.com/bigblue-r4/kiss-protocol/internal/store"
	"github.com/bigblue-r4/kiss-protocol/pkg/logepoch"
)

func TestConfigParams(t *testing.T) {
	for _, c := range []struct {
		epoch uint64
		alg   string
		ok    bool
	}{{0, "", true}, {4, "sha-256", true}, {3, "blake3", true}, {4, "", false}, {0, "sha-256", false}, {4, "blake3", false}, {3, "sha-256", false}} {
		p, err := configParams(&config.Config{LogEpoch: c.epoch, LogHashAlg: c.alg})
		if (err == nil) != c.ok {
			t.Errorf("log_epoch %d log_hash_alg %q: %v, %v", c.epoch, c.alg, p, err)
		}
	}
}

func TestInitTransition(t *testing.T) {
	dir := t.TempDir()
	s, err := epochsim.Build(dir, 4, 0)
	if err != nil {
		t.Fatal(err)
	}
	hb, _ := json.Marshal(s.FinalE3Head)
	headFile := filepath.Join(dir, "final.json")
	_ = os.WriteFile(headFile, hb, 0o644)

	d, err := initTransition(epochsim.Epoch4, initEpochFlags{prevHead: headFile, prevKeys: s.E3.Pins()})
	if err != nil || d == nil || d.FromSize != 4 || d.FromAlg != "blake3" || d.ToEpoch != 4 || d.ToAlg != "sha-256" {
		t.Fatalf("transition data: %+v, %v", d, err)
	}
	for name, f := range map[string]initEpochFlags{
		"no previous head":      {},
		"wrong previous key":    {prevHead: headFile, prevKeys: s.E4.Pins()},
		"both head and no-prev": {prevHead: headFile, prevKeys: s.E3.Pins(), noPrev: true},
	} {
		if _, err := initTransition(epochsim.Epoch4, f); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if d, err := initTransition(epochsim.Epoch4, initEpochFlags{noPrev: true}); err != nil || d != nil {
		t.Fatalf("--no-prev-epoch: %v, %v", d, err)
	}
	if _, err := initTransition(store.Legacy, initEpochFlags{prevHead: headFile}); err == nil {
		t.Fatal("--prev-head accepted for a legacy log")
	}
	if _, err := parseInitFlags([]string{"--prev-head", headFile, "--prev-pubkey", s.E3.Hex()}); err != nil {
		t.Fatal(err)
	}
	if _, err := parseInitFlags([]string{"stray"}); err == nil {
		t.Fatal("stray argument accepted")
	}
}

// prepare (as on the witness host), sign (as on the operator's machine),
// verify (anywhere): the commands Chris runs, end to end on a real log.
func TestEpochPrepareSignVerify(t *testing.T) {
	dir := t.TempDir()
	s, err := epochsim.Build(dir, 5, 3)
	if err != nil {
		t.Fatal(err)
	}
	hb, _ := json.Marshal(s.FinalE3Head)
	headFile := filepath.Join(dir, "final.json")
	_ = os.WriteFile(headFile, hb, 0o644)

	b, err := prepareBundle(s.E4Dir, s.Key, epochsim.Epoch4, s.E4.Pins(), headFile, s.E3.Pins(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, "bundle.json")
	_ = os.WriteFile(bundle, b, 0o644)

	// The operator key, in the file format `witness accept keygen` writes.
	keyFile := filepath.Join(dir, "operator.key")
	pub, err := accept.Keygen(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	verifyArgs := []string{"--bundle", bundle, "--prev-head", headFile,
		"--operator-pubkey", hex.EncodeToString(pub), "--prev-pubkey", s.E3.Hex(), "--pubkey", s.E4.Hex()}
	if rc := epochVerify(verifyArgs, &out, &errb); rc != 1 {
		t.Fatalf("unsigned bundle verified: rc %d %s", rc, out.String())
	}
	out.Reset()
	if rc := epochSign([]string{"--key", keyFile, bundle}, &out, &errb); rc != 0 {
		t.Fatalf("sign: rc %d %s", rc, errb.String())
	}
	if !strings.Contains(out.String(), "from epoch 3 (blake3, 5 records") {
		t.Fatalf("sign did not show what it signs: %s", out.String())
	}
	out.Reset()
	if rc := epochVerify(verifyArgs, &out, &errb); rc != 0 {
		t.Fatalf("verify: rc %d %s %s", rc, out.String(), errb.String())
	}

	// prepare refuses a legacy log and a head that is not the one record 1 names.
	if _, err := prepareBundle(s.E3Dir, s.Key, store.Legacy, nil, headFile, s.E3.Pins(), time.Now()); err == nil {
		t.Fatal("prepared a transition on a legacy log")
	}
	eb, _ := json.Marshal(s.EarlierE3Head)
	earlier := filepath.Join(dir, "earlier.json")
	_ = os.WriteFile(earlier, eb, 0o644)
	if _, err := prepareBundle(s.E4Dir, s.Key, epochsim.Epoch4, s.E4.Pins(), earlier, s.E3.Pins(), time.Now()); err == nil {
		t.Fatal("prepared against a head record 1 does not name")
	}
	x, _ := logepoch.ParseBundle(b)
	if x.Record.To.SignerKey != s.E4.Hex() {
		t.Fatal("bundle does not name the epoch 4 key")
	}
}
