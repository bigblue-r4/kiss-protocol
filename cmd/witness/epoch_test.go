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
	"github.com/bigblue-r4/kiss-protocol/internal/signer"
	"github.com/bigblue-r4/kiss-protocol/internal/store"
	"github.com/bigblue-r4/kiss-protocol/pkg/logepoch"
)

// e5 is the live log's epoch (the last BLAKE3 one) and e6 the first SHA-2
// epoch (decision 2026-12-04: live + 1).
const (
	e5 = logepoch.FirstSHA256Epoch - 1
	e6 = logepoch.FirstSHA256Epoch
)

func TestConfigParams(t *testing.T) {
	for _, c := range []struct {
		epoch uint64
		alg   string
		ok    bool
	}{{0, "", true}, {e6, "sha-256", true}, {e6, "sha-384", true}, {e5, "blake3", true}, {e6, "", false}, {0, "sha-256", false},
		{e6, "blake3", false}, {e5, "sha-256", false}, {e5, "sha-384", false}, {e6, "sha-512", false}, {e6, "sha384", false}} {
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

	d, err := initTransition(epochsim.Epoch6, initEpochFlags{prevHead: headFile, prevKeys: s.E3.Pins()})
	if err != nil || d == nil || d.FromSize != 4 || d.FromAlg != "blake3" || d.ToEpoch != logepoch.FirstSHA256Epoch || d.ToAlg != "sha-256" {
		t.Fatalf("transition data: %+v, %v", d, err)
	}
	for name, f := range map[string]initEpochFlags{
		"no previous head":      {},
		"wrong previous key":    {prevHead: headFile, prevKeys: s.E4.Pins()},
		"both head and no-prev": {prevHead: headFile, prevKeys: s.E3.Pins(), noPrev: true},
	} {
		if _, err := initTransition(epochsim.Epoch6, f); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if d, err := initTransition(epochsim.Epoch6, initEpochFlags{noPrev: true}); err != nil || d != nil {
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

// prepare (as on the witness host), keygen and sign (as on the operator's
// machine), verify (anywhere): the commands Chris runs, end to end on a real
// log, on both hash profiles.
func TestEpochPrepareSignVerify(t *testing.T) {
	for _, alg := range epochsim.Profiles {
		t.Run(alg, func(t *testing.T) { testEpochPrepareSignVerify(t, alg) })
	}
}

func testEpochPrepareSignVerify(t *testing.T, alg string) {
	dir := t.TempDir()
	s, err := epochsim.BuildProfile(dir, alg, 5, 3)
	if err != nil {
		t.Fatal(err)
	}
	hb, _ := json.Marshal(s.FinalE3Head)
	headFile := filepath.Join(dir, "final.json")
	_ = os.WriteFile(headFile, hb, 0o644)

	b, err := prepareBundle(s.E4Dir, s.Key, s.Params, s.E4.Pins(), headFile, s.E3.Pins(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, "bundle.json")
	_ = os.WriteFile(bundle, b, 0o644)

	// The old operator key, in the file format `witness accept keygen` writes.
	keyFile := filepath.Join(dir, "operator.key")
	pub, err := accept.Keygen(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	// The new operator key set, as `witness epoch keygen` writes it (a
	// throwaway set for this test; real ones are made on the operator's device).
	newDir := filepath.Join(dir, "new-operator")
	var out, errb bytes.Buffer
	noCI := func(string) string { return "" }
	if rc := epochKeygen([]string{"--out", newDir}, noCI, &out, &errb); rc != 0 {
		t.Fatalf("keygen: rc %d %s", rc, errb.String())
	}
	if rc := epochKeygen([]string{"--out", newDir}, noCI, &out, &errb); rc == 0 {
		t.Fatal("keygen replaced an existing key set")
	}
	out.Reset()

	pq, _ := s.E4.WritePQPub(filepath.Join(dir, "e4.mldsa87.pub"))
	verifyArgs := []string{"--bundle", bundle, "--prev-head", headFile,
		"--operator-pubkey", hex.EncodeToString(pub), "--prev-pubkey", s.E3.Hex(), "--pubkey", s.E4.Hex(), "--pq-pubkey-file", pq}
	if rc := epochVerify(verifyArgs, &out, &errb); rc != 1 {
		t.Fatalf("unsigned bundle verified: rc %d %s", rc, out.String())
	}
	out.Reset()
	if rc := epochSign([]string{"--key", keyFile, bundle}, &out, &errb); rc != 2 {
		t.Fatalf("signed the Epoch 6 transition without rotating the operator key: rc %d", rc)
	}
	newKeys := []string{"--new-key", filepath.Join(newDir, signer.OperatorEd25519Seed), "--new-pq-key", filepath.Join(newDir, signer.OperatorMLDSA87Seed)}
	if rc := epochSign(append(append([]string{"--key", keyFile}, newKeys...), bundle), &out, &errb); rc != 0 {
		t.Fatalf("sign: rc %d %s", rc, errb.String())
	}
	if !strings.Contains(out.String(), "from epoch 5 (blake3, 5 records") || !strings.Contains(out.String(), "new operator keys") {
		t.Fatalf("sign did not show what it signs: %s", out.String())
	}
	out.Reset()
	if rc := epochVerify(verifyArgs, &out, &errb); rc != 0 {
		t.Fatalf("verify: rc %d %s %s", rc, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "operator rotated to") {
		t.Fatalf("verify did not report the rotation: %s", out.String())
	}
	out.Reset()
	// Pinning the published new operator keys.
	newPub, _ := os.ReadFile(filepath.Join(newDir, signer.OperatorEd25519Pub))
	pinned := append(verifyArgs, "--new-operator-pubkey", strings.TrimSpace(string(newPub)),
		"--new-operator-pq-pubkey-file", filepath.Join(newDir, signer.OperatorMLDSA87Pub))
	if rc := epochVerify(pinned, &out, &errb); rc != 0 {
		t.Fatalf("verify with pinned new operator: rc %d %s %s", rc, out.String(), errb.String())
	}
	out.Reset()
	// Without the ML-DSA-87 pin, verify does not run.
	if rc := epochVerify(verifyArgs[:len(verifyArgs)-2], &out, &errb); rc != 2 {
		t.Fatalf("verify without --pq-pubkey-file: rc %d", rc)
	}

	// prepare refuses a legacy log and a head that is not the one record 1 names.
	if _, err := prepareBundle(s.E3Dir, s.Key, store.Legacy, logepoch.Pins{}, headFile, s.E3.Pins(), time.Now()); err == nil {
		t.Fatal("prepared a transition on a legacy log")
	}
	eb, _ := json.Marshal(s.EarlierE3Head)
	earlier := filepath.Join(dir, "earlier.json")
	_ = os.WriteFile(earlier, eb, 0o644)
	if _, err := prepareBundle(s.E4Dir, s.Key, s.Params, s.E4.Pins(), earlier, s.E3.Pins(), time.Now()); err == nil {
		t.Fatal("prepared against a head record 1 does not name")
	}
	x, _ := logepoch.ParseBundle(b)
	if x.Record.To.SignerKey != s.E4.Hex() || x.Record.To.PQSignerKey == "" || x.Record.To.Alg != alg {
		t.Fatal("bundle does not name the epoch 6 keys and profile")
	}
}

// C: operator keys are never generated in CI.
func TestEpochKeygenRefusesCI(t *testing.T) {
	for _, v := range []string{"CI", "GITHUB_ACTIONS", "GITLAB_CI"} {
		var out, errb bytes.Buffer
		env := func(k string) string {
			if k == v {
				return "true"
			}
			return ""
		}
		dir := filepath.Join(t.TempDir(), "keys")
		if rc := epochKeygen([]string{"--out", dir}, env, &out, &errb); rc != 2 || !strings.Contains(errb.String(), "refusing") {
			t.Fatalf("%s set: rc %d %s", v, rc, errb.String())
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("%s set: the key directory was created", v)
		}
	}
}
