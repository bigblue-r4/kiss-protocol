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
	for _, alg := range epochsim.Profiles {
		t.Run(alg, func(t *testing.T) { testTransitionMode(t, alg) })
	}
}

func testTransitionMode(t *testing.T, alg string) {
	dir := t.TempDir()
	s, err := epochsim.BuildProfile(dir, alg, 6, 2)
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
	pq, err := s.E4.WritePQPub(filepath.Join(dir, "e4.mldsa87.pub"))
	if err != nil {
		t.Fatal(err)
	}
	newOpPQ, _ := s.NewOp.WritePQPub(filepath.Join(dir, "newop.mldsa87.pub"))
	args := func(bundle, head string) []string {
		return []string{"--transition", bundle, "--prev-head", head,
			"--operator-pubkey", s.Op.Hex(), "--prev-pubkey", s.E3.Hex(), "--pubkey", s.E4.Hex(), "--pq-pubkey-file", pq}
	}
	var out, errb bytes.Buffer
	if rc := run(args(bundle, final), &out, &errb); rc != 0 {
		t.Fatalf("honest transition: rc %d\n%s%s", rc, out.String(), errb.String())
	}
	out.Reset()
	// With the rotated operator keys pinned out of band too.
	pinned := append(args(bundle, final), "--new-operator-pubkey", s.NewOp.Hex(), "--new-operator-pq-pubkey-file", newOpPQ)
	if rc := run(pinned, &out, &errb); rc != 0 {
		t.Fatalf("pinned new operator: rc %d\n%s%s", rc, out.String(), errb.String())
	}
	out.Reset()
	// An earlier Epoch 5 head (the old log cut back) does not close the epoch.
	if rc := run(args(bundle, earlier), &out, &errb); rc != 1 || !strings.Contains(out.String(), "[epoch-boundary]") {
		t.Fatalf("earlier head: rc %d: %s", rc, out.String())
	}
	out.Reset()
	for name, c := range map[string]struct {
		mut  func(*epochsim.Scenario)
		code string
	}{
		"record signed by an unknown key": {func(x *epochsim.Scenario) {
			n := x.NewOp.HybridKey()
			_ = x.Bundle.Record.Sign(epochsim.NewSigner().HybridKey(), &n)
		}, "[transition-signature]"},
		"no key rotation": {func(x *epochsim.Scenario) {
			_ = x.Bundle.Record.Sign(x.Op.HybridKey(), nil)
		}, "[key-rotation]"},
		"new operator ML-DSA-87 removed": {func(x *epochsim.Scenario) {
			n := *x.Bundle.Record.NewOperator
			n.PQSig = ""
			x.Bundle.Record.NewOperator = &n
		}, "[hybrid-signature]"},
		"new head ML-DSA-87 removed": {func(x *epochsim.Scenario) {
			x.Bundle.NewHead.PQSignature, x.Bundle.NewHead.PQSigAlg, x.Bundle.NewHead.PQSignerKey = "", "", ""
		}, "[hybrid-signature]"},
	} {
		x := *s
		x.Bundle.Record.NewOperator = nil
		if s.Bundle.Record.NewOperator != nil {
			n := *s.Bundle.Record.NewOperator
			x.Bundle.Record.NewOperator = &n
		}
		c.mut(&x)
		forged := write("forged.json", x.Bundle)
		if rc := run(args(forged, final), &out, &errb); rc != 1 || !strings.Contains(out.String(), c.code) {
			t.Errorf("%s: rc %d: %s", name, rc, out.String())
		}
		out.Reset()
	}
	if rc := run([]string{"--transition", bundle}, &out, &errb); rc != 2 {
		t.Fatalf("missing keys: rc %d", rc)
	}
	noPQ := args(bundle, final)[:len(args(bundle, final))-2]
	if rc := run(noPQ, &out, &errb); rc != 2 {
		t.Fatalf("no ML-DSA-87 pin: rc %d", rc)
	}
}
