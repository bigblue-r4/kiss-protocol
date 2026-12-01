package logepoch

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestCheckEpochAlg(t *testing.T) {
	ok := []struct {
		epoch uint64
		alg   string
	}{{1, AlgBLAKE3}, {3, AlgBLAKE3}, {4, AlgSHA256}, {9, AlgSHA256}}
	for _, c := range ok {
		if err := CheckEpochAlg(c.epoch, c.alg); err != nil {
			t.Errorf("epoch %d %s: %v", c.epoch, c.alg, err)
		}
	}
	bad := []struct {
		epoch uint64
		alg   string
	}{{0, AlgBLAKE3}, {0, AlgSHA256}, {3, AlgSHA256}, {4, AlgBLAKE3}, {5, AlgBLAKE3}, {4, ""}, {4, "SHA-256"}, {4, "sha-384"}, {2, ""}}
	for _, c := range bad {
		if err := CheckEpochAlg(c.epoch, c.alg); err == nil {
			t.Errorf("epoch %d %q accepted", c.epoch, c.alg)
		}
	}
}

func TestHeadFormat(t *testing.T) {
	legacy := Head{Size: 3, Root: strings.Repeat("ab", 32)}
	if !legacy.Legacy() || legacy.CheckFormat() != nil {
		t.Fatal("legacy head rejected")
	}
	// A legacy head serializes exactly as before Epoch 4: no v, epoch or alg.
	b, _ := json.Marshal(legacy)
	for _, k := range []string{`"v"`, `"epoch"`, `"alg"`} {
		if strings.Contains(string(b), k) {
			t.Fatalf("legacy head JSON has %s: %s", k, b)
		}
	}
	v2 := Head{V: HeadV2, Epoch: 4, Alg: AlgSHA256, Size: 3, Root: legacy.Root, MACAlg: MACAlgHMACSHA256, MAC: "00", SigAlg: SigAlgEd25519, Signature: "00"}
	if v2.Legacy() || v2.CheckFormat() != nil {
		t.Fatal("v2 head rejected")
	}
	for name, h := range map[string]Head{
		"v2 for epoch 3":         {V: HeadV2, Epoch: 3, Alg: AlgBLAKE3},
		"v2 blake3 epoch 4":      {V: HeadV2, Epoch: 4, Alg: AlgBLAKE3},
		"v2 no alg":              {V: HeadV2, Epoch: 4},
		"alg without v":          {Alg: AlgSHA256},
		"epoch without v":        {Epoch: 4, Alg: AlgSHA256},
		"unknown version":        {V: 3, Epoch: 4, Alg: AlgSHA256},
		"v2 epoch 0 sha-256":     {V: HeadV2, Alg: AlgSHA256},
		"v2 mac without mac_alg": {V: HeadV2, Epoch: 4, Alg: AlgSHA256, MAC: "00"},
		"v2 sig without sig_alg": {V: HeadV2, Epoch: 4, Alg: AlgSHA256, Signature: "00"},
		"v2 sig_alg ecdsa":       {V: HeadV2, Epoch: 4, Alg: AlgSHA256, Signature: "00", SigAlg: "ecdsa"},
		"legacy with sig_alg":    {SigAlg: SigAlgEd25519},
	} {
		if h.CheckFormat() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// The v1 input is the legacy size_be8 || root; v2 is domain-separated and
// binds epoch and algorithm, so a signature never moves between formats.
func TestSigInputs(t *testing.T) {
	var root [32]byte
	root[0] = 1
	v1 := SigInputV1(5, root)
	if hex.EncodeToString(v1) != "0000000000000005"+"01"+strings.Repeat("00", 31) {
		t.Fatalf("legacy sig input changed: %x", v1)
	}
	a := SigInputV2(4, AlgSHA256, 5, root)
	if !strings.HasPrefix(string(a), sigDomainV2) {
		t.Fatal("v2 input not domain-separated")
	}
	for _, other := range [][]byte{SigInputV2(5, AlgSHA256, 5, root), SigInputV2(4, AlgBLAKE3, 5, root), SigInputV2(4, AlgSHA256, 6, root), v1} {
		if string(other) == string(a) {
			t.Fatal("distinct heads share a signed input")
		}
	}
	pub, priv, _ := ed25519.GenerateKey(nil)
	h := Head{V: HeadV2, Epoch: 4, Alg: AlgSHA256, SigAlg: SigAlgEd25519, Size: 5, Root: hex.EncodeToString(root[:]), SignerKey: hex.EncodeToString(pub)}
	h.Signature = hex.EncodeToString(ed25519.Sign(priv, h.SigInput(root)))
	if _, err := h.VerifySignature([]ed25519.PublicKey{pub}); err != nil {
		t.Fatal(err)
	}
	// Strip the v2 fields: the signature (over the v2 input) no longer verifies.
	d := h
	d.V, d.Epoch, d.Alg, d.SigAlg = 0, 0, "", ""
	if _, err := d.VerifySignature([]ed25519.PublicKey{pub}); err == nil {
		t.Fatal("v2 signature verified as a legacy head")
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if _, err := h.VerifySignature([]ed25519.PublicKey{other}); err == nil {
		t.Fatal("unpinned key accepted")
	}
}

func TestParseTransitionStrict(t *testing.T) {
	if _, err := ParseTransition([]byte(`{"type":"x","extra":1}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
	if _, err := ParseTransition([]byte(`{"type":"x"} {}`)); err == nil {
		t.Fatal("trailing data accepted")
	}
	if _, err := ParseBundle([]byte(`{"format":"other"}`)); err == nil {
		t.Fatal("other bundle format accepted")
	}
}

func TestTransitionSigInputCoversEveryField(t *testing.T) {
	h := func(b byte) string { return strings.Repeat(hex.EncodeToString([]byte{b}), 32) }
	base := Transition{Type: TransitionType,
		From:      From{Epoch: 3, Alg: AlgBLAKE3, Size: 10, Root: h(1), SignerKey: h(2)},
		To:        To{Epoch: 4, Alg: AlgSHA256, FirstLeaf: h(3), SignerKey: h(4)},
		Timestamp: "2026-12-01T00:00:00Z", OperatorKey: h(5)}
	m0, err := base.SigInput()
	if err != nil {
		t.Fatal(err)
	}
	muts := []func(*Transition){
		func(x *Transition) { x.From.Epoch++ }, func(x *Transition) { x.From.Alg = AlgSHA256 },
		func(x *Transition) { x.From.Size++ }, func(x *Transition) { x.From.Root = h(9) },
		func(x *Transition) { x.From.SignerKey = h(9) }, func(x *Transition) { x.To.Epoch++ },
		func(x *Transition) { x.To.Alg = AlgBLAKE3 }, func(x *Transition) { x.To.FirstLeaf = h(9) },
		func(x *Transition) { x.To.SignerKey = h(9) }, func(x *Transition) { x.Timestamp = "2026-12-02T00:00:00Z" },
		func(x *Transition) { x.OperatorKey = h(9) },
	}
	for i, m := range muts {
		x := base
		m(&x)
		mi, err := x.SigInput()
		if err != nil {
			t.Fatal(err)
		}
		if string(mi) == string(m0) {
			t.Errorf("mutation %d not covered by the signature", i)
		}
	}
	bad := base
	bad.From.Root = "zz"
	if _, err := bad.SigInput(); err == nil {
		t.Fatal("malformed root accepted")
	}
}

func TestFromHead(t *testing.T) {
	root := strings.Repeat("ab", 32)
	if _, err := FromHead(3, Head{Size: 2, Root: root}); err != nil {
		t.Fatal(err)
	}
	// A legacy head cannot close a numbered SHA-256 epoch, nor a v2 head a legacy one.
	if _, err := FromHead(4, Head{Size: 2, Root: root}); err == nil {
		t.Fatal("legacy head accepted as epoch 4")
	}
	if _, err := FromHead(3, Head{V: HeadV2, Epoch: 3, Alg: AlgBLAKE3, Size: 2, Root: root}); err == nil {
		t.Fatal("v2 head accepted for epoch 3")
	}
	if _, err := FromHead(4, Head{V: HeadV2, Epoch: 5, Alg: AlgSHA256, Size: 2, Root: root}); err == nil {
		t.Fatal("epoch 5 head accepted as epoch 4")
	}
	if _, err := FromHead(4, Head{V: HeadV2, Epoch: 4, Alg: AlgSHA256, Size: 2, Root: root}); err != nil {
		t.Fatal(err)
	}
	if err := CheckEpochAlg(0, AlgSHA256); !errors.Is(err, ErrEpochUndeclared) {
		t.Fatal("epoch 0 not reported as undeclared")
	}
}
