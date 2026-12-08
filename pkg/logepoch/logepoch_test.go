package logepoch

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"filippo.io/mldsa"
)

// The epoch numbers the tests use: the last BLAKE3 epoch and the first SHA-2,
// hybrid-signed one (the live log is Epoch 5, so the boundary is 5 → 6).
const (
	lastLegacyE = FirstSHA256Epoch - 1
	sha2E       = FirstSHA256Epoch
)

// The live OptiPlex log is a BLAKE3 Epoch 5: it must stay valid.
func TestLiveEpoch5IsLegacy(t *testing.T) {
	if err := CheckEpochAlg(5, AlgBLAKE3); err != nil {
		t.Fatalf("the live Epoch 5 (BLAKE3) is rejected: %v", err)
	}
	if FirstSHA256Epoch != 6 {
		t.Fatalf("FirstSHA256Epoch = %d, want 6 (live + 1, decision 2026-12-04)", FirstSHA256Epoch)
	}
}

func TestCheckEpochAlg(t *testing.T) {
	ok := []struct {
		epoch uint64
		alg   string
	}{{1, AlgBLAKE3}, {lastLegacyE, AlgBLAKE3}, {sha2E, AlgSHA256}, {sha2E + 3, AlgSHA256}, {sha2E, AlgSHA384}, {sha2E + 3, AlgSHA384}}
	for _, c := range ok {
		if err := CheckEpochAlg(c.epoch, c.alg); err != nil {
			t.Errorf("epoch %d %s: %v", c.epoch, c.alg, err)
		}
	}
	bad := []struct {
		epoch uint64
		alg   string
	}{{0, AlgBLAKE3}, {0, AlgSHA256}, {lastLegacyE, AlgSHA256}, {sha2E, AlgBLAKE3}, {sha2E + 1, AlgBLAKE3}, {sha2E, ""}, {sha2E, "SHA-256"}, {sha2E, "sha384"}, {sha2E, "sha-512"}, {lastLegacyE, AlgSHA384}, {2, ""}}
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
	// A legacy head serializes exactly as before Epoch 6: no v, epoch or alg.
	b, _ := json.Marshal(legacy)
	for _, k := range []string{`"v"`, `"epoch"`, `"alg"`} {
		if strings.Contains(string(b), k) {
			t.Fatalf("legacy head JSON has %s: %s", k, b)
		}
	}
	v2 := Head{V: HeadV2, Epoch: sha2E, Alg: AlgSHA256, Size: 3, Root: legacy.Root, MACAlg: MACAlgHMACSHA256, MAC: "00",
		SigAlg: SigAlgEd25519, Signature: "00", PQSigAlg: PQSigAlgMLDSA87, PQSignature: "00", PQSignerKey: "00"}
	if v2.Legacy() || v2.CheckFormat() != nil {
		t.Fatal("v2 head rejected")
	}
	v384 := v2
	v384.Alg, v384.MACAlg, v384.Root = AlgSHA384, MACAlgHMACSHA384, strings.Repeat("ab", 48)
	if v384.CheckFormat() != nil {
		t.Fatal("v2 sha-384 head rejected")
	}
	if v384.RootSize() != 48 {
		t.Fatal("sha-384 root size")
	}
	edOnly := v2
	edOnly.PQSigAlg, edOnly.PQSignature, edOnly.PQSignerKey = "", "", ""
	if err := edOnly.CheckFormat(); !errors.Is(err, ErrHybridSig) {
		t.Fatalf("v2 head with only the Ed25519 signature: %v", err)
	}
	pqOnly := v2
	pqOnly.SigAlg, pqOnly.Signature = "", ""
	if err := pqOnly.CheckFormat(); !errors.Is(err, ErrHybridSig) {
		t.Fatalf("v2 head with only the ML-DSA-87 signature: %v", err)
	}
	unsigned := Head{V: HeadV2, Epoch: sha2E, Alg: AlgSHA384, MACAlg: MACAlgHMACSHA384, MAC: "00"}
	if unsigned.CheckFormat() != nil {
		t.Fatal("unsigned (MAC-only) v2 head rejected")
	}
	for name, h := range map[string]Head{
		"v2 for epoch 5":          {V: HeadV2, Epoch: lastLegacyE, Alg: AlgBLAKE3},
		"v2 blake3 epoch 6":       {V: HeadV2, Epoch: sha2E, Alg: AlgBLAKE3},
		"v2 no alg":               {V: HeadV2, Epoch: sha2E},
		"alg without v":           {Alg: AlgSHA256},
		"epoch without v":         {Epoch: sha2E, Alg: AlgSHA256},
		"unknown version":         {V: 3, Epoch: sha2E, Alg: AlgSHA256},
		"v2 epoch 0 sha-256":      {V: HeadV2, Alg: AlgSHA256},
		"v2 mac without mac_alg":  {V: HeadV2, Epoch: sha2E, Alg: AlgSHA256, MAC: "00"},
		"v2 sig without sig_alg":  {V: HeadV2, Epoch: sha2E, Alg: AlgSHA256, Signature: "00"},
		"v2 sig_alg ecdsa":        {V: HeadV2, Epoch: sha2E, Alg: AlgSHA256, Signature: "00", SigAlg: "ecdsa"},
		"v2 sha-384 hmac-256":     {V: HeadV2, Epoch: sha2E, Alg: AlgSHA384, MAC: "00", MACAlg: MACAlgHMACSHA256},
		"v2 sha-256 hmac-384":     {V: HeadV2, Epoch: sha2E, Alg: AlgSHA256, MAC: "00", MACAlg: MACAlgHMACSHA384},
		"v2 pq_sig_alg ml-dsa-65": {V: HeadV2, Epoch: sha2E, Alg: AlgSHA256, PQSignature: "00", PQSignerKey: "00", PQSigAlg: "ml-dsa-65", Signature: "00", SigAlg: SigAlgEd25519},
		"v2 pq_sig without key":   {V: HeadV2, Epoch: sha2E, Alg: AlgSHA256, PQSignature: "00", PQSigAlg: PQSigAlgMLDSA87, Signature: "00", SigAlg: SigAlgEd25519},
		"legacy with pq_sig":      {PQSignature: "00"},
		"legacy with sig_alg":     {SigAlg: SigAlgEd25519},
	} {
		if h.CheckFormat() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// The v1 input is the legacy size_be8 || root; v2 is domain-separated and
// binds epoch and algorithm, so a signature never moves between formats.
func TestSigInputs(t *testing.T) {
	root := make([]byte, 32)
	root[0] = 1
	v1 := SigInputV1(5, root)
	if hex.EncodeToString(v1) != "0000000000000005"+"01"+strings.Repeat("00", 31) {
		t.Fatalf("legacy sig input changed: %x", v1)
	}
	a := SigInputV2(sha2E, AlgSHA256, 5, root)
	if !strings.HasPrefix(string(a), sigDomainV2) {
		t.Fatal("v2 input not domain-separated")
	}
	root48 := append(append([]byte(nil), root...), make([]byte, 16)...)
	for _, other := range [][]byte{SigInputV2(sha2E+1, AlgSHA256, 5, root), SigInputV2(sha2E, AlgBLAKE3, 5, root), SigInputV2(sha2E, AlgSHA256, 6, root), SigInputV2(sha2E, AlgSHA384, 5, root48), v1} {
		if string(other) == string(a) {
			t.Fatal("distinct heads share a signed input")
		}
	}
	pub, priv, _ := ed25519.GenerateKey(nil)
	legacy := Head{Size: 5, Root: hex.EncodeToString(root), SignerKey: hex.EncodeToString(pub)}
	legacy.Signature = hex.EncodeToString(ed25519.Sign(priv, legacy.SigInput(root)))
	if _, err := legacy.VerifySignature(EdPins([]ed25519.PublicKey{pub})); err != nil {
		t.Fatal(err)
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if _, err := legacy.VerifySignature(EdPins([]ed25519.PublicKey{other})); err == nil {
		t.Fatal("unpinned key accepted")
	}
}

// testHybrid is a witness key set for tests.
type testHybrid struct {
	ed   ed25519.PrivateKey
	pq   *mldsa.PrivateKey
	pins Pins
}

func newTestHybrid(t testing.TB) testHybrid {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	return testHybrid{ed: priv, pq: pq, pins: Pins{Ed25519: []ed25519.PublicKey{pub}, MLDSA87: []*mldsa.PublicKey{pq.PublicKey()}}}
}

// signHead fills h's signature fields with both keys.
func (k testHybrid) signHead(t testing.TB, h *Head) {
	t.Helper()
	root, err := h.RootBytes()
	if err != nil {
		t.Fatal(err)
	}
	msg := h.SigInput(root)
	h.SigAlg, h.SignerKey = SigAlgEd25519, hex.EncodeToString(k.ed.Public().(ed25519.PublicKey))
	h.Signature = hex.EncodeToString(ed25519.Sign(k.ed, msg))
	h.PQSigAlg, h.PQSignerKey = PQSigAlgMLDSA87, hex.EncodeToString(k.pq.PublicKey().Bytes())
	sig, err := SignMLDSA87(k.pq, msg, MLDSAContextHead)
	if err != nil {
		t.Fatal(err)
	}
	h.PQSignature = sig
}

var profiles = []string{AlgSHA256, AlgSHA384}

// B: an Epoch 6 head needs both signatures; one valid signature with the
// other missing, invalid, unpinned or from another context is rejected.
func TestHybridHeadSignatures(t *testing.T) {
	for _, alg := range profiles {
		t.Run(alg, func(t *testing.T) {
			k := newTestHybrid(t)
			h := Head{V: HeadV2, Epoch: sha2E, Alg: alg, Size: 5, Root: strings.Repeat("cd", AlgSize(alg))}
			k.signHead(t, &h)
			if _, err := h.VerifySignature(k.pins); err != nil {
				t.Fatal(err)
			}
			flip := func(s string) string {
				b, _ := hex.DecodeString(s)
				b[len(b)/2] ^= 1
				return hex.EncodeToString(b)
			}
			other := newTestHybrid(t)
			ctxSig, _ := SignMLDSA87(k.pq, h.SigInput(mustRoot(t, h)), MLDSAContextTransition)
			for name, c := range map[string]struct {
				mut  func(*Head)
				pins Pins
			}{
				"ed25519 missing":      {func(x *Head) { x.Signature, x.SigAlg = "", "" }, k.pins},
				"ml-dsa-87 missing":    {func(x *Head) { x.PQSignature, x.PQSigAlg, x.PQSignerKey = "", "", "" }, k.pins},
				"ml-dsa-87 sig only":   {func(x *Head) { x.PQSignature, x.PQSigAlg = "", "" }, k.pins},
				"ed25519 invalid":      {func(x *Head) { x.Signature = flip(x.Signature) }, k.pins},
				"ml-dsa-87 invalid":    {func(x *Head) { x.PQSignature = flip(x.PQSignature) }, k.pins},
				"ml-dsa-87 wrong ctx":  {func(x *Head) { x.PQSignature = ctxSig }, k.pins},
				"ml-dsa-87 unpinned":   {func(*Head) {}, Pins{Ed25519: k.pins.Ed25519, MLDSA87: other.pins.MLDSA87}},
				"ml-dsa-87 not pinned": {func(*Head) {}, EdPins(k.pins.Ed25519)},
				"ed25519 unpinned":     {func(*Head) {}, Pins{Ed25519: other.pins.Ed25519, MLDSA87: k.pins.MLDSA87}},
				"size changed":         {func(x *Head) { x.Size++ }, k.pins},
				"profile relabelled":   {func(x *Head) { x.Alg = otherProfile(alg); x.Root = strings.Repeat("cd", AlgSize(x.Alg)) }, k.pins},
				"stripped to legacy":   {func(x *Head) { *x = Head{Size: x.Size, Root: x.Root, Signature: x.Signature, SignerKey: x.SignerKey} }, k.pins},
			} {
				x := h
				c.mut(&x)
				if _, err := x.VerifySignature(c.pins); err == nil {
					t.Errorf("%s: accepted", name)
				}
			}
		})
	}
}

func mustRoot(t testing.TB, h Head) []byte {
	t.Helper()
	r, err := h.RootBytes()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func otherProfile(alg string) string {
	if alg == AlgSHA256 {
		return AlgSHA384
	}
	return AlgSHA256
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
	h := func(b byte, n int) string { return strings.Repeat(hex.EncodeToString([]byte{b}), n) }
	base := Transition{Type: TransitionType,
		From:        From{Epoch: lastLegacyE, Alg: AlgBLAKE3, Size: 10, Root: h(1, 32), SignerKey: h(2, 32)},
		To:          To{Epoch: sha2E, Alg: AlgSHA384, FirstLeaf: h(3, 48), SignerKey: h(4, 32), PQSignerKey: h(6, 2592)},
		Timestamp:   "2026-12-01T00:00:00Z",
		Operator:    OperatorSig{Key: h(5, 32)},
		NewOperator: &OperatorSig{Key: h(7, 32), PQKey: h(8, 2592)}}
	m0, err := base.SigInput()
	if err != nil {
		t.Fatal(err)
	}
	muts := []func(*Transition){
		func(x *Transition) { x.From.Epoch++ }, func(x *Transition) { x.From.Alg = AlgSHA256 },
		func(x *Transition) { x.From.Size++ }, func(x *Transition) { x.From.Root = h(9, 32) },
		func(x *Transition) { x.From.SignerKey = h(9, 32) }, func(x *Transition) { x.From.PQSignerKey = h(9, 2592) },
		func(x *Transition) { x.To.Epoch++ },
		func(x *Transition) { x.To.Alg = AlgSHA256; x.To.FirstLeaf = h(3, 32) }, func(x *Transition) { x.To.FirstLeaf = h(9, 48) },
		func(x *Transition) { x.To.SignerKey = h(9, 32) }, func(x *Transition) { x.To.PQSignerKey = h(9, 2592) },
		func(x *Transition) { x.Timestamp = "2026-12-02T00:00:00Z" },
		func(x *Transition) { x.Operator.Key = h(9, 32) }, func(x *Transition) { x.Operator.PQKey = h(9, 2592) },
		func(x *Transition) { x.NewOperator = nil },
		func(x *Transition) { n := *x.NewOperator; n.Key = h(9, 32); x.NewOperator = &n },
		func(x *Transition) { n := *x.NewOperator; n.PQKey = h(9, 2592); x.NewOperator = &n },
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
	for name, m := range map[string]func(*Transition){
		"malformed root":        func(x *Transition) { x.From.Root = "zz" },
		"sha-256 leaf in a 384": func(x *Transition) { x.To.FirstLeaf = h(3, 32) },
		"short pq key":          func(x *Transition) { x.To.PQSignerKey = h(6, 100) },
		"unknown new alg":       func(x *Transition) { x.To.Alg = "sha-512" },
	} {
		x := base
		m(&x)
		if _, err := x.SigInput(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestFromHead(t *testing.T) {
	root := strings.Repeat("ab", 32)
	if _, err := FromHead(lastLegacyE, Head{Size: 2, Root: root}); err != nil {
		t.Fatal(err)
	}
	// A legacy head cannot close a numbered SHA-256 epoch, nor a v2 head a legacy one.
	if _, err := FromHead(sha2E, Head{Size: 2, Root: root}); err == nil {
		t.Fatal("legacy head accepted as epoch 6")
	}
	if _, err := FromHead(lastLegacyE, Head{V: HeadV2, Epoch: lastLegacyE, Alg: AlgBLAKE3, Size: 2, Root: root}); err == nil {
		t.Fatal("v2 head accepted for epoch 5")
	}
	if _, err := FromHead(sha2E, Head{V: HeadV2, Epoch: sha2E + 1, Alg: AlgSHA256, Size: 2, Root: root}); err == nil {
		t.Fatal("epoch 7 head accepted as epoch 6")
	}
	if _, err := FromHead(sha2E, Head{V: HeadV2, Epoch: sha2E, Alg: AlgSHA256, Size: 2, Root: root}); err != nil {
		t.Fatal(err)
	}
	if _, err := FromHead(sha2E, Head{V: HeadV2, Epoch: sha2E, Alg: AlgSHA384, Size: 2, Root: strings.Repeat("ab", 48)}); err != nil {
		t.Fatal(err)
	}
	if err := CheckEpochAlg(0, AlgSHA256); !errors.Is(err, ErrEpochUndeclared) {
		t.Fatal("epoch 0 not reported as undeclared")
	}
}
