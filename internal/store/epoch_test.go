package store

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"filippo.io/mldsa"
	"github.com/bigblue-r4/kiss-protocol/internal/signer"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bigblue-r4/kiss-protocol/internal/merkle"
	"github.com/bigblue-r4/kiss-protocol/pkg/logepoch"
)

var epoch6 = Params{Epoch: logepoch.FirstSHA256Epoch, Alg: merkle.SHA256}

// epoch4Profiles are the two Epoch 6 hash profiles; the Epoch 6 tests run on
// both.
var epoch4Profiles = []Params{{Epoch: logepoch.FirstSHA256Epoch, Alg: merkle.SHA256}, {Epoch: logepoch.FirstSHA256Epoch, Alg: merkle.SHA384}}

// newTestHybrid is an Epoch 6 witness signer: Ed25519 and ML-DSA-87.
func newTestHybrid(t *testing.T) *signer.Hybrid {
	t.Helper()
	pq, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	k, err := signer.NewMLDSA87FromKey(pq)
	if err != nil {
		t.Fatal(err)
	}
	return signer.NewHybrid(newTestDevSigner(t), k)
}

func hpins(h *signer.Hybrid) logepoch.Pins {
	return logepoch.Pins{Ed25519: []ed25519.PublicKey{h.PublicKey()}, MLDSA87: []*mldsa.PublicKey{h.PQPublicKey()}}
}

func appendE(t *testing.T, s *Store, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := s.Append("INFO", "e", "test", map[string]int{"i": i}); err != nil {
			t.Fatal(err)
		}
	}
}

func storedHeadJSON(t *testing.T, dir string) (TreeHead, map[string]any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, treeHeadFilename))
	if err != nil {
		t.Fatal(err)
	}
	var h TreeHead
	var m map[string]any
	if json.Unmarshal(b, &h) != nil || json.Unmarshal(b, &m) != nil {
		t.Fatal("head does not parse")
	}
	return h, m
}

func TestNewParams(t *testing.T) {
	if p, err := NewParams(logepoch.FirstSHA256Epoch, "sha-256"); err != nil || p != epoch6 {
		t.Fatalf("NewParams(4, sha-256) = %v, %v", p, err)
	}
	if p, err := NewParams(3, "blake3"); err != nil || !p.legacy() {
		t.Fatalf("NewParams(3, blake3) = %v, %v", p, err)
	}
	for _, c := range []struct {
		e uint64
		a string
	}{{logepoch.FirstSHA256Epoch, "blake3"}, {logepoch.FirstSHA256Epoch - 1, "sha-256"}, {0, "sha-256"}, {logepoch.FirstSHA256Epoch, ""}, {logepoch.FirstSHA256Epoch + 1, "SHA256"}} {
		if _, err := NewParams(c.e, c.a); err == nil {
			t.Errorf("NewParams(%d, %q) accepted", c.e, c.a)
		}
	}
	if _, err := OpenEpoch(t.TempDir(), testKey(), nil, nil, Params{Epoch: logepoch.FirstSHA256Epoch, Alg: merkle.BLAKE3}); err == nil {
		t.Fatal("OpenEpoch accepted BLAKE3 for epoch 6")
	}
}

// A legacy log is unchanged: BLAKE3 root, the original head fields only, the
// original MAC and signature inputs.
func TestLegacyHeadUnchanged(t *testing.T) {
	dir, sg := t.TempDir(), newTestDevSigner(t)
	s, err := Open(dir, testKey(), sg)
	if err != nil {
		t.Fatal(err)
	}
	appendE(t, s, 3)
	_ = s.Close()
	h, m := storedHeadJSON(t, dir)
	for _, k := range []string{"v", "epoch", "alg"} {
		if _, ok := m[k]; ok {
			t.Fatalf("legacy head has %q", k)
		}
	}
	entries, _ := ReadAll(dir, testKey())
	var leaves []merkle.Hash
	for _, e := range entries {
		b, _ := json.Marshal(e)
		leaves = append(leaves, merkle.HashLeaf(b))
	}
	root := merkle.Root(leaves)
	if h.Root != hex.EncodeToString(root[:]) {
		t.Fatal("legacy root is not the BLAKE3 root")
	}
	sig, _ := hex.DecodeString(h.Signature)
	if !ed25519.Verify(sg.PublicKey(), logepoch.SigInputV1(3, root), sig) {
		t.Fatal("legacy signature is not over size_be8 || root")
	}
}

func TestEpoch4StoreRoundTrip(t *testing.T) {
	for _, ep := range epoch4Profiles {
		t.Run(ep.Alg.String(), func(t *testing.T) { testEpoch4RoundTrip(t, ep) })
	}
}

func testEpoch4RoundTrip(t *testing.T, epoch6 Params) {
	dir, sg := t.TempDir(), newTestHybrid(t)
	s, err := OpenEpoch(dir, testKey(), sg, nil, epoch6)
	if err != nil {
		t.Fatal(err)
	}
	appendE(t, s, 5)
	if s.Params() != epoch6 {
		t.Fatalf("params %v", s.Params())
	}
	_ = s.Close()

	h, _ := storedHeadJSON(t, dir)
	if h.V != logepoch.HeadV2 || h.Epoch != logepoch.FirstSHA256Epoch || h.Alg != epoch6.Alg.String() || h.MACAlg != logepoch.MACAlgFor(h.Alg) || h.SigAlg != "ed25519" ||
		h.PQSigAlg != "ml-dsa-87" || h.PQSignature == "" || h.PQSignerKey == "" {
		t.Fatalf("v2 head fields: %+v", h)
	}
	entries, _ := ReadAll(dir, testKey())
	var leaves []merkle.Hash
	for _, e := range entries {
		b, _ := json.Marshal(e)
		leaves = append(leaves, epoch6.Alg.HashLeaf(b))
	}
	root := epoch6.Alg.Root(leaves)
	if h.Root != hex.EncodeToString(root) || len(root) != epoch6.Alg.Size() {
		t.Fatalf("epoch 6 root is not the %s root", epoch6.Alg)
	}
	if _, err := h.VerifySignature(hpins(sg)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.VerifySignature(logepoch.EdPins(hpins(sg).Ed25519)); err == nil {
		t.Fatal("an Epoch 6 head verified with the Ed25519 key alone")
	}

	// Reopen with the same params, append more, verify read-only.
	s, err = OpenEpoch(dir, testKey(), sg, nil, epoch6)
	if err != nil {
		t.Fatal(err)
	}
	appendE(t, s, 2)
	_ = s.Close()
	if _, err := OpenPinned(dir, testKey(), hpins(sg).Ed25519); err == nil {
		t.Fatal("an Epoch 6 log opened with only its Ed25519 key pinned")
	}
	r, err := OpenPinnedKeys(dir, testKey(), hpins(sg))
	if err != nil {
		t.Fatal(err)
	}
	if r.Params() != epoch6 || r.LeafCount() != 7 {
		t.Fatalf("read-only open: %v, %d", r.Params(), r.LeafCount())
	}
	p, e, err := r.InclusionProof(3)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(e)
	hr, _ := r.Head().RootBytes()
	if err := epoch6.Alg.Verify(hr, epoch6.Alg.HashLeaf(b), p); err != nil {
		t.Fatal(err)
	}
	for _, other := range []merkle.Alg{merkle.BLAKE3, merkle.SHA256, merkle.SHA384} {
		if other != epoch6.Alg && other.Verify(hr, other.HashLeaf(b), p) == nil {
			t.Fatalf("epoch 6 proof verified as %s", other)
		}
	}

	// Export and consistency, under the log's profile throughout.
	x, err := ExportDir(dir, testKey(), Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyExport(x, hpins(sg), []TreeHead{h}); err != nil {
		t.Fatal(err)
	}
	d, err := r.ConsistencyProof(5)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyConsistency(h, x.Head, d, hpins(sg)); err != nil {
		t.Fatal(err)
	}
}

func TestEpochMismatchRefused(t *testing.T) {
	legacyDir, e4Dir := t.TempDir(), t.TempDir()
	s, _ := Open(legacyDir, testKey(), nil)
	appendE(t, s, 2)
	_ = s.Close()
	s, _ = OpenEpoch(e4Dir, testKey(), nil, nil, epoch6)
	appendE(t, s, 2)
	_ = s.Close()

	if _, err := OpenEpoch(legacyDir, testKey(), nil, nil, epoch6); !errors.Is(err, ErrEpochMismatch) {
		t.Fatalf("legacy log opened as epoch 6: %v", err)
	}
	if _, err := Open(e4Dir, testKey(), nil); !errors.Is(err, ErrEpochMismatch) {
		t.Fatalf("epoch 6 log opened as legacy: %v", err)
	}
	if _, err := OpenEpoch(e4Dir, testKey(), nil, nil, Params{Epoch: logepoch.FirstSHA256Epoch + 1, Alg: merkle.SHA256}); !errors.Is(err, ErrEpochMismatch) {
		t.Fatalf("epoch 6 log opened as epoch 7: %v", err)
	}
	// The profile is recorded: a sha-256 log is not opened as sha-384.
	if _, err := OpenEpoch(e4Dir, testKey(), nil, nil, Params{Epoch: logepoch.FirstSHA256Epoch, Alg: merkle.SHA384}); !errors.Is(err, ErrEpochMismatch) {
		t.Fatalf("sha-256 epoch 6 log opened as sha-384: %v", err)
	}
	// An Epoch 6 log is not opened for writing with an Ed25519-only signer.
	if _, err := OpenEpoch(e4Dir, testKey(), newTestDevSigner(t), nil, epoch6); !errors.Is(err, ErrNeedHybridSigner) {
		t.Fatalf("epoch 6 with an Ed25519-only signer: %v", err)
	}
}

// Tampering with the recorded parameters is caught: by the MAC without a
// signer (which binds them from Epoch 6), and by the signature with one.
func TestEpochHeadTamper(t *testing.T) {
	for _, ep := range epoch4Profiles {
		t.Run(ep.Alg.String(), func(t *testing.T) { testEpochHeadTamper(t, ep) })
	}
}

func testEpochHeadTamper(t *testing.T, epoch6 Params) {
	for _, signed := range []bool{false, true} {
		dir := t.TempDir()
		var pins logepoch.Pins
		s, err := OpenEpoch(dir, testKey(), nil, nil, epoch6)
		if signed {
			sg := newTestHybrid(t)
			pins = hpins(sg)
			s, err = OpenEpoch(dir, testKey(), sg, nil, epoch6)
		}
		if err != nil {
			t.Fatal(err)
		}
		appendE(t, s, 4)
		_ = s.Close()
		orig, _ := os.ReadFile(filepath.Join(dir, treeHeadFilename))
		for name, f := range map[string]func(*TreeHead){
			"epoch 7":    func(h *TreeHead) { h.Epoch = logepoch.FirstSHA256Epoch + 1 },
			"alg blake3": func(h *TreeHead) { h.Alg = "blake3" },
			"stripped to v1": func(h *TreeHead) {
				h.V, h.Epoch, h.Alg, h.MACAlg, h.SigAlg, h.PQSigAlg, h.PQSignature, h.PQSignerKey = 0, 0, "", "", "", "", "", ""
			},
			"epoch 5 v2":         func(h *TreeHead) { h.Epoch = logepoch.FirstSHA256Epoch - 1 },
			"unknown version 3":  func(h *TreeHead) { h.V = 3 },
			"mac_alg relabelled": func(h *TreeHead) { h.MACAlg = "blake3-keyed" },
			"other profile":      func(h *TreeHead) { h.Alg = otherAlg(h.Alg); h.MACAlg = logepoch.MACAlgFor(h.Alg) },
		} {
			var h TreeHead
			_ = json.Unmarshal(orig, &h)
			f(&h)
			b, _ := json.Marshal(h)
			_ = os.WriteFile(filepath.Join(dir, treeHeadFilename), b, 0o600)
			if _, err := OpenPinnedKeys(dir, testKey(), pins); err == nil {
				t.Errorf("signed=%v %s: read-only open accepted the head", signed, name)
			}
			if _, err := OpenEpoch(dir, testKey(), nil, nil, epoch6); err == nil {
				t.Errorf("signed=%v %s: open accepted the head", signed, name)
			}
		}
		_ = os.WriteFile(filepath.Join(dir, treeHeadFilename), orig, 0o600)
		if _, err := OpenPinnedKeys(dir, testKey(), pins); err != nil {
			t.Fatalf("restored head: %v", err)
		}
	}
}

// A BLAKE3 record after the switch: an Epoch 6 export whose leaf for a
// record is the BLAKE3 leaf does not verify, whatever the head says.
func TestEpoch4ExportRejectsBLAKE3Leaf(t *testing.T) {
	dir, sg := t.TempDir(), newTestHybrid(t)
	s, _ := OpenEpoch(dir, testKey(), sg, nil, epoch6)
	appendE(t, s, 3)
	_ = s.Close()
	x, err := ExportDir(dir, testKey(), Filter{})
	if err != nil {
		t.Fatal(err)
	}
	l := Legacy.LeafHash(x.Entries[1])
	x.LeafHashes[1] = hex.EncodeToString(l)
	_, err = VerifyExport(x, hpins(sg), nil)
	if err == nil || !strings.Contains(err.Error(), "root mismatch") {
		t.Fatalf("BLAKE3 leaf in an epoch 6 export: %v", err)
	}
}

func TestConsistencyAcrossEpochsRefused(t *testing.T) {
	sg := newTestHybrid(t)
	a, b := t.TempDir(), t.TempDir()
	s, _ := Open(a, testKey(), sg.Ed)
	appendE(t, s, 3)
	_ = s.Close()
	s, _ = OpenEpoch(b, testKey(), sg, nil, epoch6)
	appendE(t, s, 5)
	_ = s.Close()
	ha, _ := storedHeadJSON(t, a)
	hb, _ := storedHeadJSON(t, b)
	r, _ := OpenPinned(b, testKey(), nil)
	d, err := r.ConsistencyProof(3)
	if err != nil {
		t.Fatal(err)
	}
	d.OldRoot = ha.Root
	if err := VerifyConsistency(ha, hb, d, hpins(sg)); !errors.Is(err, ErrEpochMismatch) {
		t.Fatalf("consistency across epochs: %v", err)
	}
}

func otherAlg(a string) string {
	if a == logepoch.AlgSHA256 {
		return logepoch.AlgSHA384
	}
	return logepoch.AlgSHA256
}
