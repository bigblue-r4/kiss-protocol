package store

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bigblue-r4/kiss-protocol/internal/merkle"
	"github.com/bigblue-r4/kiss-protocol/pkg/logepoch"
)

var epoch4 = Params{Epoch: 4, Alg: merkle.SHA256}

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
	if p, err := NewParams(4, "sha-256"); err != nil || p != epoch4 {
		t.Fatalf("NewParams(4, sha-256) = %v, %v", p, err)
	}
	if p, err := NewParams(3, "blake3"); err != nil || !p.legacy() {
		t.Fatalf("NewParams(3, blake3) = %v, %v", p, err)
	}
	for _, c := range []struct {
		e uint64
		a string
	}{{4, "blake3"}, {3, "sha-256"}, {0, "sha-256"}, {4, ""}, {5, "SHA256"}} {
		if _, err := NewParams(c.e, c.a); err == nil {
			t.Errorf("NewParams(%d, %q) accepted", c.e, c.a)
		}
	}
	if _, err := OpenEpoch(t.TempDir(), testKey(), nil, nil, Params{Epoch: 4, Alg: merkle.BLAKE3}); err == nil {
		t.Fatal("OpenEpoch accepted BLAKE3 for epoch 4")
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
	var leaves [][32]byte
	for _, e := range entries {
		b, _ := json.Marshal(e)
		leaves = append(leaves, merkle.HashLeaf(b))
	}
	root := merkle.Root(leaves)
	if h.Root != hex.EncodeToString(root[:]) {
		t.Fatal("legacy root is not the BLAKE3 root")
	}
	sig, _ := hex.DecodeString(h.Signature)
	if !ed25519.Verify(sg.PublicKey(), treeHeadSigInput(3, root), sig) {
		t.Fatal("legacy signature is not over size_be8 || root")
	}
}

func TestEpoch4StoreRoundTrip(t *testing.T) {
	dir, sg := t.TempDir(), newTestDevSigner(t)
	s, err := OpenEpoch(dir, testKey(), sg, nil, epoch4)
	if err != nil {
		t.Fatal(err)
	}
	appendE(t, s, 5)
	if s.Params() != epoch4 {
		t.Fatalf("params %v", s.Params())
	}
	_ = s.Close()

	h, _ := storedHeadJSON(t, dir)
	if h.V != logepoch.HeadV2 || h.Epoch != 4 || h.Alg != "sha-256" || h.MACAlg != "hmac-sha-256" || h.SigAlg != "ed25519" {
		t.Fatalf("v2 head fields: %+v", h)
	}
	entries, _ := ReadAll(dir, testKey())
	var leaves [][32]byte
	for _, e := range entries {
		b, _ := json.Marshal(e)
		leaves = append(leaves, merkle.SHA256.HashLeaf(b))
	}
	root := merkle.SHA256.Root(leaves)
	if h.Root != hex.EncodeToString(root[:]) {
		t.Fatal("epoch 4 root is not the SHA-256 root")
	}
	if _, err := h.VerifySignature([]ed25519.PublicKey{sg.PublicKey()}); err != nil {
		t.Fatal(err)
	}

	// Reopen with the same params, append more, verify read-only.
	s, err = OpenEpoch(dir, testKey(), sg, nil, epoch4)
	if err != nil {
		t.Fatal(err)
	}
	appendE(t, s, 2)
	_ = s.Close()
	r, err := OpenPinned(dir, testKey(), []ed25519.PublicKey{sg.PublicKey()})
	if err != nil {
		t.Fatal(err)
	}
	if r.Params() != epoch4 || r.LeafCount() != 7 {
		t.Fatalf("read-only open: %v, %d", r.Params(), r.LeafCount())
	}
	p, e, err := r.InclusionProof(3)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(e)
	hr, _ := r.Head().RootBytes()
	if err := merkle.SHA256.Verify(hr, merkle.SHA256.HashLeaf(b), p); err != nil {
		t.Fatal(err)
	}
	if merkle.BLAKE3.Verify(hr, merkle.BLAKE3.HashLeaf(b), p) == nil {
		t.Fatal("epoch 4 proof verified as BLAKE3")
	}

	// Export and consistency, SHA-256 throughout.
	x, err := ExportDir(dir, testKey(), Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyExport(x, []ed25519.PublicKey{sg.PublicKey()}, []TreeHead{h}); err != nil {
		t.Fatal(err)
	}
	d, err := r.ConsistencyProof(5)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyConsistency(h, x.Head, d, []ed25519.PublicKey{sg.PublicKey()}); err != nil {
		t.Fatal(err)
	}
}

func TestEpochMismatchRefused(t *testing.T) {
	legacyDir, e4Dir := t.TempDir(), t.TempDir()
	s, _ := Open(legacyDir, testKey(), nil)
	appendE(t, s, 2)
	_ = s.Close()
	s, _ = OpenEpoch(e4Dir, testKey(), nil, nil, epoch4)
	appendE(t, s, 2)
	_ = s.Close()

	if _, err := OpenEpoch(legacyDir, testKey(), nil, nil, epoch4); !errors.Is(err, ErrEpochMismatch) {
		t.Fatalf("legacy log opened as epoch 4: %v", err)
	}
	if _, err := Open(e4Dir, testKey(), nil); !errors.Is(err, ErrEpochMismatch) {
		t.Fatalf("epoch 4 log opened as legacy: %v", err)
	}
	if _, err := OpenEpoch(e4Dir, testKey(), nil, nil, Params{Epoch: 5, Alg: merkle.SHA256}); !errors.Is(err, ErrEpochMismatch) {
		t.Fatalf("epoch 4 log opened as epoch 5: %v", err)
	}
}

// Tampering with the recorded parameters is caught: by the MAC without a
// signer (which binds them from Epoch 4), and by the signature with one.
func TestEpochHeadTamper(t *testing.T) {
	for _, signed := range []bool{false, true} {
		dir := t.TempDir()
		var sg *testDevSigner
		var pins []ed25519.PublicKey
		s, err := OpenEpoch(dir, testKey(), nil, nil, epoch4)
		if signed {
			sg = newTestDevSigner(t)
			pins = []ed25519.PublicKey{sg.PublicKey()}
			s, err = OpenEpoch(dir, testKey(), sg, nil, epoch4)
		}
		if err != nil {
			t.Fatal(err)
		}
		appendE(t, s, 4)
		_ = s.Close()
		orig, _ := os.ReadFile(filepath.Join(dir, treeHeadFilename))
		for name, f := range map[string]func(*TreeHead){
			"epoch 5":            func(h *TreeHead) { h.Epoch = 5 },
			"alg blake3":         func(h *TreeHead) { h.Alg = "blake3" },
			"stripped to v1":     func(h *TreeHead) { h.V, h.Epoch, h.Alg, h.MACAlg, h.SigAlg = 0, 0, "", "", "" },
			"epoch 3 v2":         func(h *TreeHead) { h.Epoch = 3 },
			"unknown version 3":  func(h *TreeHead) { h.V = 3 },
			"mac_alg relabelled": func(h *TreeHead) { h.MACAlg = "blake3-keyed" },
		} {
			var h TreeHead
			_ = json.Unmarshal(orig, &h)
			f(&h)
			b, _ := json.Marshal(h)
			_ = os.WriteFile(filepath.Join(dir, treeHeadFilename), b, 0o600)
			if _, err := OpenPinned(dir, testKey(), pins); err == nil {
				t.Errorf("signed=%v %s: read-only open accepted the head", signed, name)
			}
			if _, err := OpenEpoch(dir, testKey(), nil, nil, epoch4); err == nil {
				t.Errorf("signed=%v %s: open accepted the head", signed, name)
			}
		}
		_ = os.WriteFile(filepath.Join(dir, treeHeadFilename), orig, 0o600)
		if _, err := OpenPinned(dir, testKey(), pins); err != nil {
			t.Fatalf("restored head: %v", err)
		}
	}
}

// A BLAKE3 record after the switch: an Epoch 4 export whose leaf for a
// record is the BLAKE3 leaf does not verify, whatever the head says.
func TestEpoch4ExportRejectsBLAKE3Leaf(t *testing.T) {
	dir, sg := t.TempDir(), newTestDevSigner(t)
	s, _ := OpenEpoch(dir, testKey(), sg, nil, epoch4)
	appendE(t, s, 3)
	_ = s.Close()
	x, err := ExportDir(dir, testKey(), Filter{})
	if err != nil {
		t.Fatal(err)
	}
	l := Legacy.LeafHash(x.Entries[1])
	x.LeafHashes[1] = hex.EncodeToString(l[:])
	_, err = VerifyExport(x, []ed25519.PublicKey{sg.PublicKey()}, nil)
	if err == nil || !strings.Contains(err.Error(), "root mismatch") {
		t.Fatalf("BLAKE3 leaf in an epoch 4 export: %v", err)
	}
}

func TestConsistencyAcrossEpochsRefused(t *testing.T) {
	sg := newTestDevSigner(t)
	a, b := t.TempDir(), t.TempDir()
	s, _ := Open(a, testKey(), sg)
	appendE(t, s, 3)
	_ = s.Close()
	s, _ = OpenEpoch(b, testKey(), sg, nil, epoch4)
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
	if err := VerifyConsistency(ha, hb, d, []ed25519.PublicKey{sg.PublicKey()}); !errors.Is(err, ErrEpochMismatch) {
		t.Fatalf("consistency across epochs: %v", err)
	}
}
