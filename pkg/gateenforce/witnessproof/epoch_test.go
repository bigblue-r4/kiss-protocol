package witnessproof_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/bigblue-r4/kiss-protocol/internal/gate/proto"
	"github.com/bigblue-r4/kiss-protocol/internal/merkle"
	"github.com/bigblue-r4/kiss-protocol/internal/store"
	"github.com/bigblue-r4/kiss-protocol/pkg/gateenforce/witnessproof"
	"github.com/bigblue-r4/kiss-protocol/pkg/logepoch"
)

// Commit-wait evidence from an Epoch 4 (SHA-256, v2 head) witness log.
func TestVerifyEpoch4(t *testing.T) {
	wk := newSigner(5)
	pins := []ed25519.PublicKey{wk.PublicKey()}
	dir, key := t.TempDir(), make([]byte, 32)
	s, err := store.OpenEpoch(dir, key, wk, nil, store.Params{Epoch: 4, Alg: merkle.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	h, _ := proto.ActionHashHex(request())
	_ = s.Append("INFO", "daemon_start", "witness", nil)
	_ = s.Append("INFO", "gate_request", "gate", map[string]string{"kind": "gate_request", "action_hash": h})
	for i := 0; i < 7; i++ { // enough records that the path has interior nodes
		_ = s.Append("INFO", "drift_clean", "drift", map[string]int{"i": i})
	}
	_ = s.Close()
	x, err := store.ExportDir(dir, key, store.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	leaves := make([][32]byte, len(x.LeafHashes))
	for j, lh := range x.LeafHashes {
		b, _ := hex.DecodeString(lh)
		copy(leaves[j][:], b)
	}
	witnessed := func(alg merkle.Alg) proto.Witnessed {
		p, err := alg.Prove(leaves, 1)
		if err != nil {
			t.Fatal(err)
		}
		entry, _ := json.Marshal(x.Entries[1])
		path := make([]string, len(p.Path))
		for j, hh := range p.Path {
			path[j] = hex.EncodeToString(hh[:])
		}
		return proto.Witnessed{
			Head: proto.WitnessHead{V: x.Head.V, Epoch: x.Head.Epoch, Alg: x.Head.Alg, SigAlg: x.Head.SigAlg,
				Size: x.Head.Size, Root: x.Head.Root, Sig: x.Head.Signature, SignerKey: x.Head.SignerKey},
			LeafIndex: 1, Entry: string(entry), Proof: path,
		}
	}
	if a, b := witnessed(merkle.SHA256), witnessed(merkle.BLAKE3); a.Proof[1] == b.Proof[1] {
		t.Fatal("test log too small: the BLAKE3 and SHA-256 paths coincide")
	}
	w := witnessed(merkle.SHA256)
	if w.Head.Alg != logepoch.AlgSHA256 || w.Head.Epoch != 4 {
		t.Fatalf("head is not an epoch 4 head: %+v", w.Head)
	}
	if err := witnessproof.Verify(w, h, pins); err != nil {
		t.Fatalf("genuine epoch 4 evidence refused: %v", err)
	}
	// The token form keeps its one canonical encoding with the new fields.
	tok := proto.Token{Witnessed: &w}
	b, _ := json.Marshal(tok)
	var back proto.Token
	if err := json.Unmarshal(b, &back); err != nil || back.Witnessed.Head != w.Head {
		t.Fatalf("witnessed head does not round-trip: %v", err)
	}

	bad := map[string]func(w *proto.Witnessed){
		"alg relabelled blake3":    func(w *proto.Witnessed) { w.Head.Alg = logepoch.AlgBLAKE3 },
		"epoch relabelled 5":       func(w *proto.Witnessed) { w.Head.Epoch = 5 },
		"v2 fields stripped":       func(w *proto.Witnessed) { w.Head.V, w.Head.Epoch, w.Head.Alg, w.Head.SigAlg = 0, 0, "", "" },
		"epoch 3 under v2":         func(w *proto.Witnessed) { w.Head.Epoch = 3 },
		"sig_alg missing":          func(w *proto.Witnessed) { w.Head.SigAlg = "" },
		"sig_alg not ed25519":      func(w *proto.Witnessed) { w.Head.SigAlg = "ecdsa-p256" },
		"proof computed in blake3": func(w *proto.Witnessed) { *w = witnessed(merkle.BLAKE3) },
	}
	for name, f := range bad {
		w := witnessed(merkle.SHA256)
		f(&w)
		if err := witnessproof.Verify(w, h, pins); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
