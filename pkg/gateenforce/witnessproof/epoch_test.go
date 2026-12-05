package witnessproof_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"testing"

	"filippo.io/mldsa"

	"github.com/bigblue-r4/kiss-protocol/internal/gate/proto"
	"github.com/bigblue-r4/kiss-protocol/internal/merkle"
	"github.com/bigblue-r4/kiss-protocol/internal/signer"
	"github.com/bigblue-r4/kiss-protocol/internal/store"
	"github.com/bigblue-r4/kiss-protocol/pkg/gateenforce/witnessproof"
	"github.com/bigblue-r4/kiss-protocol/pkg/logepoch"
)

func hybridSigner(t *testing.T, seed byte) *signer.Hybrid {
	t.Helper()
	pq, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	k, _ := signer.NewMLDSA87FromKey(pq)
	return signer.NewHybrid(newSigner(seed), k)
}

// Commit-wait evidence from an Epoch 6 (v2 head, Ed25519 + ML-DSA-87)
// witness log, on both hash profiles.
func TestVerifyEpoch6(t *testing.T) {
	for _, a := range []merkle.Alg{merkle.SHA256, merkle.SHA384} {
		t.Run(a.String(), func(t *testing.T) { testVerifyEpoch6(t, a) })
	}
}

func testVerifyEpoch6(t *testing.T, alg merkle.Alg) {
	wk := hybridSigner(t, 5)
	pins := logepoch.Pins{Ed25519: []ed25519.PublicKey{wk.PublicKey()}, MLDSA87: []*mldsa.PublicKey{wk.PQPublicKey()}}
	dir, key := t.TempDir(), make([]byte, 32)
	s, err := store.OpenEpoch(dir, key, wk, nil, store.Params{Epoch: logepoch.FirstSHA256Epoch, Alg: alg})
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
	leaves := make([]merkle.Hash, len(x.LeafHashes))
	for j, lh := range x.LeafHashes {
		leaves[j], _ = hex.DecodeString(lh)
	}
	witnessed := func(pa merkle.Alg) proto.Witnessed {
		p, err := pa.Prove(leaves, 1)
		if err != nil {
			t.Fatal(err)
		}
		entry, _ := json.Marshal(x.Entries[1])
		path := make([]string, len(p.Path))
		for j, hh := range p.Path {
			path[j] = hex.EncodeToString(hh)
		}
		return proto.Witnessed{
			Head: proto.WitnessHead{V: x.Head.V, Epoch: x.Head.Epoch, Alg: x.Head.Alg, SigAlg: x.Head.SigAlg,
				Size: x.Head.Size, Root: x.Head.Root, Sig: x.Head.Signature, SignerKey: x.Head.SignerKey,
				PQSigAlg: x.Head.PQSigAlg, PQSig: x.Head.PQSignature, PQSignerKey: x.Head.PQSignerKey},
			LeafIndex: 1, Entry: string(entry), Proof: path,
		}
	}
	if a, b := witnessed(alg), witnessed(merkle.BLAKE3); a.Proof[1] == b.Proof[1] {
		t.Fatal("test log too small: the BLAKE3 and Epoch 6 paths coincide")
	}
	w := witnessed(alg)
	if w.Head.Alg != alg.String() || w.Head.Epoch != logepoch.FirstSHA256Epoch || w.Head.PQSig == "" {
		t.Fatalf("head is not a hybrid epoch 6 head: %+v", w.Head.Alg)
	}
	if err := witnessproof.Verify(w, h, pins); err != nil {
		t.Fatalf("genuine epoch 6 evidence refused: %v", err)
	}
	// The token form keeps its one canonical encoding with the new fields.
	tok := proto.Token{Witnessed: &w}
	b, _ := json.Marshal(tok)
	var back proto.Token
	if err := json.Unmarshal(b, &back); err != nil || back.Witnessed.Head != w.Head {
		t.Fatalf("witnessed head does not round-trip: %v", err)
	}
	other := hybridSigner(t, 6)
	otherAlg := merkle.SHA384
	if alg == merkle.SHA384 {
		otherAlg = merkle.SHA256
	}
	flip := func(s string) string {
		b, _ := hex.DecodeString(s)
		b[len(b)/2] ^= 1
		return hex.EncodeToString(b)
	}

	bad := map[string]func(w *proto.Witnessed){
		"alg relabelled blake3":    func(w *proto.Witnessed) { w.Head.Alg = logepoch.AlgBLAKE3 },
		"alg relabelled other":     func(w *proto.Witnessed) { w.Head.Alg = otherAlg.String() },
		"epoch relabelled 5":       func(w *proto.Witnessed) { w.Head.Epoch = logepoch.FirstSHA256Epoch + 1 },
		"v2 fields stripped":       func(w *proto.Witnessed) { w.Head.V, w.Head.Epoch, w.Head.Alg, w.Head.SigAlg = 0, 0, "", "" },
		"epoch 5 under v2":         func(w *proto.Witnessed) { w.Head.Epoch = logepoch.FirstSHA256Epoch - 1 },
		"sig_alg missing":          func(w *proto.Witnessed) { w.Head.SigAlg = "" },
		"sig_alg not ed25519":      func(w *proto.Witnessed) { w.Head.SigAlg = "ecdsa-p256" },
		"proof computed in blake3": func(w *proto.Witnessed) { *w = witnessed(merkle.BLAKE3) },
		"ml-dsa-87 stripped": func(w *proto.Witnessed) {
			w.Head.PQSigAlg, w.Head.PQSig, w.Head.PQSignerKey = "", "", ""
		},
		"ml-dsa-87 invalid": func(w *proto.Witnessed) { w.Head.PQSig = flip(w.Head.PQSig) },
		"ed25519 invalid":   func(w *proto.Witnessed) { w.Head.Sig = flip(w.Head.Sig) },
		"ml-dsa-87 by another key": func(w *proto.Witnessed) {
			root, _ := hex.DecodeString(w.Head.Root)
			msg := logepoch.SigInputV2(w.Head.Epoch, w.Head.Alg, w.Head.Size, root)
			sig, _ := other.SignPQ(msg, logepoch.MLDSAContextHead)
			w.Head.PQSig, w.Head.PQSignerKey = hex.EncodeToString(sig), hex.EncodeToString(other.PQPublicKey().Bytes())
		},
	}
	for name, f := range bad {
		w := witnessed(alg)
		f(&w)
		if err := witnessproof.Verify(w, h, pins); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Ed25519 pins alone never verify an Epoch 6 head.
	if err := witnessproof.Verify(witnessed(alg), h, logepoch.EdPins(pins.Ed25519)); err == nil {
		t.Error("epoch 6 evidence verified with the Ed25519 key alone")
	}
}
