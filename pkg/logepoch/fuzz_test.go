package logepoch

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"

	"filippo.io/mldsa"
)

// FuzzVerifyBundle: arbitrary bundle and head bytes never panic the
// transition verifier, and nothing verifies without a pinned operator key.
func FuzzVerifyBundle(f *testing.F) {
	h := `{"size":3,"root":"` + hex32 + `","prev_root":"","ts":"","mac":"","sig":"` + hex32 + hex32 + `","signer_key":"` + hex32 + `"}`
	b, _ := json.Marshal(Bundle{Format: BundleFormat, Record: Transition{Type: TransitionType,
		From: From{Epoch: lastLegacyE, Alg: AlgBLAKE3, Size: 3, Root: hex32, SignerKey: hex32},
		To:   To{Epoch: sha2E, Alg: AlgSHA256, FirstLeaf: hex32, SignerKey: hex32}, Timestamp: "2026-12-01T00:00:00Z",
		Operator: OperatorSig{Key: hex32, Sig: hex32 + hex32}, NewOperator: &OperatorSig{Key: hex32, Sig: hex32 + hex32}}, FirstEntry: `{"seq":1}`, NewHead: Head{V: 2, Epoch: sha2E, Alg: AlgSHA256, Size: 1, Root: hex32}})
	f.Add(b, []byte(h))
	f.Add([]byte(`{}`), []byte(`{}`))
	pub, _, _ := ed25519.GenerateKey(nil)
	pq, _ := mldsa.GenerateKey(mldsa.MLDSA87())
	pins := Pins{Ed25519: []ed25519.PublicKey{pub}, MLDSA87: []*mldsa.PublicKey{pq.PublicKey()}}
	keys := Keys{Operator: pins.Ed25519, OperatorPQ: pins.MLDSA87, Prev: pins, New: pins}
	f.Fuzz(func(t *testing.T, bundle, head []byte) {
		x, err := ParseBundle(bundle)
		if err != nil {
			return
		}
		ph, err := ParseHead(head)
		if err != nil {
			return
		}
		if VerifyBundle(x, ph, keys) == nil {
			t.Fatal("a fuzzed bundle verified under a fresh operator key")
		}
	})
}

const hex32 = "0101010101010101010101010101010101010101010101010101010101010101"
