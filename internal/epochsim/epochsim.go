// Package epochsim builds an honest Witness log epoch transition, Epoch 5
// (BLAKE3, legacy Ed25519 heads) to Epoch 6 (SHA-256 or SHA-384, v2 heads
// signed Ed25519 + ML-DSA-87), with the operator rotating from its classical
// key to a hybrid key set at the boundary. It uses the real store, record and
// verifier code, for tests and the adversarial suite. Keys are generated per
// scenario, in memory only, for simulation: real operator keys are made on
// the operator's own device (docs/crypto/KEY-ROTATION-RUNBOOK.md).
package epochsim

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"filippo.io/mldsa"

	"github.com/bigblue-r4/kiss-protocol/internal/merkle"
	"github.com/bigblue-r4/kiss-protocol/internal/signer"
	"github.com/bigblue-r4/kiss-protocol/internal/store"
	"github.com/bigblue-r4/kiss-protocol/pkg/logepoch"
)

// Signer is an in-memory Ed25519 signer (internal/signer.Signer): the Epoch 5
// witness key and the classical operator key.
type Signer struct{ Priv ed25519.PrivateKey }

// NewSigner returns a signer with a fresh key.
func NewSigner() Signer {
	_, priv, _ := ed25519.GenerateKey(nil)
	return Signer{priv}
}

func (s Signer) Sign(m []byte) ([]byte, error) { return ed25519.Sign(s.Priv, m), nil }
func (s Signer) PublicKey() ed25519.PublicKey  { return s.Priv.Public().(ed25519.PublicKey) }
func (s Signer) Keys() []ed25519.PublicKey     { return []ed25519.PublicKey{s.PublicKey()} }
func (s Signer) Pins() logepoch.Pins           { return logepoch.EdPins(s.Keys()) }
func (s Signer) Hex() string                   { return hex.EncodeToString(s.PublicKey()) }
func (s Signer) HybridKey() logepoch.HybridKey { return logepoch.HybridKey{Ed25519: s.Priv} }

// Hybrid is an in-memory Ed25519 + ML-DSA-87 key set (signer.Signer and
// signer.PQ): the Epoch 6 witness key and the rotated operator key.
type Hybrid struct {
	Priv ed25519.PrivateKey
	PQ   *mldsa.PrivateKey
}

// NewHybrid returns a fresh hybrid key set.
func NewHybrid() Hybrid {
	_, priv, _ := ed25519.GenerateKey(nil)
	pq, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		panic(err) // only on a broken system random source
	}
	return Hybrid{Priv: priv, PQ: pq}
}

func (h Hybrid) Sign(m []byte) ([]byte, error) { return ed25519.Sign(h.Priv, m), nil }
func (h Hybrid) PublicKey() ed25519.PublicKey  { return h.Priv.Public().(ed25519.PublicKey) }
func (h Hybrid) SignPQ(m []byte, ctx string) ([]byte, error) {
	return h.PQ.Sign(nil, m, &mldsa.Options{Context: ctx})
}
func (h Hybrid) PQPublicKey() *mldsa.PublicKey { return h.PQ.PublicKey() }
func (h Hybrid) Hex() string                   { return hex.EncodeToString(h.PublicKey()) }

// WritePQPub writes the ML-DSA-87 public key as a pin file (hex, as
// witness init writes signing.mldsa87.pub) and returns its path.
func (h Hybrid) WritePQPub(path string) (string, error) {
	return path, os.WriteFile(path, []byte(hex.EncodeToString(h.PQPublicKey().Bytes())+"\n"), 0o644)
}
func (h Hybrid) Pins() logepoch.Pins {
	return logepoch.Pins{Ed25519: []ed25519.PublicKey{h.PublicKey()}, MLDSA87: []*mldsa.PublicKey{h.PQPublicKey()}}
}
func (h Hybrid) HybridKey() logepoch.HybridKey {
	return logepoch.HybridKey{Ed25519: h.Priv, MLDSA87: h.PQ}
}

var _ signer.PQ = Hybrid{}

// Profiles are the two Epoch 6 hash profiles; tests run on both.
var Profiles = []string{logepoch.AlgSHA256, logepoch.AlgSHA384}

// Epoch6 is the default (sha-256) parameter set of the new epoch.
var Epoch6 = Epoch4With(logepoch.AlgSHA256)

// Epoch4With is the Epoch 6 parameter set with hash profile alg.
func Epoch4With(alg string) store.Params {
	a, err := merkle.ParseAlg(alg)
	if err != nil {
		panic(err)
	}
	return store.Params{Epoch: logepoch.FirstSHA256Epoch, Alg: a}
}

// Scenario is one honest transition.
type Scenario struct {
	Alg           string       // the Epoch 6 hash profile
	Params        store.Params // Epoch 6 parameters
	Key           []byte       // log (machine) key, shared by both epochs as on one host
	E3Dir, E4Dir  string
	E3            Signer         // Epoch 5 witness key
	E4            Hybrid         // Epoch 6 witness keys
	Op            Signer         // the operator's classical key, in force until Epoch 6
	NewOp         Hybrid         // the operator's new hybrid keys, from Epoch 6
	EarlierE3Head store.TreeHead // an E3 head from before the end
	FinalE3Head   store.TreeHead // the E3 head the transition closes
	Bundle        logepoch.Bundle
	E3Export      store.Export
	E4Export      store.Export
	BundleAtSize  uint64 // E4 size when the bundle was prepared
}

// Build is BuildProfile with the default sha-256 profile.
func Build(dir string, e3, e4 int) (*Scenario, error) {
	return BuildProfile(dir, logepoch.AlgSHA256, e3, e4)
}

// BuildProfile writes an E3 log of e3 records, closes it, starts an E4 log
// under hash profile alg with the transition record and e4 more records, and
// has the operator sign the bundle: the old classical key and the new hybrid
// key set (the key rotation).
func BuildProfile(dir, alg string, e3, e4 int) (*Scenario, error) {
	s := &Scenario{Alg: alg, Params: Epoch4With(alg), Key: make([]byte, 32),
		E3Dir: filepath.Join(dir, "epoch5"), E4Dir: filepath.Join(dir, "epoch6"),
		E3: NewSigner(), E4: NewHybrid(), Op: NewSigner(), NewOp: NewHybrid()}
	for i := range s.Key {
		s.Key[i] = byte(i + 7)
	}
	l3, err := store.Open(s.E3Dir, s.Key, s.E3)
	if err != nil {
		return nil, err
	}
	for i := 0; i < e3; i++ {
		if err := l3.Append("INFO", "e3_event", "sim", map[string]int{"i": i}); err != nil {
			return nil, err
		}
		if i == e3/2 {
			if s.EarlierE3Head, err = readHead(s.E3Dir); err != nil {
				return nil, err
			}
		}
	}
	_ = l3.Close()
	if s.FinalE3Head, err = readHead(s.E3Dir); err != nil {
		return nil, err
	}

	from, err := logepoch.FromHead(logepoch.FirstSHA256Epoch-1, s.FinalE3Head)
	if err != nil {
		return nil, err
	}
	l4, err := store.OpenEpoch(s.E4Dir, s.Key, s.E4, nil, s.Params)
	if err != nil {
		return nil, err
	}
	t := logepoch.Transition{Type: logepoch.TransitionType, From: from, To: logepoch.To{Epoch: logepoch.FirstSHA256Epoch, Alg: alg}}
	if err := l4.Append("SYSTEM", logepoch.TransitionEvent, logepoch.TransitionSource, t.EntryData()); err != nil {
		return nil, err
	}
	if err := l4.Append("SYSTEM", "genesis", logepoch.TransitionSource, map[string]string{"sim": "genesis"}); err != nil {
		return nil, err
	}
	s.BundleAtSize = l4.LeafCount()
	if s.Bundle, err = Prepare(s.E4Dir, s.Key, s.FinalE3Head); err != nil {
		return nil, err
	}
	if err := s.SignRecord(&s.Bundle.Record); err != nil {
		return nil, err
	}
	for i := 0; i < e4; i++ {
		if err := l4.Append("INFO", "e4_event", "sim", map[string]int{"i": i}); err != nil {
			return nil, err
		}
	}
	_ = l4.Close()
	if s.E3Export, err = store.ExportDir(s.E3Dir, s.Key, store.Filter{}); err != nil {
		return nil, err
	}
	if s.E4Export, err = store.ExportDir(s.E4Dir, s.Key, store.Filter{}); err != nil {
		return nil, err
	}
	return s, nil
}

// SignRecord signs t as the honest operator does at the Epoch 6 boundary:
// the old classical key, and the new hybrid key set.
func (s *Scenario) SignRecord(t *logepoch.Transition) error {
	n := s.NewOp.HybridKey()
	return t.Sign(s.Op.HybridKey(), &n)
}

// Prepare builds the unsigned bundle for the E4 log in dir, as `witness
// epoch prepare` does.
func Prepare(dir string, key []byte, prev store.TreeHead) (logepoch.Bundle, error) {
	x, err := store.ExportDir(dir, key, store.Filter{Sources: []string{logepoch.TransitionSource}})
	if err != nil {
		return logepoch.Bundle{}, err
	}
	p, err := store.HeadParams(x.Head)
	if err != nil {
		return logepoch.Bundle{}, err
	}
	first, err := json.Marshal(x.Entries[0])
	if err != nil {
		return logepoch.Bundle{}, err
	}
	leaves, err := Leaves(x)
	if err != nil {
		return logepoch.Bundle{}, err
	}
	proof, err := p.Alg.Prove(leaves, 0)
	if err != nil {
		return logepoch.Bundle{}, err
	}
	from, err := logepoch.FromHead(p.Epoch-1, prev)
	if err != nil {
		return logepoch.Bundle{}, err
	}
	path := make([]string, len(proof.Path))
	for i, h := range proof.Path {
		path[i] = hex.EncodeToString(h)
	}
	return logepoch.Bundle{
		Format: logepoch.BundleFormat,
		Record: logepoch.Transition{
			Type: logepoch.TransitionType, From: from,
			To: logepoch.To{Epoch: p.Epoch, Alg: p.Alg.String(), FirstLeaf: x.LeafHashes[0],
				SignerKey: x.Head.SignerKey, PQSignerKey: x.Head.PQSignerKey},
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		},
		FirstEntry: string(first), NewHead: x.Head, FirstProof: path,
	}, nil
}

// Leaves decodes an export's leaf hashes.
func Leaves(x store.Export) ([]merkle.Hash, error) {
	out := make([]merkle.Hash, len(x.LeafHashes))
	for i, h := range x.LeafHashes {
		b, err := hex.DecodeString(h)
		if err != nil {
			return nil, fmt.Errorf("leaf %d: %w", i, err)
		}
		out[i] = b
	}
	return out, nil
}

// Keys returns the verifier's pinned keys.
func (s *Scenario) Keys() logepoch.Keys {
	return logepoch.Keys{Operator: s.Op.Keys(), Prev: s.E3.Pins(), New: s.E4.Pins()}
}

// VerifyChain runs the full cross-epoch check (store.VerifyEpochChain).
func (s *Scenario) VerifyChain(e3 store.Export, b logepoch.Bundle, e4 store.Export) error {
	return s.VerifyChainKeys(e3, b, e4, s.Keys())
}

// VerifyChainKeys is VerifyChain with the verifier's keys given.
func (s *Scenario) VerifyChainKeys(e3 store.Export, b logepoch.Bundle, e4 store.Export, k logepoch.Keys) error {
	return store.VerifyEpochChain(e3, k.Prev, b, k, e4, k.New)
}

// HeadSigner is a key that can sign heads: Signer (Ed25519) or Hybrid.
type HeadSigner interface {
	Sign([]byte) ([]byte, error)
	PublicKey() ed25519.PublicKey
}

// SignHead re-signs h (over whatever format h now has) with sg: what an
// attacker holding that witness key can do. A v2 head is signed with both
// keys if sg is Hybrid; with a classical sg its ML-DSA-87 fields are left
// as they are.
func SignHead(h *store.TreeHead, sg HeadSigner) error {
	root, err := h.RootBytes()
	if err != nil {
		return err
	}
	msg := h.SigInput(root)
	sig, _ := sg.Sign(msg)
	h.Signature = hex.EncodeToString(sig)
	h.SignerKey = hex.EncodeToString(sg.PublicKey())
	if hy, ok := sg.(Hybrid); ok && !h.Legacy() {
		pq, err := hy.SignPQ(msg, logepoch.MLDSAContextHead)
		if err != nil {
			return err
		}
		h.SigAlg, h.PQSigAlg = logepoch.SigAlgEd25519, logepoch.PQSigAlgMLDSA87
		h.PQSignature, h.PQSignerKey = hex.EncodeToString(pq), hex.EncodeToString(hy.PQPublicKey().Bytes())
	}
	return nil
}

func readHead(dir string) (store.TreeHead, error) {
	b, err := os.ReadFile(filepath.Join(dir, "tree-head.json"))
	if err != nil {
		return store.TreeHead{}, err
	}
	h, err := logepoch.ParseHead(b)
	if err != nil {
		return h, fmt.Errorf("read head: %w", err)
	}
	return h, nil
}
