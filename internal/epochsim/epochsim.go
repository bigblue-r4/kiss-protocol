// Package epochsim builds an honest Witness log epoch transition, Epoch 3
// (BLAKE3, legacy heads) to Epoch 4 (SHA-256, v2 heads), with the real store,
// record and verifier code, for tests and the adversarial suite. Keys are
// generated per scenario and exist only in memory.
package epochsim

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/bigblue-r4/kiss-protocol/internal/merkle"
	"github.com/bigblue-r4/kiss-protocol/internal/store"
	"github.com/bigblue-r4/kiss-protocol/pkg/logepoch"
)

// Signer is an in-memory Ed25519 signer (internal/signer.Signer).
type Signer struct{ Priv ed25519.PrivateKey }

// NewSigner returns a signer with a fresh key.
func NewSigner() Signer {
	_, priv, _ := ed25519.GenerateKey(nil)
	return Signer{priv}
}

func (s Signer) Sign(m []byte) ([]byte, error) { return ed25519.Sign(s.Priv, m), nil }
func (s Signer) PublicKey() ed25519.PublicKey  { return s.Priv.Public().(ed25519.PublicKey) }
func (s Signer) Pins() []ed25519.PublicKey     { return []ed25519.PublicKey{s.PublicKey()} }
func (s Signer) Hex() string                   { return hex.EncodeToString(s.PublicKey()) }

// Epoch4 is the parameter set of the new epoch.
var Epoch4 = store.Params{Epoch: 4, Alg: merkle.SHA256}

// Scenario is one honest transition.
type Scenario struct {
	Key           []byte // log (machine) key, shared by both epochs as on one host
	E3Dir, E4Dir  string
	E3, E4, Op    Signer
	EarlierE3Head store.TreeHead // an E3 head from before the end
	FinalE3Head   store.TreeHead // the E3 head the transition closes
	Bundle        logepoch.Bundle
	E3Export      store.Export
	E4Export      store.Export
	BundleAtSize  uint64 // E4 size when the bundle was prepared
}

// Build writes an E3 log of e3 records, closes it, starts an E4 log with the
// transition record and e4 more records, and has the operator sign the bundle.
func Build(dir string, e3, e4 int) (*Scenario, error) {
	s := &Scenario{Key: make([]byte, 32), E3Dir: filepath.Join(dir, "epoch3"), E4Dir: filepath.Join(dir, "epoch4"),
		E3: NewSigner(), E4: NewSigner(), Op: NewSigner()}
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

	from, err := logepoch.FromHead(3, s.FinalE3Head)
	if err != nil {
		return nil, err
	}
	l4, err := store.OpenEpoch(s.E4Dir, s.Key, s.E4, nil, Epoch4)
	if err != nil {
		return nil, err
	}
	t := logepoch.Transition{Type: logepoch.TransitionType, From: from, To: logepoch.To{Epoch: 4, Alg: logepoch.AlgSHA256}}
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
	if err := s.Bundle.Record.Sign(s.Op.Priv); err != nil {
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
	leaves := make([][32]byte, len(x.LeafHashes))
	for i, h := range x.LeafHashes {
		b, _ := hex.DecodeString(h)
		copy(leaves[i][:], b)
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
		path[i] = hex.EncodeToString(h[:])
	}
	return logepoch.Bundle{
		Format: logepoch.BundleFormat,
		Record: logepoch.Transition{
			Type: logepoch.TransitionType, From: from,
			To:        logepoch.To{Epoch: p.Epoch, Alg: p.Alg.String(), FirstLeaf: x.LeafHashes[0], SignerKey: x.Head.SignerKey},
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		},
		FirstEntry: string(first), NewHead: x.Head, FirstProof: path,
	}, nil
}

// Keys returns the verifier's pinned keys.
func (s *Scenario) Keys() logepoch.Keys {
	return logepoch.Keys{Operator: s.Op.Pins(), Prev: s.E3.Pins(), New: s.E4.Pins()}
}

// VerifyChain runs the full cross-epoch check (store.VerifyEpochChain).
func (s *Scenario) VerifyChain(e3 store.Export, b logepoch.Bundle, e4 store.Export) error {
	return store.VerifyEpochChain(e3, s.E3.Pins(), b, s.Op.Pins(), e4, s.E4.Pins())
}

// SignHead re-signs h (and recomputes its MAC) with signer, over whatever
// format h now has: what an attacker holding that witness key can do.
func SignHead(h *store.TreeHead, sg Signer) error {
	root, err := h.RootBytes()
	if err != nil {
		return err
	}
	h.Signature = hex.EncodeToString(ed25519.Sign(sg.Priv, h.SigInput(root)))
	h.SignerKey = sg.Hex()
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
