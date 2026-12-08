package logepoch

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"filippo.io/mldsa"

	"github.com/bigblue-r4/kiss-protocol/internal/merkle"
)

// scenario is a 5 → 6 transition built in memory: a signed legacy Epoch 5
// head, an Epoch 6 log of three records under alg whose record 0 is the
// transition record, a hybrid-signed Epoch 6 head, and the operator's old
// classical key rotating to a new hybrid key set.
type scenario struct {
	alg        string
	rec        Transition
	ev         Evidence
	oldOp      HybridKey
	newOp      HybridKey
	prevWitKey ed25519.PrivateKey
	newWit     testHybrid
}

func newScenario(t testing.TB, alg string) *scenario {
	t.Helper()
	s := &scenario{alg: alg}
	oldPub, oldPriv, _ := ed25519.GenerateKey(nil)
	s.prevWitKey = oldPriv
	_, opPriv, _ := ed25519.GenerateKey(nil)
	s.oldOp = HybridKey{Ed25519: opPriv}
	nk := newTestHybrid(t)
	s.newOp = HybridKey{Ed25519: nk.ed, MLDSA87: nk.pq}
	s.newWit = newTestHybrid(t)

	// The old epoch's final head: legacy, Ed25519.
	oldRoot := make([]byte, 32)
	oldRoot[0] = 7
	prev := Head{Size: 10, Root: hex.EncodeToString(oldRoot), SignerKey: hex.EncodeToString(oldPub)}
	prev.Signature = hex.EncodeToString(ed25519.Sign(oldPriv, prev.SigInput(oldRoot)))
	from, err := FromHead(lastLegacyE, prev)
	if err != nil {
		t.Fatal(err)
	}
	s.rec = Transition{Type: TransitionType, From: from, To: To{Epoch: sha2E, Alg: alg}, Timestamp: "2026-12-02T00:00:00Z"}

	// The new log: record 0 states the old head; two more records.
	d, _ := json.Marshal(s.rec.EntryData())
	first := []byte(fmt.Sprintf(`{"seq":1,"event":%q,"source":%q,"data":%s}`, TransitionEvent, TransitionSource, d))
	a, _ := merkle.ParseAlg(alg)
	leaves := []merkle.Hash{a.HashLeaf(first), a.HashLeaf([]byte("genesis")), a.HashLeaf([]byte("r3"))}
	root := a.Root(leaves)
	p, _ := a.Prove(leaves, 0)
	newHead := Head{V: HeadV2, Epoch: sha2E, Alg: alg, Size: 3, Root: hex.EncodeToString(root)}
	s.newWit.signHead(t, &newHead)

	s.rec.To.FirstLeaf = hex.EncodeToString(leaves[0])
	s.rec.To.SignerKey = newHead.SignerKey
	s.rec.To.PQSignerKey = newHead.PQSignerKey
	if err := s.rec.Sign(s.oldOp, &s.newOp); err != nil {
		t.Fatal(err)
	}
	s.ev = Evidence{
		OperatorKeys: []ed25519.PublicKey{opPriv.Public().(ed25519.PublicKey)},
		PrevHead:     prev, PrevKeys: EdPins([]ed25519.PublicKey{oldPub}),
		FirstEntry: first, NewHead: newHead, NewKeys: s.newWit.pins, FirstProof: p.Path,
	}
	return s
}

func TestTransitionBothProfiles(t *testing.T) {
	for _, alg := range profiles {
		t.Run(alg, func(t *testing.T) {
			s := newScenario(t, alg)
			if err := VerifyTransition(s.rec, s.ev); err != nil {
				t.Fatal(err)
			}
			if s.rec.Operator.PQSig != "" || s.rec.NewOperator.PQSig == "" || s.rec.NewOperator.Sig == "" {
				t.Fatal("the Epoch 6 record is old Ed25519 + new Ed25519 + new ML-DSA-87")
			}
			// Pinning the new operator keys out of band.
			pins := &Pins{Ed25519: []ed25519.PublicKey{s.newOp.Ed25519.Public().(ed25519.PublicKey)}, MLDSA87: []*mldsa.PublicKey{s.newOp.MLDSA87.PublicKey()}}
			ev := s.ev
			ev.NewOperator = pins
			if err := VerifyTransition(s.rec, ev); err != nil {
				t.Fatalf("pinned new operator: %v", err)
			}
		})
	}
}

// C and B tamper cases on the transition record: rotation and both halves
// of every hybrid signature.
func TestTransitionHybridTamper(t *testing.T) {
	flip := func(s string) string {
		b, _ := hex.DecodeString(s)
		b[len(b)/3] ^= 1
		return hex.EncodeToString(b)
	}
	for _, alg := range profiles {
		t.Run(alg, func(t *testing.T) {
			s := newScenario(t, alg)
			other := newTestHybrid(t)
			cases := map[string]struct {
				mut  func(*Transition, *Evidence)
				want error
			}{
				"no key rotation at epoch 6": {func(r *Transition, _ *Evidence) {
					r.NewOperator = nil
					_ = r.Sign(s.oldOp, nil)
				}, ErrKeyRotation},
				"new operator ML-DSA-87 sig missing": {func(r *Transition, _ *Evidence) {
					n := *r.NewOperator
					n.PQSig = ""
					r.NewOperator = &n
				}, ErrHybridSig},
				"new operator ML-DSA-87 sig invalid": {func(r *Transition, _ *Evidence) {
					n := *r.NewOperator
					n.PQSig = flip(n.PQSig)
					r.NewOperator = &n
				}, ErrHybridSig},
				"new operator Ed25519 sig invalid": {func(r *Transition, _ *Evidence) {
					n := *r.NewOperator
					n.Sig = flip(n.Sig)
					r.NewOperator = &n
				}, ErrHybridSig},
				"record edited after signing": {func(r *Transition, _ *Evidence) {
					r.Timestamp = "2026-12-03T00:00:00Z"
				}, ErrTransitionSig},
				"new operator Ed25519 sig missing": {func(r *Transition, _ *Evidence) {
					n := *r.NewOperator
					n.Sig = ""
					r.NewOperator = &n
				}, ErrHybridSig},
				"new operator classical only": {func(r *Transition, _ *Evidence) {
					n := *r.NewOperator
					n.PQKey, n.PQSig = "", ""
					r.NewOperator = &n
				}, ErrHybridSig},
				"new operator key is the old key": {func(r *Transition, _ *Evidence) {
					_ = r.Sign(s.oldOp, &HybridKey{Ed25519: s.oldOp.Ed25519, MLDSA87: s.newOp.MLDSA87})
				}, ErrKeyRotation},
				"old operator sig invalid": {func(r *Transition, _ *Evidence) {
					r.Operator.Sig = flip(r.Operator.Sig)
				}, ErrHybridSig},
				"signed by the new key only": {func(r *Transition, _ *Evidence) {
					_ = r.Sign(s.newOp, &s.newOp)
				}, ErrTransitionSig},
				"new operator not the pinned one": {func(_ *Transition, e *Evidence) {
					e.NewOperator = &other.pins
				}, ErrTransitionSig},
				"new head without ML-DSA-87": {func(_ *Transition, e *Evidence) {
					e.NewHead.PQSignature, e.NewHead.PQSigAlg, e.NewHead.PQSignerKey = "", "", ""
				}, ErrHybridSig},
				"new head ML-DSA-87 invalid": {func(_ *Transition, e *Evidence) {
					e.NewHead.PQSignature = flip(e.NewHead.PQSignature)
				}, ErrHybridSig},
				"new head ML-DSA-87 key not pinned": {func(_ *Transition, e *Evidence) {
					e.NewKeys.MLDSA87 = other.pins.MLDSA87
				}, ErrKeyNotPinned},
				"new head ML-DSA-87 by another key": {func(_ *Transition, e *Evidence) {
					other.signHead(t, &e.NewHead)
					e.NewKeys = Pins{Ed25519: append(e.NewKeys.Ed25519, other.pins.Ed25519...), MLDSA87: append(e.NewKeys.MLDSA87, other.pins.MLDSA87...)}
				}, nil},
			}
			for name, c := range cases {
				r, ev := s.rec, s.ev
				if r.NewOperator != nil {
					n := *r.NewOperator
					r.NewOperator = &n
				}
				c.mut(&r, &ev)
				err := VerifyTransition(r, ev)
				if err == nil {
					t.Errorf("%s: accepted", name)
					continue
				}
				if c.want != nil && !errors.Is(err, c.want) {
					t.Errorf("%s: %v, want %v", name, err, c.want)
				}
			}
		})
	}
}

// A: the verifier rejects an algorithm other than the one recorded for the
// epoch: a new head of the other profile, a record relabelled to the other
// profile, a BLAKE3 Epoch 6.
func TestTransitionRecordedAlg(t *testing.T) {
	for _, alg := range profiles {
		s := newScenario(t, alg)
		o := otherProfile(alg)

		ev := s.ev
		h := ev.NewHead
		h.Alg, h.Root = o, strings.Repeat("ab", AlgSize(o))
		s.newWit.signHead(t, &h)
		ev.NewHead = h
		if err := VerifyTransition(s.rec, ev); err == nil {
			t.Errorf("%s: a %s new head accepted", alg, o)
		}

		r := s.rec
		r.To.Alg = o
		if err := VerifyTransition(r, s.ev); err == nil {
			t.Errorf("%s: record relabelled %s accepted", alg, o)
		}
		r = s.rec
		r.To.Alg = AlgBLAKE3
		r.To.FirstLeaf = strings.Repeat("ab", 32)
		_ = r.Sign(s.oldOp, &s.newOp)
		if err := VerifyTransition(r, s.ev); !errors.Is(err, ErrEpochAlg) {
			t.Errorf("%s: BLAKE3 epoch 6: %v", alg, err)
		}
	}
}

// A 6 → 7 transition needs a hybrid operator: the classical key alone, or a
// hybrid key missing its ML-DSA-87 half, is refused.
func TestLaterTransitionNeedsHybridOperator(t *testing.T) {
	s := newScenario(t, AlgSHA384)
	r := s.rec
	r.From = From{Epoch: sha2E, Alg: AlgSHA384, Size: 3, Root: s.ev.NewHead.Root, SignerKey: s.ev.NewHead.SignerKey, PQSignerKey: s.ev.NewHead.PQSignerKey}
	r.To.Epoch = sha2E + 1
	_ = r.Sign(s.oldOp, nil)
	ev := s.ev
	ev.OperatorKeys = append(ev.OperatorKeys, s.newOp.Ed25519.Public().(ed25519.PublicKey))
	ev.OperatorPQKeys = []*mldsa.PublicKey{s.newOp.MLDSA87.PublicKey()}
	if err := VerifyTransition(r, ev); !errors.Is(err, ErrHybridSig) {
		t.Fatalf("classical operator at 6 → 7: %v", err)
	}
	_ = r.Sign(s.newOp, nil)
	r.Operator.PQSig = ""
	if err := VerifyTransition(r, ev); !errors.Is(err, ErrHybridSig) {
		t.Fatalf("hybrid operator without its ML-DSA-87 half: %v", err)
	}
	_ = r.Sign(s.newOp, nil)
	ev.OperatorPQKeys = nil
	if err := VerifyTransition(r, ev); !errors.Is(err, ErrHybridSig) {
		t.Fatalf("hybrid operator with an untrusted ML-DSA-87 key: %v", err)
	}
}

// VerifyInclusion (this package, standard library only) agrees with
// internal/merkle on both profiles.
func TestVerifyInclusionMatchesMerkle(t *testing.T) {
	for _, alg := range profiles {
		a, _ := merkle.ParseAlg(alg)
		for n := 1; n <= 20; n++ {
			leaves := make([]merkle.Hash, n)
			for i := range leaves {
				leaves[i] = a.HashLeaf([]byte{byte(i), byte(n)})
			}
			root := a.Root(leaves)
			for i := 0; i < n; i++ {
				p, _ := a.Prove(leaves, uint64(i))
				if err := VerifyInclusion(alg, root, leaves[i], uint64(i), uint64(n), p.Path); err != nil {
					t.Fatalf("%s n=%d i=%d: %v", alg, n, i, err)
				}
				if err := VerifyInclusion(otherProfile(alg), root, leaves[i], uint64(i), uint64(n), p.Path); err == nil {
					t.Fatalf("%s proof accepted as %s", alg, otherProfile(alg))
				}
				if len(p.Path) > 0 {
					if VerifyInclusion(alg, root, leaves[i], uint64(i), uint64(n), p.Path[1:]) == nil {
						t.Fatal("short proof accepted")
					}
				}
			}
			lh, _ := LeafHash(alg, []byte{0, byte(n)})
			if !merkle.Equal(lh, leaves[0]) {
				t.Fatal("LeafHash differs from merkle")
			}
		}
	}
}
