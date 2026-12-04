// Package witnessproof verifies a gate token's commit-wait evidence: that the
// gate's gate_request record for this exact action is in the witness log, under
// a tree head signed by a pinned witness key.
//
// It is split from gateenforce because the legacy witness Merkle tree hashes
// with BLAKE3, which is not in the standard library (docs/gate-arch.md C11).
// From Epoch 4 the tree is SHA-256 or SHA-384 (the log's recorded profile),
// the head records its epoch and algorithm, and it is signed with Ed25519 and
// ML-DSA-87, both required (pkg/logepoch); BLAKE3 is accepted only for a
// legacy head, which is an epoch ≤3 head. A service with no commit-wait
// classes never imports it.
package witnessproof

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"filippo.io/mldsa"

	"github.com/bigblue-r4/kiss-protocol/internal/gate/proto"
	"github.com/bigblue-r4/kiss-protocol/internal/merkle"
	"github.com/bigblue-r4/kiss-protocol/pkg/logepoch"
)

// GateSource is the witness event-feed source the gate's records carry, and
// RequestEvent the event name (the line's kind) of the record that commits a
// request before its token is signed.
const (
	GateSource   = "gate"
	RequestEvent = "gate_request"
)

// MaxLogSize bounds the head size accepted from a token. A witness appending
// a million records a second would need nine years to reach it.
const MaxLogSize = 1 << 48

// New returns a verifier for gateenforce.Config.Witness that accepts heads
// signed by pinned witness keys: an Ed25519 key, and for an Epoch 4 head an
// ML-DSA-87 key as well.
func New(pins logepoch.Pins) (func(proto.Witnessed, string) error, error) {
	if len(pins.Ed25519) == 0 {
		return nil, errors.New("witnessproof: at least one pinned witness key is required")
	}
	keys := logepoch.Pins{
		Ed25519: append([]ed25519.PublicKey(nil), pins.Ed25519...),
		MLDSA87: append([]*mldsa.PublicKey(nil), pins.MLDSA87...),
	}
	return func(w proto.Witnessed, actionHash string) error { return Verify(w, actionHash, keys) }, nil
}

// entry is the part of a witness log entry this package reads.
type entry struct {
	Event  string          `json:"event"`
	Source string          `json:"source"`
	Data   json.RawMessage `json:"data"`
}

// Verify checks w for the action with hash actionHash (hex):
//
//  1. the head is signed by pinned witness keys, over its signed input
//     exactly as the witness signs it (legacy: size_be8 || root, Ed25519;
//     v2: epoch, alg, size, root, Ed25519 and ML-DSA-87);
//  2. w.Entry hashes (RFC 6962 leaf, under the head's algorithm: BLAKE3 for
//     a legacy head, SHA-256 or SHA-384 from Epoch 4) to a leaf that the proof places
//     at w.LeafIndex under the head's root;
//  3. that entry is the gate's own gate_request record, and its action_hash is
//     actionHash.
func Verify(w proto.Witnessed, actionHash string, witnessKeys logepoch.Pins) error {
	root, alg, err := verifyHead(w.Head, witnessKeys)
	if err != nil {
		return err
	}
	// internal/merkle.Verify indexes the path without bounds checks and panics
	// on a short one; a token is attacker-supplied, so check the length here.
	// internal/merkle's split-point loop also never ends for sizes near 2^62,
	// so absurd sizes are refused before anything reaches it.
	if w.Head.Size > MaxLogSize {
		return fmt.Errorf("witnessproof: head size %d exceeds %d", w.Head.Size, uint64(MaxLogSize))
	}
	if w.LeafIndex >= w.Head.Size {
		return fmt.Errorf("witnessproof: leaf %d outside head size %d", w.LeafIndex, w.Head.Size)
	}
	if want := auditPathLen(w.LeafIndex, w.Head.Size); len(w.Proof) != want {
		return fmt.Errorf("witnessproof: proof has %d hashes, leaf %d of %d needs %d", len(w.Proof), w.LeafIndex, w.Head.Size, want)
	}
	path := make([]merkle.Hash, len(w.Proof))
	for i, h := range w.Proof {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != alg.Size() {
			return fmt.Errorf("witnessproof: proof hash %d malformed", i)
		}
		path[i] = b
	}
	leaf := alg.HashLeaf([]byte(w.Entry))
	if err := alg.Verify(root, leaf, merkle.Proof{Index: w.LeafIndex, Size: w.Head.Size, Path: path}); err != nil {
		return fmt.Errorf("witnessproof: %w", err)
	}
	var e entry
	if err := json.Unmarshal([]byte(w.Entry), &e); err != nil {
		return fmt.Errorf("witnessproof: entry: %w", err)
	}
	if e.Source != GateSource || e.Event != RequestEvent {
		return fmt.Errorf("witnessproof: entry is %s/%s, want %s/%s", e.Source, e.Event, GateSource, RequestEvent)
	}
	var d struct {
		ActionHash string `json:"action_hash"`
	}
	if err := json.Unmarshal(e.Data, &d); err != nil {
		return fmt.Errorf("witnessproof: entry data: %w", err)
	}
	if d.ActionHash != actionHash {
		return errors.New("witnessproof: witnessed record is for a different action")
	}
	return nil
}

// auditPathLen is the RFC 6962 audit path length for leaf index of a tree of
// size leaves (size > index): one hash per level of the split the leaf sits under.
func auditPathLen(index, size uint64) int {
	n := 0
	for size > 1 {
		k := uint64(1)
		for k < size-k { // doubling while 2k < size, without overflowing
			k <<= 1
		}
		if index < k {
			size = k
		} else {
			index, size = index-k, size-k
		}
		n++
	}
	return n
}

func verifyHead(h proto.WitnessHead, pins logepoch.Pins) (merkle.Hash, merkle.Alg, error) {
	lh := logepoch.Head{V: h.V, Epoch: h.Epoch, Alg: h.Alg, SigAlg: h.SigAlg, Size: h.Size, Root: h.Root, Signature: h.Sig, SignerKey: h.SignerKey,
		PQSigAlg: h.PQSigAlg, PQSignature: h.PQSig, PQSignerKey: h.PQSignerKey}
	root, err := lh.VerifySignature(pins)
	if err != nil {
		return root, 0, fmt.Errorf("witnessproof: %w", err)
	}
	if lh.Legacy() {
		return root, merkle.BLAKE3, nil // a legacy head is an epoch ≤3 head
	}
	alg, err := merkle.ParseAlg(lh.Alg) // CheckFormat (in VerifySignature) allowed only sha-256 or sha-384
	return root, alg, err
}
