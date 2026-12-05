package store

import (
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/bigblue-r4/kiss-protocol/pkg/logepoch"

	"github.com/bigblue-r4/kiss-protocol/internal/merkle"
)

// ConsistencyFormat names the JSON consistency-proof document.
const ConsistencyFormat = "harborlight-consistency/1"

// ErrInconsistent means the newer head does not extend the older one: the log
// was rewritten or truncated between the two heads (or the proof is forged).
var ErrInconsistent = errors.New("heads are not consistent")

// ConsistencyDoc is a consistency proof between two tree sizes, in a form a
// third party can check with the two signed heads and the signer's public key.
type ConsistencyDoc struct {
	Format  string   `json:"format"`
	OldSize uint64   `json:"old_size"`
	OldRoot string   `json:"old_root"`
	NewSize uint64   `json:"new_size"`
	NewRoot string   `json:"new_root"`
	Path    []string `json:"path"` // hex hashes, RFC 6962 §2.1.2 order
}

// ConsistencyProof proves that the log's first oldSize records are unchanged
// in the log this store holds (for OpenPinned, the records its head covers).
func (s *Store) ConsistencyProof(oldSize uint64) (ConsistencyDoc, error) {
	s.mu.Lock()
	leaves := append([]merkle.Hash(nil), s.leaves...)
	s.mu.Unlock()
	return ConsistencyFromLeaves(s.p.Alg, leaves, oldSize)
}

// ConsistencyFromLeaves builds the proof from leaf hashes alone (for example
// a mirror's leaf feed), with no access to records or keys. alg is the log's
// tree algorithm (the head's: Params.Alg, from HeadParams).
func ConsistencyFromLeaves(alg merkle.Alg, leaves []merkle.Hash, oldSize uint64) (ConsistencyDoc, error) {
	if !alg.Valid() {
		return ConsistencyDoc{}, errors.New("store: consistency proof needs the log's hash algorithm")
	}
	p, err := alg.ProveConsistency(leaves, oldSize)
	if err != nil {
		return ConsistencyDoc{}, fmt.Errorf("old size %d, log size %d: %w", oldSize, len(leaves), err)
	}
	oldRoot, newRoot := alg.Root(leaves[:oldSize]), alg.Root(leaves)
	d := ConsistencyDoc{
		Format:  ConsistencyFormat,
		OldSize: oldSize,
		OldRoot: hex.EncodeToString(oldRoot[:]),
		NewSize: uint64(len(leaves)),
		NewRoot: hex.EncodeToString(newRoot[:]),
		Path:    make([]string, len(p.Path)),
	}
	for i, h := range p.Path {
		d.Path[i] = hex.EncodeToString(h[:])
	}
	return d, nil
}

// VerifyConsistency checks, with only public material, that newHead extends
// oldHead: both heads must carry a valid signature from a pinned key, and the
// proof must show the old tree is a prefix of the new one. Sizes are bound to
// roots by the head signatures, not by the proof. Both heads must be of the
// same epoch; the proof is checked under that epoch's algorithm. A proof
// across an epoch boundary does not exist: use the transition record
// (pkg/logepoch.VerifyTransition).
func VerifyConsistency(oldHead, newHead TreeHead, d ConsistencyDoc, pins logepoch.Pins) error {
	if d.Format != ConsistencyFormat {
		return fmt.Errorf("unknown consistency proof format %q", d.Format)
	}
	if len(pins.Ed25519) == 0 {
		return errors.New("verify-consistency needs the signer's public key (--pubkey)")
	}
	if oldHead.Size == 0 {
		return errors.New("old head is empty: nothing to be consistent with")
	}
	if d.OldSize != oldHead.Size || d.OldRoot != oldHead.Root {
		return errors.New("proof is for a different old head")
	}
	if d.NewSize != newHead.Size || d.NewRoot != newHead.Root {
		return errors.New("proof is for a different new head")
	}
	op, err := HeadParams(oldHead)
	if err != nil {
		return fmt.Errorf("old head: %w", err)
	}
	np, err := HeadParams(newHead)
	if err != nil {
		return fmt.Errorf("new head: %w", err)
	}
	if op != np {
		return fmt.Errorf("%w: old head is %s, new head is %s: heads of different epochs are joined by a transition record, not a consistency proof", ErrEpochMismatch, op, np)
	}
	oldRoot, err := decodeHash(op.Alg, oldHead.Root)
	if err != nil {
		return fmt.Errorf("old head: %w", err)
	}
	newRoot, err := decodeHash(np.Alg, newHead.Root)
	if err != nil {
		return fmt.Errorf("new head: %w", err)
	}
	if err := verifyHeadSignature(oldHead, oldRoot, pins); err != nil {
		return fmt.Errorf("old head: %w", err)
	}
	if err := verifyHeadSignature(newHead, newRoot, pins); err != nil {
		return fmt.Errorf("new head: %w", err)
	}
	if newHead.Size < oldHead.Size {
		return fmt.Errorf("%w: new head (size %d) is shorter than old head (size %d): log truncated or rolled back", ErrInconsistent, newHead.Size, oldHead.Size)
	}
	p := merkle.ConsistencyProof{OldSize: d.OldSize, NewSize: d.NewSize, Path: make([]merkle.Hash, len(d.Path))}
	for i, h := range d.Path {
		if p.Path[i], err = decodeHash(np.Alg, h); err != nil {
			return fmt.Errorf("proof path %d: %w", i, err)
		}
	}
	if err := np.Alg.VerifyConsistency(oldRoot, newRoot, p); err != nil {
		return fmt.Errorf("%w: %v", ErrInconsistent, err)
	}
	return nil
}

// decodeHash decodes one hash of alg.
func decodeHash(alg merkle.Alg, s string) (merkle.Hash, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != alg.Size() {
		return nil, fmt.Errorf("malformed hash (want %d hex characters)", 2*alg.Size())
	}
	return b, nil
}
