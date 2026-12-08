package merkle

import (
	"encoding/json"
	"errors"
)

// Proof is an inclusion proof for one leaf in a Merkle tree.
type Proof struct {
	Index uint64 `json:"index"` // 0-based leaf index
	Size  uint64 `json:"size"`  // total leaves when proof was generated
	Path  []Hash `json:"path"`  // sibling hashes, leaf-to-root order
}

// Prove is BLAKE3.Prove (legacy, epochs ≤3).
func Prove(leaves []Hash, index uint64) (Proof, error) { return BLAKE3.Prove(leaves, index) }

// Verify is BLAKE3.Verify (legacy, epochs ≤3).
func Verify(root Hash, leafHash Hash, proof Proof) error {
	return BLAKE3.Verify(root, leafHash, proof)
}

// Prove generates an inclusion proof for the leaf at index.
func (a Alg) Prove(leaves []Hash, index uint64) (Proof, error) {
	n := uint64(len(leaves))
	if n == 0 || index >= n {
		return Proof{}, errors.New("merkle: index out of range")
	}
	return Proof{
		Index: index,
		Size:  n,
		Path:  a.auditPath(leaves, index, n),
	}, nil
}

// Verify checks that leafHash is the leaf at proof.Index in the tree with root.
func (a Alg) Verify(root Hash, leafHash Hash, proof Proof) error {
	if proof.Size == 0 {
		return errors.New("merkle: empty proof")
	}
	if proof.Index >= proof.Size {
		return errors.New("merkle: index out of range in proof")
	}
	// Check the exact path length before recompute indexes it. Use unsigned
	// sizes throughout so untrusted proofs can span the full uint64 range.
	index, size, depth := proof.Index, proof.Size, 0
	for size > 1 {
		k := splitPoint(size)
		if index < k {
			size = k
		} else {
			index -= k
			size -= k
		}
		depth++
	}
	if len(proof.Path) != depth {
		return errors.New("merkle: invalid proof path length")
	}
	if !a.checkLen(root, leafHash) || !a.checkLen(proof.Path...) {
		return errors.New("merkle: proof hash of the wrong length for " + a.String())
	}
	if !Equal(a.recompute(leafHash, proof.Index, proof.Size, proof.Path), root) {
		return errors.New("merkle: inclusion proof does not match root")
	}
	return nil
}

// auditPath returns the sibling hashes needed to reconstruct the root
// from the leaf at index, ordered from the leaf's level up to the root.
func (a Alg) auditPath(leaves []Hash, index, n uint64) []Hash {
	if n == 1 {
		return nil
	}
	k := splitPoint(n)
	if index < k {
		sibling := a.subtreeRoot(leaves[k:])
		return append(a.auditPath(leaves[:k], index, k), sibling)
	}
	sibling := a.subtreeRoot(leaves[:k])
	return append(a.auditPath(leaves[k:], index-k, n-k), sibling)
}

// recompute reconstructs the root from a leaf hash and its audit path.
// path is in leaf-to-root order, so the outermost sibling is last.
// We recurse top-down, consuming path from the back.
func (a Alg) recompute(h Hash, index, size uint64, path []Hash) Hash {
	if size == 1 {
		return h
	}
	k := splitPoint(size)
	outer := path[len(path)-1]
	inner := path[:len(path)-1]
	if index < k {
		return a.HashNode(a.recompute(h, index, k, inner), outer)
	}
	return a.HashNode(outer, a.recompute(h, index-k, size-k, inner))
}

// proofJSON keeps the JSON form proofs had when hashes were [32]byte: each
// hash an array of byte values, so `witness prove` output for a legacy log is
// unchanged by the move to variable-length (SHA-384) hashes.
type proofJSON struct {
	Index uint64    `json:"index"`
	Size  uint64    `json:"size"`
	Path  []byteArr `json:"path"`
}

type byteArr []byte

func (b byteArr) MarshalJSON() ([]byte, error) {
	out := make([]int, len(b))
	for i, v := range b {
		out[i] = int(v)
	}
	return json.Marshal(out)
}

func (b *byteArr) UnmarshalJSON(data []byte) error {
	var in []int
	if err := json.Unmarshal(data, &in); err != nil {
		return err
	}
	*b = make([]byte, len(in))
	for i, v := range in {
		if v < 0 || v > 255 {
			return errors.New("merkle: proof hash byte out of range")
		}
		(*b)[i] = byte(v)
	}
	return nil
}

// MarshalJSON encodes the path as arrays of byte values (see proofJSON).
func (p Proof) MarshalJSON() ([]byte, error) {
	j := proofJSON{Index: p.Index, Size: p.Size, Path: make([]byteArr, len(p.Path))}
	for i, h := range p.Path {
		j.Path[i] = byteArr(h)
	}
	return json.Marshal(j)
}

// UnmarshalJSON decodes what MarshalJSON writes.
func (p *Proof) UnmarshalJSON(data []byte) error {
	var j proofJSON
	if err := json.Unmarshal(data, &j); err != nil {
		return err
	}
	p.Index, p.Size, p.Path = j.Index, j.Size, make([]Hash, len(j.Path))
	for i, h := range j.Path {
		p.Path[i] = Hash(h)
	}
	return nil
}
