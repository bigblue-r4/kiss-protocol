// Package merkle implements an RFC 6962-style append-only Merkle tree over a
// declared hash algorithm (Alg): SHA-256 for Epoch 6 and later, BLAKE3 for the
// legacy epochs 1–5.
//
// Leaf hash:     H(0x00 || data)
// Internal hash: H(0x01 || left || right)
//
// The methods on Alg are the API. The package-level functions (HashLeaf,
// HashNode, Root, Prove, Verify, ProveConsistency, VerifyConsistency) are the
// legacy BLAKE3 tree, kept for epoch ≤3 code and tests; new code names its Alg.
//
// The split point for a subtree of n leaves is the largest power of 2
// strictly less than n, matching RFC 6962 §2.1.
package merkle

import "math/bits"

const (
	leafPrefix = byte(0x00)
	nodePrefix = byte(0x01)
)

// HashLeaf is BLAKE3.HashLeaf (legacy, epochs ≤3).
func HashLeaf(data []byte) Hash { return BLAKE3.HashLeaf(data) }

// HashNode is BLAKE3.HashNode (legacy, epochs ≤3).
func HashNode(left, right Hash) Hash { return BLAKE3.HashNode(left, right) }

// Root is BLAKE3.Root (legacy, epochs ≤3).
func Root(leaves []Hash) Hash { return BLAKE3.Root(leaves) }

// Root computes the Merkle root of a slice of leaf hashes. The empty tree's
// root is Alg.Empty.
func (a Alg) Root(leaves []Hash) Hash {
	if len(leaves) == 0 {
		return a.Empty()
	}
	return a.subtreeRoot(leaves)
}

func (a Alg) subtreeRoot(leaves []Hash) Hash {
	switch len(leaves) {
	case 0:
		return a.Empty()
	case 1:
		return append(Hash(nil), leaves[0]...) // never alias a caller's leaf
	}
	k := splitPoint(uint64(len(leaves)))
	return a.HashNode(a.subtreeRoot(leaves[:k]), a.subtreeRoot(leaves[k:]))
}

// splitPoint returns the largest power of 2 strictly less than n.
func splitPoint(n uint64) uint64 {
	if n <= 1 {
		return 0
	}
	return uint64(1) << (bits.Len64(n-1) - 1)
}
