// Package merkle implements an RFC 6962-style append-only Merkle tree over a
// declared hash algorithm (Alg): SHA-256 for Epoch 4 and later, BLAKE3 for the
// legacy epochs 1–3.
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

import (
	"crypto/sha256"
	"math/bits"
)

const (
	leafPrefix = byte(0x00)
	nodePrefix = byte(0x01)
)

// HashLeaf is BLAKE3.HashLeaf (legacy, epochs ≤3).
func HashLeaf(data []byte) [32]byte { return BLAKE3.HashLeaf(data) }

// HashNode is BLAKE3.HashNode (legacy, epochs ≤3).
func HashNode(left, right [32]byte) [32]byte { return BLAKE3.HashNode(left, right) }

// Root is BLAKE3.Root (legacy, epochs ≤3).
func Root(leaves [][32]byte) [32]byte { return BLAKE3.Root(leaves) }

// Root computes the Merkle root of a slice of leaf hashes. The empty tree's
// root is SHA-256 of the empty string for SHA256 (RFC 6962 §2.1, as pkg/tlog)
// and the zero value for the legacy BLAKE3 tree (unchanged).
func (a Alg) Root(leaves [][32]byte) [32]byte {
	if len(leaves) == 0 && a == SHA256 {
		return sha256.Sum256(nil)
	}
	return a.subtreeRoot(leaves)
}

func (a Alg) subtreeRoot(leaves [][32]byte) [32]byte {
	switch len(leaves) {
	case 0:
		return [32]byte{}
	case 1:
		return leaves[0]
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
