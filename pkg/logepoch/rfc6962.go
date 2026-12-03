package logepoch

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"hash"
)

// The Epoch 4 tree, as an off-host verifier needs it: RFC 6962 leaf hashing
// and inclusion-proof verification over SHA-256 or SHA-384, written here so
// this package needs nothing outside the standard library to check record 0
// of a new epoch. (internal/merkle is the witness's own tree code; its tests
// compare both against independent oracles.)
//
//	leaf hash: H(0x00 || data)          node hash: H(0x01 || left || right)

func hasher(alg string) func() hash.Hash {
	switch alg {
	case AlgSHA256:
		return sha256.New
	case AlgSHA384:
		return sha512.New384
	}
	return nil
}

// LeafHash is the RFC 6962 leaf hash of data under an Epoch 4 algorithm.
func LeafHash(alg string, data []byte) ([]byte, error) {
	nh := hasher(alg)
	if nh == nil {
		return nil, ErrEpochAlg
	}
	h := nh()
	h.Write([]byte{0x00})
	h.Write(data)
	return h.Sum(nil), nil
}

func nodeHash(nh func() hash.Hash, l, r []byte) []byte {
	h := nh()
	h.Write([]byte{0x01})
	h.Write(l)
	h.Write(r)
	return h.Sum(nil)
}

// VerifyInclusion checks an RFC 6962 inclusion proof (RFC 9162 §2.1.3.2) of
// leaf at index in a tree of size with root, under an Epoch 4 algorithm.
// Every hash must have the algorithm's length.
func VerifyInclusion(alg string, root, leaf []byte, index, size uint64, proof [][]byte) error {
	nh := hasher(alg)
	if nh == nil {
		return ErrEpochAlg
	}
	n := AlgSize(alg)
	if index >= size {
		return errors.New("logepoch: inclusion index out of range")
	}
	if len(root) != n || len(leaf) != n {
		return errors.New("logepoch: inclusion hash of the wrong length")
	}
	fn, sn := index, size-1
	r := leaf
	for _, p := range proof {
		if len(p) != n {
			return errors.New("logepoch: inclusion hash of the wrong length")
		}
		if sn == 0 {
			return errors.New("logepoch: inclusion proof too long")
		}
		if fn&1 == 1 || fn == sn {
			r = nodeHash(nh, p, r)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = nodeHash(nh, r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return errors.New("logepoch: inclusion proof too short")
	}
	if !bytes.Equal(r, root) {
		return errors.New("logepoch: inclusion proof does not match the root")
	}
	return nil
}
