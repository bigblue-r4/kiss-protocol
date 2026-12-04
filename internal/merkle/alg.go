package merkle

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"

	"lukechampine.com/blake3"
)

// Alg is the hash function of one log's Merkle tree. A log declares it once,
// in its tree heads and its epoch parameters (internal/store.Params); nothing
// in this package picks one by default. The zero value is invalid.
type Alg uint8

const (
	// BLAKE3 is the legacy Witness log hash (epochs 1–3). It is kept so those
	// logs stay verifiable; no new log uses it (docs/poc/WP1-HASH-DECISION.md).
	BLAKE3 Alg = iota + 1
	// SHA256 is RFC 6962 SHA-256, the evidence-tree hash of the Proof-of-Control
	// draft (ov-poc-standard 54a7bc6, schema/canonicalization.md "The leaf and
	// the tree": leaf = SHA-256(0x00 || data), node = SHA-256(0x01 || l || r)),
	// and the "sha-256" entry of its hash-alg registry (poc-evidence.cddl:54).
	// Used from Epoch 4: the default profile.
	SHA256
	// SHA384 is the same RFC 6962 tree over SHA-384 (FIPS 180-4), 48-byte
	// hashes: the CNSA 2.0 profile ("sha-384", poc-evidence.cddl:54). A log
	// chooses it at init, from Epoch 4; docs/crypto/CNSA2.md.
	SHA384
)

// Hash is one tree hash: 32 bytes for BLAKE3 and SHA-256, 48 for SHA-384
// (Alg.Size). Verifiers check the length of every hash they are given.
type Hash = []byte

// Algorithm identifiers as they appear in tree heads, transition records and
// tagged digests. "sha-256" is the draft's registered name (C7.7.3 requires
// every digest to carry one); "blake3" is ours and is not in the draft's
// registry, which is why it is legacy-only.
const (
	NameBLAKE3 = "blake3"
	NameSHA256 = "sha-256"
	NameSHA384 = "sha-384"
)

// String returns the algorithm identifier ("blake3", "sha-256").
func (a Alg) String() string {
	switch a {
	case BLAKE3:
		return NameBLAKE3
	case SHA256:
		return NameSHA256
	case SHA384:
		return NameSHA384
	}
	return fmt.Sprintf("merkle.Alg(%d)", uint8(a))
}

// Valid reports whether a is a known algorithm.
func (a Alg) Valid() bool { return a == BLAKE3 || a == SHA256 || a == SHA384 }

// Size is the length in bytes of a's hashes.
func (a Alg) Size() int {
	switch a {
	case BLAKE3, SHA256:
		return 32
	case SHA384:
		return 48
	}
	panic("merkle: size of invalid algorithm " + a.String())
}

// checkLen reports whether every h is one of a's hashes by length.
func (a Alg) checkLen(hs ...Hash) bool {
	for _, h := range hs {
		if len(h) != a.Size() {
			return false
		}
	}
	return true
}

// Equal reports whether two hashes are equal (lengths included).
func Equal(x, y Hash) bool { return bytes.Equal(x, y) }

// ParseAlg maps an identifier to an Alg. Unknown or empty names are an error:
// a verifier never assumes an algorithm for an unidentified digest (C7.7.3).
func ParseAlg(name string) (Alg, error) {
	switch name {
	case NameBLAKE3:
		return BLAKE3, nil
	case NameSHA256:
		return SHA256, nil
	case NameSHA384:
		return SHA384, nil
	case "":
		return 0, fmt.Errorf("merkle: no hash algorithm given")
	}
	return 0, fmt.Errorf("merkle: unknown hash algorithm %q", name)
}

// HashLeaf returns the RFC 6962 leaf hash H(0x00 || data).
func (a Alg) HashLeaf(data []byte) Hash {
	return a.sum([]byte{leafPrefix}, data)
}

// HashNode returns the RFC 6962 interior node hash H(0x01 || left || right).
func (a Alg) HashNode(left, right Hash) Hash {
	return a.sum([]byte{nodePrefix}, left, right)
}

func (a Alg) sum(parts ...[]byte) Hash {
	var h interface {
		Write([]byte) (int, error)
		Sum([]byte) []byte
	}
	switch a {
	case BLAKE3:
		h = blake3.New(32, nil)
	case SHA256:
		h = sha256.New()
	case SHA384:
		h = sha512.New384()
	default:
		// An invalid Alg is a programming error: every caller gets its Alg
		// from ParseAlg or a constant. Hashing with a guessed function
		// would silently produce a root nobody can verify.
		panic("merkle: hash with invalid algorithm " + a.String())
	}
	for _, p := range parts {
		_, _ = h.Write(p) // never fails
	}
	return h.Sum(make([]byte, 0, 48))
}

// Empty is the root of the tree with no leaves: H("") for the SHA-2 trees
// (RFC 6962 §2.1, as pkg/tlog), and 32 zero bytes for the legacy BLAKE3 tree
// (unchanged).
func (a Alg) Empty() Hash {
	switch a {
	case SHA256:
		s := sha256.Sum256(nil)
		return s[:]
	case SHA384:
		s := sha512.Sum384(nil)
		return s[:]
	}
	return make(Hash, a.Size())
}
