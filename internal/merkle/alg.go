package merkle

import (
	"crypto/sha256"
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
	// Used from Epoch 4.
	SHA256
)

// Algorithm identifiers as they appear in tree heads, transition records and
// tagged digests. "sha-256" is the draft's registered name (C7.7.3 requires
// every digest to carry one); "blake3" is ours and is not in the draft's
// registry, which is why it is legacy-only.
const (
	NameBLAKE3 = "blake3"
	NameSHA256 = "sha-256"
)

// String returns the algorithm identifier ("blake3", "sha-256").
func (a Alg) String() string {
	switch a {
	case BLAKE3:
		return NameBLAKE3
	case SHA256:
		return NameSHA256
	}
	return fmt.Sprintf("merkle.Alg(%d)", uint8(a))
}

// Valid reports whether a is a known algorithm.
func (a Alg) Valid() bool { return a == BLAKE3 || a == SHA256 }

// ParseAlg maps an identifier to an Alg. Unknown or empty names are an error:
// a verifier never assumes an algorithm for an unidentified digest (C7.7.3).
func ParseAlg(name string) (Alg, error) {
	switch name {
	case NameBLAKE3:
		return BLAKE3, nil
	case NameSHA256:
		return SHA256, nil
	case "":
		return 0, fmt.Errorf("merkle: no hash algorithm given")
	}
	return 0, fmt.Errorf("merkle: unknown hash algorithm %q", name)
}

// HashLeaf returns the RFC 6962 leaf hash H(0x00 || data).
func (a Alg) HashLeaf(data []byte) [32]byte {
	return a.sum([]byte{leafPrefix}, data)
}

// HashNode returns the RFC 6962 interior node hash H(0x01 || left || right).
func (a Alg) HashNode(left, right [32]byte) [32]byte {
	return a.sum([]byte{nodePrefix}, left[:], right[:])
}

func (a Alg) sum(parts ...[]byte) [32]byte {
	var out [32]byte
	switch a {
	case BLAKE3:
		h := blake3.New(32, nil)
		for _, p := range parts {
			_, _ = h.Write(p) // never fails
		}
		copy(out[:], h.Sum(nil))
	case SHA256:
		h := sha256.New()
		for _, p := range parts {
			_, _ = h.Write(p) // never fails
		}
		copy(out[:], h.Sum(nil))
	default:
		// An invalid Alg is a programming error: every caller gets its Alg
		// from ParseAlg or a constant. Hashing with a guessed function
		// would silently produce a root nobody can verify.
		panic("merkle: hash with invalid algorithm " + a.String())
	}
	return out
}
