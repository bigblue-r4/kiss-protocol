// Package anchorpolicy decides where a Witness tree head is anchored, and
// over which digest (decision 2026-12-04, W02):
//
//   - a sha-256 profile head may be anchored to a public Rekor, over
//     SHA-256 of its v2 signed input (rekor.WitnessHeadDigest);
//   - a sha-384 profile (CNSA 2.0) head goes to the operator's second
//     witness (D13) by default. Public anchoring of sha-384 heads is off
//     unless the config enables it (anchor_public_sha384); it is then over
//     SHA-384 of the signed input, as a hashedrekord with algorithm
//     "sha384";
//   - a legacy (BLAKE3, Epochs 1–5) head is never anchored.
//
// Hard rule: a sha-384 head is never anchored by a SHA-256 digest. That
// would put a 128-bit-collision commitment in front of a 192-bit tree and
// undo the profile. Decide never produces one, and CheckDigest refuses one
// whatever produced it; every uploader must call CheckDigest.
//
// Nothing here contacts Rekor or a witness.
package anchorpolicy

import (
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"

	"github.com/bigblue-r4/kiss-protocol/pkg/logepoch"
)

// Target is where a head is anchored.
type Target string

const (
	// PublicRekor is a public Rekor instance (Sigstore's).
	PublicRekor Target = "public-rekor"
	// SecondWitness is the operator's second witness (D13, the OptiPlex).
	SecondWitness Target = "second-witness"
)

// Digest algorithm names, as Rekor's hashedrekord spells them.
const (
	DigestSHA256 = "sha256"
	DigestSHA384 = "sha384"
)

// Config is the anchoring part of the witness config.
type Config struct {
	// PublicSHA384 allows public Rekor anchoring of sha-384 heads. Default
	// false: they go to the second witness only.
	PublicSHA384 bool
}

// Decision is where a head goes and, for Rekor, the digest to anchor.
type Decision struct {
	Target    Target
	DigestAlg string // DigestSHA256 or DigestSHA384; empty for SecondWitness
	Digest    []byte // nil for SecondWitness
}

var (
	// ErrNotAnchorable: a legacy, malformed or unknown-profile head.
	ErrNotAnchorable = errors.New("anchorpolicy: head is not anchorable (only well-formed v2 sha-256 or sha-384 heads are)")
	// ErrSHA256OfSHA384 is the hard rule: never anchor a SHA-256 digest of a
	// sha-384 head.
	ErrSHA256OfSHA384 = errors.New("anchorpolicy: a sha-384 head is never anchored by a SHA-256 digest")
	// ErrDigestMismatch: the digest is not the one this package computes for
	// the head under its algorithm.
	ErrDigestMismatch = errors.New("anchorpolicy: digest does not match the head")
)

// Decide applies the policy to h.
func Decide(c Config, h logepoch.Head) (Decision, error) {
	if h.Legacy() || h.CheckFormat() != nil {
		return Decision{}, ErrNotAnchorable
	}
	if root, err := h.RootBytes(); err != nil || len(root) != logepoch.AlgSize(h.Alg) {
		return Decision{}, fmt.Errorf("%w: root is not a %s hash", ErrNotAnchorable, h.Alg)
	}
	var d Decision
	switch h.Alg {
	case logepoch.AlgSHA256:
		dg, err := digest(h, DigestSHA256)
		if err != nil {
			return Decision{}, err
		}
		d = Decision{Target: PublicRekor, DigestAlg: DigestSHA256, Digest: dg}
	case logepoch.AlgSHA384:
		if !c.PublicSHA384 {
			return Decision{Target: SecondWitness}, nil
		}
		dg, err := digest(h, DigestSHA384)
		if err != nil {
			return Decision{}, err
		}
		d = Decision{Target: PublicRekor, DigestAlg: DigestSHA384, Digest: dg}
	default:
		return Decision{}, ErrNotAnchorable
	}
	if err := CheckDigest(h, d.DigestAlg, d.Digest); err != nil {
		return Decision{}, err
	}
	return d, nil
}

// CheckDigest is the gate every uploader passes before sending a digest of
// h anywhere public: the digest algorithm must be the head's profile and the
// digest must be the head's. A SHA-256 digest of a sha-384 head is refused
// (ErrSHA256OfSHA384), as is any 32-byte digest for one.
func CheckDigest(h logepoch.Head, alg string, dg []byte) error {
	if h.Alg == logepoch.AlgSHA384 && (alg != DigestSHA384 || len(dg) != sha512.Size384) {
		return ErrSHA256OfSHA384
	}
	if h.Legacy() || h.CheckFormat() != nil {
		return ErrNotAnchorable
	}
	want, err := digest(h, alg)
	if err != nil {
		return err
	}
	if string(want) != string(dg) {
		return ErrDigestMismatch
	}
	return nil
}

// digest hashes h's v2 signed input (epoch, alg, size, root) with alg, which
// must be the head's own profile.
func digest(h logepoch.Head, alg string) ([]byte, error) {
	root, err := h.RootBytes()
	if err != nil {
		return nil, err
	}
	in := h.SigInput(root)
	switch {
	case alg == DigestSHA256 && h.Alg == logepoch.AlgSHA256:
		s := sha256.Sum256(in)
		return s[:], nil
	case alg == DigestSHA384 && h.Alg == logepoch.AlgSHA384:
		s := sha512.Sum384(in)
		return s[:], nil
	case h.Alg == logepoch.AlgSHA384:
		return nil, ErrSHA256OfSHA384
	}
	return nil, fmt.Errorf("%w: digest %q for a %s head", ErrNotAnchorable, alg, h.Alg)
}
