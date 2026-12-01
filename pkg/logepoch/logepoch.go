// Package logepoch defines the Witness log's epochs: which hash algorithm each
// epoch's Merkle tree uses, the signed tree-head formats, and the signed
// epoch-transition record that joins the last head of one epoch to the first
// record of the next.
//
// Epochs 1–3 hash with BLAKE3 (legacy). From Epoch 4 the tree is RFC 6962
// SHA-256, the evidence tree of the Proof-of-Control draft (ov-poc-standard
// 54a7bc6, schema/canonicalization.md "The leaf and the tree"). The decision
// and the reasons are in docs/poc/WP1-HASH-DECISION.md.
//
// The package uses the standard library only (and pkg/tlog, which does too),
// so an off-host verifier can check a transition without the witness's
// BLAKE3 code: checking an Epoch 3 head needs only its Ed25519 signature,
// never a BLAKE3 recomputation.
package logepoch

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// Algorithm identifiers, as written in heads and records. "sha-256" is the
// draft's registered name (schema/poc-evidence.cddl:54); "blake3" is not in
// that registry, so it is accepted for the legacy epochs only.
const (
	AlgBLAKE3 = "blake3"
	AlgSHA256 = "sha-256"
)

// Signature and MAC algorithm identifiers of a v2 head (C7.7.3: every digest
// and signature carries one). Legacy heads carry none.
const (
	SigAlgEd25519    = "ed25519"
	MACAlgHMACSHA256 = "hmac-sha-256"
)

// FirstSHA256Epoch is the first epoch whose tree is SHA-256.
const FirstSHA256Epoch = 4

// HeadV2 is the version of a tree head that records its epoch and algorithm.
// A head with no version (v1) is the legacy format of epochs 1–3.
const HeadV2 = 2

// Errors a verifier can test for.
var (
	ErrEpochAlg        = errors.New("logepoch: hash algorithm not allowed for this epoch")
	ErrEpochUndeclared = errors.New("logepoch: epoch not declared")
	ErrHeadFormat      = errors.New("logepoch: tree head format does not match its epoch")
)

// CheckEpochAlg enforces the one rule this package exists for: BLAKE3 for
// epochs 1–3 only, SHA-256 from Epoch 4. No algorithm is assumed: an empty
// or unknown name is rejected (C7.7.3), and so is epoch 0.
func CheckEpochAlg(epoch uint64, alg string) error {
	switch {
	case epoch == 0:
		return ErrEpochUndeclared
	case alg != AlgBLAKE3 && alg != AlgSHA256:
		return fmt.Errorf("%w: unknown algorithm %q at epoch %d", ErrEpochAlg, alg, epoch)
	case epoch < FirstSHA256Epoch && alg != AlgBLAKE3:
		return fmt.Errorf("%w: epoch %d is a legacy epoch and must use %s, not %s", ErrEpochAlg, epoch, AlgBLAKE3, alg)
	case epoch >= FirstSHA256Epoch && alg != AlgSHA256:
		return fmt.Errorf("%w: epoch %d must use %s, not %s", ErrEpochAlg, epoch, AlgSHA256, alg)
	}
	return nil
}

// Head is a Witness tree head as written to tree-head.json. V, Epoch, Alg,
// MACAlg and SigAlg are empty in the legacy format; from Epoch 4 V, Epoch and
// Alg are required, MACAlg with a MAC and SigAlg with a signature.
type Head struct {
	V         int    `json:"v,omitempty"`
	Epoch     uint64 `json:"epoch,omitempty"`
	Alg       string `json:"alg,omitempty"` // tree hash
	Size      uint64 `json:"size"`
	Root      string `json:"root"`
	PrevRoot  string `json:"prev_root"`
	Timestamp string `json:"ts"`
	MACAlg    string `json:"mac_alg,omitempty"`
	MAC       string `json:"mac"`
	SigAlg    string `json:"sig_alg,omitempty"`
	Signature string `json:"sig,omitempty"`
	SignerKey string `json:"signer_key,omitempty"`
}

// Legacy reports whether h is in the legacy (v1) format: no version, epoch or
// algorithm. A legacy head is a BLAKE3 head of an epoch ≤3.
func (h Head) Legacy() bool {
	return h.V == 0 && h.Epoch == 0 && h.Alg == "" && h.MACAlg == "" && h.SigAlg == ""
}

// CheckFormat checks that the head's format and declared parameters agree:
// a legacy head carries none; a v2 head carries an epoch ≥4 and SHA-256.
// A v2 head for a legacy epoch is refused: no writer makes one, and a
// verifier that took it would let a BLAKE3 tree in under the new format.
func (h Head) CheckFormat() error {
	if h.Legacy() {
		return nil
	}
	if h.V != HeadV2 {
		return fmt.Errorf("%w: version %d", ErrHeadFormat, h.V)
	}
	if h.Epoch < FirstSHA256Epoch {
		return fmt.Errorf("%w: a v2 head is for epoch %d or later, this one says %d", ErrHeadFormat, FirstSHA256Epoch, h.Epoch)
	}
	// The MAC and signature algorithms are named, never assumed: a v2 head
	// with a MAC names hmac-sha-256, one with a signature names ed25519.
	if (h.MAC != "") != (h.MACAlg != "") || h.MACAlg != "" && h.MACAlg != MACAlgHMACSHA256 {
		return fmt.Errorf("%w: mac_alg %q", ErrHeadFormat, h.MACAlg)
	}
	if (h.Signature != "") != (h.SigAlg != "") || h.SigAlg != "" && h.SigAlg != SigAlgEd25519 {
		return fmt.Errorf("%w: sig_alg %q", ErrHeadFormat, h.SigAlg)
	}
	return CheckEpochAlg(h.Epoch, h.Alg)
}

// sigDomainV2 separates v2 head signatures from every other message the
// witness key signs, including legacy heads: a v2 signature can never be
// replayed as a legacy one (which would hide the algorithm) or back.
const sigDomainV2 = "kiss-witness-tree-head/v2\n"

// SigInputV1 is the legacy signed message: size_be8 || root.
func SigInputV1(size uint64, root [32]byte) []byte {
	b := binary.BigEndian.AppendUint64(make([]byte, 0, 40), size)
	return append(b, root[:]...)
}

// SigInputV2 is the v2 signed message:
//
//	"kiss-witness-tree-head/v2\n" || epoch_be8 || len(alg)_u8 || alg || size_be8 || root
func SigInputV2(epoch uint64, alg string, size uint64, root [32]byte) []byte {
	b := append(make([]byte, 0, len(sigDomainV2)+8+1+len(alg)+8+32), sigDomainV2...)
	b = binary.BigEndian.AppendUint64(b, epoch)
	b = append(b, byte(len(alg)))
	b = append(b, alg...)
	b = binary.BigEndian.AppendUint64(b, size)
	return append(b, root[:]...)
}

// SigInput returns the message h's signature covers, for h's format.
func (h Head) SigInput(root [32]byte) []byte {
	if h.Legacy() {
		return SigInputV1(h.Size, root)
	}
	return SigInputV2(h.Epoch, h.Alg, h.Size, root)
}

// RootBytes decodes the head's root.
func (h Head) RootBytes() ([32]byte, error) {
	return decode32(h.Root, "root")
}

// VerifySignature checks the head's format and its Ed25519 signature, and
// that the signer is one of pins. It returns the root. It does not recompute
// the root: that needs the leaves (and, for a legacy head, BLAKE3).
func (h Head) VerifySignature(pins []ed25519.PublicKey) ([32]byte, error) {
	if err := h.CheckFormat(); err != nil {
		return [32]byte{}, err
	}
	root, err := h.RootBytes()
	if err != nil {
		return root, err
	}
	pub, err := hex.DecodeString(h.SignerKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return root, errors.New("logepoch: head signer_key malformed")
	}
	if !keyIn(pub, pins) {
		return root, fmt.Errorf("logepoch: head signed by %s, which is not a pinned key", h.SignerKey)
	}
	sig, err := hex.DecodeString(h.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return root, errors.New("logepoch: head signature missing or malformed")
	}
	if !ed25519.Verify(pub, h.SigInput(root), sig) {
		return root, errors.New("logepoch: head signature does not verify")
	}
	return root, nil
}

func decode32(s, what string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("logepoch: %s is not 32 bytes of hex", what)
	}
	copy(out[:], b)
	return out, nil
}

func keyIn(pub []byte, keys []ed25519.PublicKey) bool {
	for _, k := range keys {
		if len(k) == len(pub) && string(k) == string(pub) {
			return true
		}
	}
	return false
}
