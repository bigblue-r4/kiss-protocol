// Package logepoch defines the Witness log's epochs: which hash algorithm each
// epoch's Merkle tree uses, the signed tree-head formats, and the signed
// epoch-transition record that joins the last head of one epoch to the first
// record of the next.
//
// Epochs 1–3 hash with BLAKE3 (legacy) and sign with Ed25519. From Epoch 4 a
// log chooses one of two hash profiles at init and records it in every head:
//
//   - "sha-256" (default): the RFC 6962 SHA-256 evidence tree of the
//     Proof-of-Control draft (ov-poc-standard 54a7bc6, schema/canonicalization.md
//     "The leaf and the tree");
//   - "sha-384": the same tree over SHA-384, the CNSA 2.0 profile.
//
// Every Epoch 4 head is signed twice, Ed25519 and ML-DSA-87 (FIPS 204), and a
// verifier requires both. The decisions and reasons are in
// docs/poc/WP1-HASH-DECISION.md and docs/crypto/CNSA2.md.
//
// The package uses the standard library only, plus filippo.io/mldsa (the
// standard library's own ML-DSA, published as a module until crypto/mldsa
// ships in Go 1.27; docs/crypto/CNSA2.md), so an off-host verifier can check
// a transition without the witness's BLAKE3 code: checking an Epoch 3 head
// needs only its Ed25519 signature, never a BLAKE3 recomputation.
package logepoch

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"filippo.io/mldsa"
)

// Algorithm identifiers, as written in heads and records. "sha-256" and
// "sha-384" are the draft's registered names (schema/poc-evidence.cddl:54);
// "blake3" is not in that registry, so it is accepted for the legacy epochs
// only.
const (
	AlgBLAKE3 = "blake3"
	AlgSHA256 = "sha-256"
	AlgSHA384 = "sha-384"
)

// Signature and MAC algorithm identifiers of a v2 head (C7.7.3: every digest
// and signature carries one). Legacy heads carry none.
const (
	SigAlgEd25519    = "ed25519"
	PQSigAlgMLDSA87  = "ml-dsa-87"
	MACAlgHMACSHA256 = "hmac-sha-256"
	MACAlgHMACSHA384 = "hmac-sha-384"
)

// FirstSHA256Epoch is the first epoch whose tree is SHA-2 and whose heads are
// hybrid-signed. (The name predates the SHA-384 profile.)
const FirstSHA256Epoch = 4

// HeadV2 is the version of a tree head that records its epoch and algorithm.
// A head with no version (v1) is the legacy format of epochs 1–3.
const HeadV2 = 2

// Errors a verifier can test for.
var (
	ErrEpochAlg        = errors.New("logepoch: hash algorithm not allowed for this epoch")
	ErrEpochUndeclared = errors.New("logepoch: epoch not declared")
	ErrHeadFormat      = errors.New("logepoch: tree head format does not match its epoch")
	// ErrHybridSig: an Epoch 4 signature is two signatures, Ed25519 and
	// ML-DSA-87, and one of them is missing, malformed, unpinned or invalid.
	ErrHybridSig = errors.New("logepoch: Epoch 4 signatures are Ed25519 and ML-DSA-87, and both must verify")
	// ErrKeyNotPinned: a signature is by a key the verifier does not pin.
	ErrKeyNotPinned = errors.New("logepoch: signer key is not pinned")
)

// CheckEpochAlg enforces the rule this package exists for: BLAKE3 for epochs
// 1–3 only; SHA-256 or SHA-384 from Epoch 4. No algorithm is assumed: an
// empty or unknown name is rejected (C7.7.3), and so is epoch 0. Which of the
// two profiles a given Epoch 4 log uses is fixed by its first head and its
// transition record; a verifier rejects a head whose algorithm is not that
// one (CheckRecordedAlg).
func CheckEpochAlg(epoch uint64, alg string) error {
	switch {
	case epoch == 0:
		return ErrEpochUndeclared
	case alg != AlgBLAKE3 && alg != AlgSHA256 && alg != AlgSHA384:
		return fmt.Errorf("%w: unknown algorithm %q at epoch %d", ErrEpochAlg, alg, epoch)
	case epoch < FirstSHA256Epoch && alg != AlgBLAKE3:
		return fmt.Errorf("%w: epoch %d is a legacy epoch and must use %s, not %s", ErrEpochAlg, epoch, AlgBLAKE3, alg)
	case epoch >= FirstSHA256Epoch && alg == AlgBLAKE3:
		return fmt.Errorf("%w: epoch %d must use %s or %s, not %s", ErrEpochAlg, epoch, AlgSHA256, AlgSHA384, alg)
	}
	return nil
}

// CheckRecordedAlg rejects a head or record whose algorithm is not the one
// recorded for its epoch (by the epoch's transition record, or the verifier's
// own pin). recorded must itself be allowed for the epoch.
func CheckRecordedAlg(epoch uint64, recorded, got string) error {
	if err := CheckEpochAlg(epoch, recorded); err != nil {
		return err
	}
	if got != recorded {
		return fmt.Errorf("%w: epoch %d is recorded as %s, this says %q", ErrEpochAlg, epoch, recorded, got)
	}
	return nil
}

// AlgSize is the hash length of a tree algorithm, or 0 if it is unknown.
func AlgSize(alg string) int {
	switch alg {
	case AlgBLAKE3, AlgSHA256:
		return 32
	case AlgSHA384:
		return 48
	}
	return 0
}

// MACAlgFor is the head MAC of a v2 head with tree algorithm alg: HMAC over
// the same SHA-2 function (CNSA 2.0 asks for HMAC-SHA-384 in its profile).
func MACAlgFor(alg string) string {
	switch alg {
	case AlgSHA256:
		return MACAlgHMACSHA256
	case AlgSHA384:
		return MACAlgHMACSHA384
	}
	return ""
}

// Head is a Witness tree head as written to tree-head.json. V, Epoch, Alg,
// MACAlg, SigAlg and the PQ fields are empty in the legacy format; from
// Epoch 4 V, Epoch and Alg are required, MACAlg with a MAC, and a signed head
// carries both signatures (SigAlg, Signature, SignerKey and PQSigAlg,
// PQSignature, PQSignerKey).
type Head struct {
	V           int    `json:"v,omitempty"`
	Epoch       uint64 `json:"epoch,omitempty"`
	Alg         string `json:"alg,omitempty"` // tree hash
	Size        uint64 `json:"size"`
	Root        string `json:"root"`
	PrevRoot    string `json:"prev_root"`
	Timestamp   string `json:"ts"`
	MACAlg      string `json:"mac_alg,omitempty"`
	MAC         string `json:"mac"`
	SigAlg      string `json:"sig_alg,omitempty"`
	Signature   string `json:"sig,omitempty"`
	SignerKey   string `json:"signer_key,omitempty"`
	PQSigAlg    string `json:"pq_sig_alg,omitempty"`
	PQSignature string `json:"pq_sig,omitempty"`        // hex ML-DSA-87, 4627 bytes
	PQSignerKey string `json:"pq_signer_key,omitempty"` // hex ML-DSA-87 public key, 2592 bytes
}

// Legacy reports whether h is in the legacy (v1) format: no version, epoch or
// algorithm. A legacy head is a BLAKE3 head of an epoch ≤3.
func (h Head) Legacy() bool {
	return h.V == 0 && h.Epoch == 0 && h.Alg == "" && h.MACAlg == "" && h.SigAlg == "" &&
		h.PQSigAlg == "" && h.PQSignature == "" && h.PQSignerKey == ""
}

// Signed reports whether h carries a signature (for a v2 head: either half).
func (h Head) Signed() bool { return h.Signature != "" || h.PQSignature != "" }

// CheckFormat checks that the head's format and declared parameters agree:
// a legacy head carries none; a v2 head carries an epoch ≥4 and an allowed
// SHA-2 profile, names its MAC and signature algorithms, and is either
// unsigned (MAC only, local use) or signed with both Ed25519 and ML-DSA-87.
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
	if err := CheckEpochAlg(h.Epoch, h.Alg); err != nil {
		return err
	}
	// The MAC and signature algorithms are named, never assumed.
	if (h.MAC != "") != (h.MACAlg != "") || h.MACAlg != "" && h.MACAlg != MACAlgFor(h.Alg) {
		return fmt.Errorf("%w: mac_alg %q with a %s tree", ErrHeadFormat, h.MACAlg, h.Alg)
	}
	if (h.Signature != "") != (h.SigAlg != "") || h.SigAlg != "" && h.SigAlg != SigAlgEd25519 {
		return fmt.Errorf("%w: sig_alg %q", ErrHeadFormat, h.SigAlg)
	}
	if (h.PQSignature != "") != (h.PQSigAlg != "") || h.PQSigAlg != "" && h.PQSigAlg != PQSigAlgMLDSA87 {
		return fmt.Errorf("%w: pq_sig_alg %q", ErrHeadFormat, h.PQSigAlg)
	}
	if (h.PQSignature != "") != (h.PQSignerKey != "") {
		return fmt.Errorf("%w: pq_sig and pq_signer_key come together", ErrHeadFormat)
	}
	// Hybrid: one signature without the other is refused, so neither half
	// can be stripped.
	if (h.Signature != "") != (h.PQSignature != "") {
		return fmt.Errorf("%w: the head carries one signature of the two", ErrHybridSig)
	}
	return nil
}

// sigDomainV2 separates v2 head signatures from every other message the
// witness key signs, including legacy heads: a v2 signature can never be
// replayed as a legacy one (which would hide the algorithm) or back.
const sigDomainV2 = "kiss-witness-tree-head/v2\n"

// MLDSAContextHead is the FIPS 204 context string of a head's ML-DSA-87
// signature (separating it from transition records signed by the same kind
// of key).
const MLDSAContextHead = "kiss-witness-tree-head/v2"

// SigInputV1 is the legacy signed message: size_be8 || root.
func SigInputV1(size uint64, root []byte) []byte {
	b := binary.BigEndian.AppendUint64(make([]byte, 0, 8+len(root)), size)
	return append(b, root...)
}

// SigInputV2 is the v2 signed message, signed by both keys (Ed25519 directly,
// ML-DSA-87 with context MLDSAContextHead):
//
//	"kiss-witness-tree-head/v2\n" || epoch_be8 || len(alg)_u8 || alg || size_be8 || root
//
// root is 32 bytes for sha-256 and 48 for sha-384: its length follows from
// alg, which comes first.
func SigInputV2(epoch uint64, alg string, size uint64, root []byte) []byte {
	b := append(make([]byte, 0, len(sigDomainV2)+8+1+len(alg)+8+len(root)), sigDomainV2...)
	b = binary.BigEndian.AppendUint64(b, epoch)
	b = append(b, byte(len(alg)))
	b = append(b, alg...)
	b = binary.BigEndian.AppendUint64(b, size)
	return append(b, root...)
}

// SigInput returns the message h's signatures cover, for h's format.
func (h Head) SigInput(root []byte) []byte {
	if h.Legacy() {
		return SigInputV1(h.Size, root)
	}
	return SigInputV2(h.Epoch, h.Alg, h.Size, root)
}

// RootSize is the length of h's root: 32 bytes for a legacy head, AlgSize for
// a v2 head.
func (h Head) RootSize() int {
	if h.Legacy() {
		return 32
	}
	return AlgSize(h.Alg)
}

// RootBytes decodes the head's root, checking its length against the format.
func (h Head) RootBytes() ([]byte, error) {
	return decodeN(h.Root, h.RootSize(), "root")
}

// Pins are the keys a verifier trusts for heads: Ed25519 keys, and for
// Epoch 4 heads ML-DSA-87 keys as well. A v2 head verifies only if its
// Ed25519 key is in Ed25519 AND its ML-DSA-87 key is in MLDSA87.
type Pins struct {
	Ed25519 []ed25519.PublicKey
	MLDSA87 []*mldsa.PublicKey
}

// EdPins are Pins with Ed25519 keys only: enough for legacy heads, never for
// an Epoch 4 head.
func EdPins(keys []ed25519.PublicKey) Pins { return Pins{Ed25519: keys} }

// VerifySignature checks the head's format and its signatures, and that the
// signers are pinned: Ed25519 for a legacy head; Ed25519 and ML-DSA-87, both,
// for a v2 head. It returns the root. It does not recompute the root: that
// needs the leaves (and, for a legacy head, BLAKE3).
func (h Head) VerifySignature(pins Pins) ([]byte, error) {
	return h.VerifyWith(
		func(k ed25519.PublicKey) bool { return keyIn(k, pins.Ed25519) },
		func(k *mldsa.PublicKey) bool { return pqKeyIn(k, pins.MLDSA87) })
}

// VerifyWith is VerifySignature with the trust decision left to the caller:
// edOK and pqOK say whether a signer key is acceptable. internal/store uses
// it for its own signer and allowlist rules.
func (h Head) VerifyWith(edOK func(ed25519.PublicKey) bool, pqOK func(*mldsa.PublicKey) bool) ([]byte, error) {
	if err := h.CheckFormat(); err != nil {
		return nil, err
	}
	root, err := h.RootBytes()
	if err != nil {
		return nil, err
	}
	pub, err := hex.DecodeString(h.SignerKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("logepoch: head signer_key malformed")
	}
	if !edOK(pub) {
		return nil, fmt.Errorf("%w: head signed by %s", ErrKeyNotPinned, h.SignerKey)
	}
	sig, err := hex.DecodeString(h.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("logepoch: head signature missing or malformed")
	}
	msg := h.SigInput(root)
	if !ed25519.Verify(pub, msg, sig) {
		return nil, errors.New("logepoch: head signature does not verify")
	}
	if h.Legacy() {
		return root, nil
	}
	if h.PQSignature == "" {
		return nil, fmt.Errorf("%w: no ML-DSA-87 signature", ErrHybridSig)
	}
	pq, err := ParseMLDSA87PublicKeyHex(h.PQSignerKey)
	if err != nil {
		return nil, fmt.Errorf("%w: pq_signer_key: %v", ErrHybridSig, err)
	}
	if !pqOK(pq) {
		return nil, fmt.Errorf("%w: %w: ML-DSA-87 key %s", ErrHybridSig, ErrKeyNotPinned, KeyID(pq))
	}
	if err := VerifyMLDSA87(pq, msg, h.PQSignature, MLDSAContextHead); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHybridSig, err)
	}
	return root, nil
}

func decodeN(s string, n int, what string) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil || n == 0 || len(b) != n {
		return nil, fmt.Errorf("logepoch: %s is not %d bytes of hex", what, n)
	}
	return b, nil
}

func decode32(s, what string) ([32]byte, error) {
	var out [32]byte
	b, err := decodeN(s, 32, what)
	if err != nil {
		return out, err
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

func pqKeyIn(pub *mldsa.PublicKey, keys []*mldsa.PublicKey) bool {
	for _, k := range keys {
		if k != nil && pub != nil && k.Equal(pub) {
			return true
		}
	}
	return false
}
