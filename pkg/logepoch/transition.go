package logepoch

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"filippo.io/mldsa"
)

// TransitionType names the record format.
const TransitionType = "kiss-epoch-transition/v1"

// TransitionEvent is the event name of the first record of a new epoch: the
// record that names the previous epoch's final head. Its source is
// TransitionSource.
const (
	TransitionEvent  = "epoch_transition"
	TransitionSource = "witness-init"
)

// Transition is the signed record of a change of epoch (and, at Epoch 6, of
// hash algorithm and of operator key). It is the declared migration path of
// C6.3.4: it binds the final signed head of the old epoch to the first record
// of the new one. The witness never holds an operator key.
//
// Signatures, all over SigInput:
//
//   - Operator: the operator key in force for the old epoch. At the Epoch 6
//     boundary that is the classical Ed25519 operator key (Key, Sig only);
//     for a later transition it is a hybrid key and both Sig (Ed25519) and
//     PQSig (ML-DSA-87) are required.
//   - NewOperator: the operator's new keys, Ed25519 and ML-DSA-87, each
//     signing too (proof of possession, and the record's post-quantum
//     signature). Required at the Epoch 6 boundary: that is the key
//     rotation (docs/crypto/KEY-ROTATION-RUNBOOK.md). Optional later.
type Transition struct {
	Type string `json:"type"`
	From From   `json:"from"`
	To   To     `json:"to"`
	// Timestamp is when the witness prepared the record (RFC 3339, UTC).
	Timestamp   string       `json:"ts"`
	Operator    OperatorSig  `json:"operator"`
	NewOperator *OperatorSig `json:"new_operator,omitempty"`
}

// OperatorSig is one operator key set and its signatures on the record.
type OperatorSig struct {
	Key   string `json:"key"`              // hex Ed25519 public key
	Sig   string `json:"sig,omitempty"`    // hex Ed25519 signature
	PQKey string `json:"pq_key,omitempty"` // hex ML-DSA-87 public key
	PQSig string `json:"pq_sig,omitempty"` // hex ML-DSA-87 signature
}

// From is the old epoch's final signed head.
type From struct {
	Epoch     uint64 `json:"epoch"`
	Alg       string `json:"alg"`
	Size      uint64 `json:"size"`
	Root      string `json:"root"`
	SignerKey string `json:"signer_key"`
	// PQSignerKey is the old head's ML-DSA-87 key, for an old epoch ≥6.
	PQSignerKey string `json:"pq_signer_key,omitempty"`
}

// To is the new epoch, its recorded hash profile, its first record and its
// witness keys.
type To struct {
	Epoch       uint64 `json:"epoch"`
	Alg         string `json:"alg"`
	FirstLeaf   string `json:"first_leaf"`    // the new tree's leaf 0 hash, hex
	SignerKey   string `json:"signer_key"`    // the new epoch's Ed25519 witness key, hex
	PQSignerKey string `json:"pq_signer_key"` // the new epoch's ML-DSA-87 witness key, hex
}

// FirstEntryData is the data of the new epoch's first record
// (TransitionEvent): the old epoch's final head, as the new log states it.
type FirstEntryData struct {
	FromEpoch     uint64 `json:"from_epoch"`
	FromAlg       string `json:"from_alg"`
	FromSize      uint64 `json:"from_size"`
	FromRoot      string `json:"from_root"`
	FromSignerKey string `json:"from_signer_key"`
	ToEpoch       uint64 `json:"to_epoch"`
	ToAlg         string `json:"to_alg"`
}

// FromHead returns the From side for a verified final head of epoch.
func FromHead(epoch uint64, h Head) (From, error) {
	alg := h.Alg
	if h.Legacy() {
		alg = AlgBLAKE3
	} else if h.Epoch != epoch {
		return From{}, fmt.Errorf("logepoch: head is for epoch %d, not %d", h.Epoch, epoch)
	}
	if err := CheckEpochAlg(epoch, alg); err != nil {
		return From{}, err
	}
	if h.Legacy() != (epoch < FirstSHA256Epoch) {
		return From{}, fmt.Errorf("%w: epoch %d head", ErrHeadFormat, epoch)
	}
	return From{Epoch: epoch, Alg: alg, Size: h.Size, Root: h.Root, SignerKey: h.SignerKey, PQSignerKey: h.PQSignerKey}, nil
}

// EntryData returns the first record's data for t.
func (t Transition) EntryData() FirstEntryData {
	return FirstEntryData{
		FromEpoch: t.From.Epoch, FromAlg: t.From.Alg, FromSize: t.From.Size,
		FromRoot: t.From.Root, FromSignerKey: t.From.SignerKey,
		ToEpoch: t.To.Epoch, ToAlg: t.To.Alg,
	}
}

const sigDomainTransition = "kiss-epoch-transition/v1\n"

// SigInput is the message every signature on the record covers: a fixed
// binary layout, so no JSON canonicalization is involved.
//
//	"kiss-epoch-transition/v1\n"
//	|| from.epoch_be8 || s8(from.alg) || from.size_be8 || b8(from.root) || from.signer_key(32) || b16(from.pq_signer_key)
//	|| to.epoch_be8 || s8(to.alg) || b8(to.first_leaf) || to.signer_key(32) || b16(to.pq_signer_key)
//	|| s8(ts)
//	|| operator.key(32) || b16(operator.pq_key)
//	|| 0x00                                              (no new operator)
//	 | 0x01 || new_operator.key(32) || b16(new_operator.pq_key)
//
// where s8(s) and b8(b) are len_u8 || bytes and b16(b) is len_be16 || bytes
// (an absent key is length 0). Hash lengths follow the algorithm named just
// before them (32 bytes, or 48 for sha-384).
func (t Transition) SigInput() ([]byte, error) {
	for _, s := range []string{t.From.Alg, t.To.Alg, t.Timestamp} {
		if len(s) > 255 {
			return nil, errors.New("logepoch: transition field too long")
		}
	}
	var err error
	field := func(s string, n int, what string) []byte {
		if err != nil {
			return nil
		}
		var b []byte
		b, err = decodeN(s, n, what)
		return b
	}
	pqField := func(s, what string) []byte {
		if err != nil || s == "" {
			return nil
		}
		var k []byte
		k, err = decodeN(s, len(mldsaZeroPub), what)
		return k
	}
	fromRoot := field(t.From.Root, AlgSize(t.From.Alg), "from.root")
	fromKey := field(t.From.SignerKey, 32, "from.signer_key")
	fromPQ := pqField(t.From.PQSignerKey, "from.pq_signer_key")
	firstLeaf := field(t.To.FirstLeaf, AlgSize(t.To.Alg), "to.first_leaf")
	toKey := field(t.To.SignerKey, 32, "to.signer_key")
	toPQ := pqField(t.To.PQSignerKey, "to.pq_signer_key")
	opKey := field(t.Operator.Key, 32, "operator.key")
	opPQ := pqField(t.Operator.PQKey, "operator.pq_key")
	var newKey, newPQ []byte
	if t.NewOperator != nil {
		newKey = field(t.NewOperator.Key, 32, "new_operator.key")
		newPQ = pqField(t.NewOperator.PQKey, "new_operator.pq_key")
	}
	if err != nil {
		return nil, err
	}
	s8 := func(b []byte, s string) []byte { return append(append(b, byte(len(s))), s...) }
	b8 := func(b, x []byte) []byte { return append(append(b, byte(len(x))), x...) }
	b16 := func(b, x []byte) []byte { return append(binary.BigEndian.AppendUint16(b, uint16(len(x))), x...) }
	b := []byte(sigDomainTransition)
	b = binary.BigEndian.AppendUint64(b, t.From.Epoch)
	b = s8(b, t.From.Alg)
	b = binary.BigEndian.AppendUint64(b, t.From.Size)
	b = b8(b, fromRoot)
	b = append(b, fromKey...)
	b = b16(b, fromPQ)
	b = binary.BigEndian.AppendUint64(b, t.To.Epoch)
	b = s8(b, t.To.Alg)
	b = b8(b, firstLeaf)
	b = append(b, toKey...)
	b = b16(b, toPQ)
	b = s8(b, t.Timestamp)
	b = append(b, opKey...)
	b = b16(b, opPQ)
	if t.NewOperator == nil {
		b = append(b, 0)
	} else {
		b = append(b, 1)
		b = append(b, newKey...)
		b = b16(b, newPQ)
	}
	return b, nil
}

// mldsaZeroPub only gives the ML-DSA-87 public key length.
var mldsaZeroPub [2592]byte

// HybridKey is an operator key set: Ed25519, and ML-DSA-87 unless it is the
// classical operator key of the epochs before 4 (then MLDSA87 is nil).
type HybridKey struct {
	Ed25519 ed25519.PrivateKey
	MLDSA87 *mldsa.PrivateKey
}

func (k HybridKey) sig() OperatorSig {
	o := OperatorSig{Key: hex.EncodeToString(k.Ed25519.Public().(ed25519.PublicKey))}
	if k.MLDSA87 != nil {
		o.PQKey = hex.EncodeToString(k.MLDSA87.PublicKey().Bytes())
	}
	return o
}

func (k HybridKey) signInto(o *OperatorSig, msg []byte) error {
	o.Sig = hex.EncodeToString(ed25519.Sign(k.Ed25519, msg))
	if k.MLDSA87 == nil {
		return nil
	}
	s, err := SignMLDSA87(k.MLDSA87, msg, MLDSAContextTransition)
	if err != nil {
		return err
	}
	o.PQSig = s
	return nil
}

// Sign signs the record with the operator key in force and, when the
// operator rotates (always at the Epoch 6 boundary), with the new key set,
// which must be hybrid. It sets every key field first, so every signature
// covers every key.
func (t *Transition) Sign(operator HybridKey, newOperator *HybridKey) error {
	if len(operator.Ed25519) != ed25519.PrivateKeySize {
		return errors.New("logepoch: operator Ed25519 key missing")
	}
	t.Operator = operator.sig()
	t.NewOperator = nil
	if newOperator != nil {
		if len(newOperator.Ed25519) != ed25519.PrivateKeySize || newOperator.MLDSA87 == nil {
			return fmt.Errorf("%w: the new operator key set is Ed25519 and ML-DSA-87", ErrKeyRotation)
		}
		n := newOperator.sig()
		t.NewOperator = &n
	}
	msg, err := t.SigInput()
	if err != nil {
		return err
	}
	if err := operator.signInto(&t.Operator, msg); err != nil {
		return err
	}
	if newOperator != nil {
		return newOperator.signInto(t.NewOperator, msg)
	}
	return nil
}

// ParseTransition decodes a record, refusing unknown fields.
func ParseTransition(b []byte) (Transition, error) {
	var t Transition
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&t); err != nil {
		return t, fmt.Errorf("logepoch: transition record: %w", err)
	}
	if d.More() {
		return t, errors.New("logepoch: transition record: trailing data")
	}
	return t, nil
}

// Evidence is what a verifier holds to check a transition off-host.
type Evidence struct {
	// OperatorKeys are the trusted operator keys (trust/operators.txt), and
	// OperatorPQKeys their ML-DSA-87 halves for hybrid operator keys.
	OperatorKeys   []ed25519.PublicKey
	OperatorPQKeys []*mldsa.PublicKey
	// NewOperator, if set, pins the rotated operator keys out of band: the
	// record's new_operator must be exactly these. Without it the new keys
	// are taken from the record, on the old operator key's signature.
	NewOperator *Pins
	// PrevHead is the old epoch's final head, from an independent copy (the
	// LAB mirror history), and PrevKeys the old epoch's pinned witness keys.
	PrevHead Head
	PrevKeys Pins
	// FirstEntry is the exact JSON of the new log's record 0 (its leaf preimage).
	FirstEntry []byte
	// NewHead is a signed head of the new epoch, NewKeys its pinned witness
	// keys (Ed25519 and ML-DSA-87), and FirstProof the inclusion proof of
	// leaf 0 under NewHead.
	NewHead    Head
	NewKeys    Pins
	FirstProof [][]byte
}

// Verification failures, by class, so tests and reports can tell them apart.
var (
	ErrTransitionSig      = errors.New("logepoch: transition record signature")
	ErrEpochRollback      = errors.New("logepoch: epoch does not advance by exactly one")
	ErrBoundaryMismatch   = errors.New("logepoch: the old epoch's final head does not match the record (truncated or extended at the boundary)")
	ErrFirstEntryMismatch = errors.New("logepoch: the new epoch's first record does not match the record")
	ErrKeyRotation        = errors.New("logepoch: operator key rotation")
)

// verifyOperator checks one operator signature set. hybrid requires the
// ML-DSA-87 half; a present half is always checked.
func verifyOperator(o OperatorSig, msg []byte, edOK func([]byte) bool, pqOK func(*mldsa.PublicKey) bool, hybrid bool, who string) error {
	key, err := hex.DecodeString(o.Key)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: %s key malformed", ErrTransitionSig, who)
	}
	if !edOK(key) {
		return fmt.Errorf("%w: %s key %s is not trusted", ErrTransitionSig, who, o.Key)
	}
	// An Ed25519 failure is a bad record signature (forged, or the record
	// edited after signing); for a hybrid key set it is also one half of
	// the pair failing, so both classes are reported.
	sig, err := hex.DecodeString(o.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: %w: %s Ed25519 signature missing or malformed", ErrTransitionSig, ErrHybridSig, who)
	}
	if !ed25519.Verify(key, msg, sig) {
		return fmt.Errorf("%w: %w: %s Ed25519 signature does not verify", ErrTransitionSig, ErrHybridSig, who)
	}
	if o.PQKey == "" && o.PQSig == "" {
		if hybrid {
			return fmt.Errorf("%w: %s has no ML-DSA-87 signature", ErrHybridSig, who)
		}
		return nil
	}
	pq, err := ParseMLDSA87PublicKeyHex(o.PQKey)
	if err != nil {
		return fmt.Errorf("%w: %s pq_key: %v", ErrHybridSig, who, err)
	}
	if !pqOK(pq) {
		return fmt.Errorf("%w: %s ML-DSA-87 key %s is not trusted", ErrHybridSig, who, KeyID(pq))
	}
	if err := VerifyMLDSA87(pq, msg, o.PQSig, MLDSAContextTransition); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrHybridSig, who, err)
	}
	return nil
}

// VerifyTransition checks a transition record against the evidence:
//
//  1. the record is signed by a trusted operator key: the classical
//     Ed25519 operator key at the Epoch 6 boundary, a hybrid
//     (Ed25519 + ML-DSA-87) operator key after it;
//  2. at the Epoch 6 boundary the operator rotates to a new hybrid key set,
//     and both new keys sign the record; a new key set at a later boundary
//     is checked the same way;
//  3. the new epoch is the old epoch + 1 (no rollback, no skipped epoch);
//  4. each side's algorithm is one its epoch allows (BLAKE3 only ≤3,
//     sha-256 or sha-384 from 4), and the record is where the new epoch's
//     algorithm is recorded;
//  5. the old epoch's final head is signed by pinned old keys and is exactly
//     the head the record names: same size, same root, same signers. A head
//     from before the end (truncation) or after it (the old log kept
//     growing) does not match;
//  6. the new epoch's record 0 is the record's first leaf under the new
//     algorithm, is an epoch_transition record, and states the same old head
//     and the same new epoch and algorithm;
//  7. a hybrid-signed head of the new epoch, in the v2 format with the
//     recorded epoch and algorithm, signed by the record's new witness keys,
//     includes record 0 as leaf 0.
func VerifyTransition(t Transition, ev Evidence) error {
	if t.Type != TransitionType {
		return fmt.Errorf("logepoch: record type %q, want %q", t.Type, TransitionType)
	}
	msg, err := t.SigInput()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrTransitionSig, err)
	}

	// 1. the operator in force. From Epoch 6 on, an operator key is hybrid.
	opHybrid := t.From.Epoch >= FirstSHA256Epoch
	if err := verifyOperator(t.Operator, msg,
		func(k []byte) bool { return keyIn(k, ev.OperatorKeys) },
		func(k *mldsa.PublicKey) bool { return pqKeyIn(k, ev.OperatorPQKeys) },
		opHybrid, "operator"); err != nil {
		return err
	}

	// 2. key rotation.
	if t.To.Epoch == FirstSHA256Epoch && t.NewOperator == nil {
		return fmt.Errorf("%w: the Epoch 6 transition rotates the operator key, and this record names no new key set", ErrKeyRotation)
	}
	if n := t.NewOperator; n != nil {
		if n.Key == t.Operator.Key {
			return fmt.Errorf("%w: the new operator Ed25519 key is the old one", ErrKeyRotation)
		}
		edOK := func([]byte) bool { return true }
		pqOK := func(*mldsa.PublicKey) bool { return true }
		if p := ev.NewOperator; p != nil {
			edOK = func(k []byte) bool { return keyIn(k, p.Ed25519) }
			pqOK = func(k *mldsa.PublicKey) bool { return pqKeyIn(k, p.MLDSA87) }
		}
		if err := verifyOperator(*n, msg, edOK, pqOK, true, "new operator"); err != nil {
			return err
		}
	}
	if _, err := time.Parse(time.RFC3339, t.Timestamp); err != nil {
		return fmt.Errorf("logepoch: transition ts: %v", err)
	}

	// 3. epoch order.
	if t.From.Epoch == 0 || t.To.Epoch != t.From.Epoch+1 {
		return fmt.Errorf("%w: from %d to %d", ErrEpochRollback, t.From.Epoch, t.To.Epoch)
	}
	// 4. algorithm per epoch.
	if err := CheckEpochAlg(t.From.Epoch, t.From.Alg); err != nil {
		return err
	}
	if err := CheckEpochAlg(t.To.Epoch, t.To.Alg); err != nil {
		return err
	}

	// 5. the old epoch's final head.
	if _, err := ev.PrevHead.VerifySignature(ev.PrevKeys); err != nil {
		return fmt.Errorf("old epoch head: %w", err)
	}
	got, err := FromHead(t.From.Epoch, ev.PrevHead)
	if err != nil {
		return fmt.Errorf("old epoch head: %w", err)
	}
	if got != t.From {
		return fmt.Errorf("%w: head has size %d root %s signer %s; record says size %d root %s signer %s",
			ErrBoundaryMismatch, got.Size, got.Root, got.SignerKey, t.From.Size, t.From.Root, t.From.SignerKey)
	}

	// 6. the new epoch's record 0, hashed under the recorded algorithm.
	leaf, err := LeafHash(t.To.Alg, ev.FirstEntry)
	if err != nil {
		return err
	}
	if hex.EncodeToString(leaf) != t.To.FirstLeaf {
		return fmt.Errorf("%w: leaf 0 is %x under %s, record says %s", ErrFirstEntryMismatch, leaf, t.To.Alg, t.To.FirstLeaf)
	}
	var e struct {
		Seq    uint64          `json:"seq"`
		Event  string          `json:"event"`
		Source string          `json:"source"`
		Data   json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(ev.FirstEntry, &e); err != nil {
		return fmt.Errorf("%w: %v", ErrFirstEntryMismatch, err)
	}
	if e.Seq != 1 || e.Event != TransitionEvent || e.Source != TransitionSource {
		return fmt.Errorf("%w: record 0 is seq %d %s/%s, want seq 1 %s/%s", ErrFirstEntryMismatch, e.Seq, e.Source, e.Event, TransitionSource, TransitionEvent)
	}
	var d FirstEntryData
	dd := json.NewDecoder(bytes.NewReader(e.Data))
	dd.DisallowUnknownFields()
	if err := dd.Decode(&d); err != nil {
		return fmt.Errorf("%w: data: %v", ErrFirstEntryMismatch, err)
	}
	if d != t.EntryData() {
		return fmt.Errorf("%w: record 0 names a different old head or new epoch", ErrFirstEntryMismatch)
	}

	// 7. a hybrid-signed new-epoch head includes record 0.
	newRoot, err := ev.NewHead.VerifySignature(ev.NewKeys)
	if err != nil {
		return fmt.Errorf("new epoch head: %w", err)
	}
	if ev.NewHead.Legacy() || ev.NewHead.Epoch != t.To.Epoch {
		return fmt.Errorf("%w: new epoch head is epoch %d, record says epoch %d", ErrHeadFormat, ev.NewHead.Epoch, t.To.Epoch)
	}
	if err := CheckRecordedAlg(t.To.Epoch, t.To.Alg, ev.NewHead.Alg); err != nil {
		return fmt.Errorf("new epoch head: %w", err)
	}
	if ev.NewHead.SignerKey != t.To.SignerKey || ev.NewHead.PQSignerKey != t.To.PQSignerKey {
		return fmt.Errorf("new epoch head signed by %s (and an ML-DSA-87 key), record names %s", ev.NewHead.SignerKey, t.To.SignerKey)
	}
	if ev.NewHead.Size == 0 {
		return fmt.Errorf("%w: new epoch head is empty", ErrFirstEntryMismatch)
	}
	if err := VerifyInclusion(t.To.Alg, newRoot, leaf, 0, ev.NewHead.Size, ev.FirstProof); err != nil {
		return fmt.Errorf("%w: leaf 0 not under the new head: %v", ErrFirstEntryMismatch, err)
	}
	return nil
}
