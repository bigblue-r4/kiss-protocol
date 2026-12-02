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

	"github.com/bigblue-r4/kiss-protocol/pkg/tlog"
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

// Transition is the signed record of a change of epoch (and, at Epoch 4, of
// hash algorithm). It is the declared migration path of C6.3.4: it binds the
// final signed head of the old epoch to the first record of the new one, and
// the operator signs it with the operator key, which the witness never holds.
type Transition struct {
	Type string `json:"type"`
	From From   `json:"from"`
	To   To     `json:"to"`
	// Timestamp is when the operator prepared the record (RFC 3339, UTC).
	Timestamp   string `json:"ts"`
	OperatorKey string `json:"operator_key,omitempty"` // hex Ed25519
	Sig         string `json:"sig,omitempty"`          // hex, over SigInput
}

// From is the old epoch's final signed head.
type From struct {
	Epoch     uint64 `json:"epoch"`
	Alg       string `json:"alg"`
	Size      uint64 `json:"size"`
	Root      string `json:"root"`
	SignerKey string `json:"signer_key"`
}

// To is the new epoch and its first record.
type To struct {
	Epoch     uint64 `json:"epoch"`
	Alg       string `json:"alg"`
	FirstLeaf string `json:"first_leaf"` // the new tree's leaf 0 hash, hex
	SignerKey string `json:"signer_key"` // the new epoch's witness key, hex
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
	return From{Epoch: epoch, Alg: alg, Size: h.Size, Root: h.Root, SignerKey: h.SignerKey}, nil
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

// SigInput is the message the operator signs: a fixed binary layout, so no
// JSON canonicalization is involved.
//
//	"kiss-epoch-transition/v1\n"
//	|| from.epoch_be8 || str(from.alg) || from.size_be8 || from.root(32) || from.signer_key(32)
//	|| to.epoch_be8 || str(to.alg) || to.first_leaf(32) || to.signer_key(32)
//	|| str(ts) || operator_key(32)
//
// where str(s) = len(s)_u8 || s.
func (t Transition) SigInput() ([]byte, error) {
	var parts [5][32]byte
	for i, f := range []struct{ v, name string }{
		{t.From.Root, "from.root"}, {t.From.SignerKey, "from.signer_key"},
		{t.To.FirstLeaf, "to.first_leaf"}, {t.To.SignerKey, "to.signer_key"},
		{t.OperatorKey, "operator_key"},
	} {
		b, err := decode32(f.v, f.name)
		if err != nil {
			return nil, err
		}
		parts[i] = b
	}
	for _, s := range []string{t.From.Alg, t.To.Alg, t.Timestamp} {
		if len(s) > 255 {
			return nil, errors.New("logepoch: transition field too long")
		}
	}
	str := func(b []byte, s string) []byte { return append(append(b, byte(len(s))), s...) }
	b := []byte(sigDomainTransition)
	b = binary.BigEndian.AppendUint64(b, t.From.Epoch)
	b = str(b, t.From.Alg)
	b = binary.BigEndian.AppendUint64(b, t.From.Size)
	b = append(b, parts[0][:]...)
	b = append(b, parts[1][:]...)
	b = binary.BigEndian.AppendUint64(b, t.To.Epoch)
	b = str(b, t.To.Alg)
	b = append(b, parts[2][:]...)
	b = append(b, parts[3][:]...)
	b = str(b, t.Timestamp)
	b = append(b, parts[4][:]...)
	return b, nil
}

// Sign sets OperatorKey and Sig.
func (t *Transition) Sign(priv ed25519.PrivateKey) error {
	t.OperatorKey = hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	msg, err := t.SigInput()
	if err != nil {
		return err
	}
	t.Sig = hex.EncodeToString(ed25519.Sign(priv, msg))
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
	// OperatorKeys are the trusted operator keys (trust/operators.txt).
	OperatorKeys []ed25519.PublicKey
	// PrevHead is the old epoch's final head, from an independent copy (the
	// LAB mirror history), and PrevKeys the old epoch's pinned witness keys.
	PrevHead Head
	PrevKeys []ed25519.PublicKey
	// FirstEntry is the exact JSON of the new log's record 0 (its leaf preimage).
	FirstEntry []byte
	// NewHead is a signed head of the new epoch, NewKeys its pinned witness
	// keys, and FirstProof the inclusion proof of leaf 0 under NewHead.
	NewHead    Head
	NewKeys    []ed25519.PublicKey
	FirstProof []tlog.Hash
}

// Verification failures, by class, so tests and reports can tell them apart.
var (
	ErrTransitionSig      = errors.New("logepoch: transition record signature")
	ErrEpochRollback      = errors.New("logepoch: epoch does not advance by exactly one")
	ErrBoundaryMismatch   = errors.New("logepoch: the old epoch's final head does not match the record (truncated or extended at the boundary)")
	ErrFirstEntryMismatch = errors.New("logepoch: the new epoch's first record does not match the record")
)

// VerifyTransition checks a transition record against the evidence:
//
//  1. the record is signed by a trusted operator key;
//  2. the new epoch is the old epoch + 1 (no rollback, no skipped epoch);
//  3. each side's algorithm is the one its epoch allows (BLAKE3 only ≤3);
//  4. the old epoch's final head is signed by a pinned old key and is exactly
//     the head the record names: same size, same root, same signer. A head
//     from before the end (truncation) or after it (the old log kept
//     growing) does not match;
//  5. the new epoch's record 0 is the transition record's first leaf under
//     the new algorithm, is an epoch_transition record, and states the same
//     old head and the same new epoch and algorithm;
//  6. a signed head of the new epoch, in the v2 format with the declared
//     epoch and algorithm, includes record 0 as leaf 0.
func VerifyTransition(t Transition, ev Evidence) error {
	if t.Type != TransitionType {
		return fmt.Errorf("logepoch: record type %q, want %q", t.Type, TransitionType)
	}
	// 1. operator signature.
	op, err := decode32(t.OperatorKey, "operator_key")
	if err != nil {
		return fmt.Errorf("%w: %v", ErrTransitionSig, err)
	}
	if !keyIn(op[:], ev.OperatorKeys) {
		return fmt.Errorf("%w: operator key %s is not trusted", ErrTransitionSig, t.OperatorKey)
	}
	sig, err := hex.DecodeString(t.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: missing or malformed", ErrTransitionSig)
	}
	msg, err := t.SigInput()
	if err != nil {
		return err
	}
	if !ed25519.Verify(op[:], msg, sig) {
		return fmt.Errorf("%w: does not verify", ErrTransitionSig)
	}
	if _, err := time.Parse(time.RFC3339, t.Timestamp); err != nil {
		return fmt.Errorf("logepoch: transition ts: %v", err)
	}

	// 2. epoch order.
	if t.From.Epoch == 0 || t.To.Epoch != t.From.Epoch+1 {
		return fmt.Errorf("%w: from %d to %d", ErrEpochRollback, t.From.Epoch, t.To.Epoch)
	}
	// 3. algorithm per epoch.
	if err := CheckEpochAlg(t.From.Epoch, t.From.Alg); err != nil {
		return err
	}
	if err := CheckEpochAlg(t.To.Epoch, t.To.Alg); err != nil {
		return err
	}

	// 4. the old epoch's final head.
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

	// 5. the new epoch's record 0. Only SHA-256 epochs can follow a
	// transition in this format (CheckEpochAlg above), so leaf 0 is SHA-256.
	leaf := tlog.HashLeaf(ev.FirstEntry)
	if hex.EncodeToString(leaf[:]) != t.To.FirstLeaf {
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

	// 6. a signed new-epoch head includes record 0.
	newRoot, err := ev.NewHead.VerifySignature(ev.NewKeys)
	if err != nil {
		return fmt.Errorf("new epoch head: %w", err)
	}
	if ev.NewHead.Legacy() || ev.NewHead.Epoch != t.To.Epoch || ev.NewHead.Alg != t.To.Alg {
		return fmt.Errorf("%w: new epoch head is epoch %d %q, record says epoch %d %q", ErrHeadFormat, ev.NewHead.Epoch, ev.NewHead.Alg, t.To.Epoch, t.To.Alg)
	}
	if ev.NewHead.SignerKey != t.To.SignerKey {
		return fmt.Errorf("new epoch head signed by %s, record names %s", ev.NewHead.SignerKey, t.To.SignerKey)
	}
	if ev.NewHead.Size == 0 {
		return fmt.Errorf("%w: new epoch head is empty", ErrFirstEntryMismatch)
	}
	if err := tlog.VerifyInclusion(newRoot, leaf, 0, ev.NewHead.Size, ev.FirstProof); err != nil {
		return fmt.Errorf("%w: leaf 0 not under the new head: %v", ErrFirstEntryMismatch, err)
	}
	return nil
}
