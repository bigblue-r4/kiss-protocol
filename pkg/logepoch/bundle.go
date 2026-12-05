package logepoch

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"filippo.io/mldsa"
)

// BundleFormat names the transition bundle layout.
const BundleFormat = "kiss-epoch-transition-bundle/v1"

// Bundle is what the new epoch's witness hands out for a transition: the
// record (signed by the operator after it is prepared), record 0 of the new
// log exactly as hashed, a signed head of the new log and the inclusion proof
// of record 0 under it. The old epoch's final head is NOT in the bundle: a
// verifier takes it from its own copy (the LAB mirror history), so the new
// host cannot choose it.
type Bundle struct {
	Format     string     `json:"format"`
	Record     Transition `json:"record"`
	FirstEntry string     `json:"first_entry"`
	NewHead    Head       `json:"new_head"`
	FirstProof []string   `json:"first_proof"` // hex, leaf to root
}

// ParseBundle decodes a bundle, refusing unknown fields and other formats.
func ParseBundle(b []byte) (Bundle, error) {
	var x Bundle
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&x); err != nil {
		return x, fmt.Errorf("logepoch: bundle: %w", err)
	}
	if d.More() {
		return x, errors.New("logepoch: bundle: trailing data")
	}
	if x.Format != BundleFormat {
		return x, fmt.Errorf("logepoch: bundle format %q, want %q", x.Format, BundleFormat)
	}
	return x, nil
}

// ParseHead decodes a tree-head.json or one line of a mirror's heads.jsonl.
// Fields it does not know are ignored (a mirror may add its own, such as
// when it pulled the head); only the signed fields carry weight.
func ParseHead(b []byte) (Head, error) {
	var h Head
	if err := json.Unmarshal(b, &h); err != nil {
		return h, fmt.Errorf("logepoch: head: %w", err)
	}
	return h, nil
}

// Keys are the keys a transition verifier pins.
type Keys struct {
	Operator    []ed25519.PublicKey // trusted operator keys (Ed25519)
	OperatorPQ  []*mldsa.PublicKey  // their ML-DSA-87 halves, for hybrid operator keys
	NewOperator *Pins               // optional: the rotated operator keys, pinned out of band
	Prev        Pins                // old epoch witness keys
	New         Pins                // new epoch witness keys (Ed25519 and ML-DSA-87)
}

// VerifyBundle checks a bundle against the old epoch's final head held by the
// verifier (VerifyTransition says what is checked).
func VerifyBundle(x Bundle, prevHead Head, k Keys) error {
	if x.Format != BundleFormat {
		return fmt.Errorf("logepoch: bundle format %q", x.Format)
	}
	if len(x.FirstProof) > 64 {
		return errors.New("logepoch: bundle: proof too long")
	}
	// Lengths are checked by VerifyInclusion, against the algorithm the
	// record names, after the record's own checks: a record naming the
	// wrong algorithm is reported as that, not as a malformed proof.
	proof := make([][]byte, len(x.FirstProof))
	for i, h := range x.FirstProof {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) > 64 {
			return fmt.Errorf("logepoch: bundle: proof hash %d malformed", i)
		}
		proof[i] = b
	}
	return VerifyTransition(x.Record, Evidence{
		OperatorKeys: k.Operator, OperatorPQKeys: k.OperatorPQ, NewOperator: k.NewOperator,
		PrevHead: prevHead, PrevKeys: k.Prev,
		FirstEntry: []byte(x.FirstEntry),
		NewHead:    x.NewHead, NewKeys: k.New, FirstProof: proof,
	})
}
