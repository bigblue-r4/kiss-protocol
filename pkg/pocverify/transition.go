package pocverify

import (
	"errors"

	"github.com/bigblue-r4/kiss-protocol/pkg/logepoch"
)

// Codes for the epoch-transition check (VerifyTransition). They are ours,
// not the draft's: the draft requires a declared migration path (C6.3.4) and
// algorithm-identified digests (C7.7.3) but defines no record for it.
const (
	CodeTransitionSig = "transition-signature"
	CodeEpochRollback = "epoch-rollback"
	CodeEpochAlg      = "epoch-alg"
	CodeHeadFormat    = "head-format"
	CodeBoundary      = "epoch-boundary"
	CodeFirstEntry    = "first-entry"
	CodeHybridSig     = "hybrid-signature"
	CodeKeyRotation   = "key-rotation"
	CodeTransition    = "transition"
)

// TransitionKeys are the keys VerifyTransition pins.
type TransitionKeys = logepoch.Keys

// VerifyTransition checks a Witness log epoch-transition bundle
// (pkg/logepoch) against the old epoch's final signed head, which the
// verifier holds from its own copy. It is how this verifier crosses the
// Epoch 3 → 4 change from BLAKE3 to SHA-256 or SHA-384:
//
//   - the operator's signature over the record: the old classical operator
//     key, and the new Ed25519 + ML-DSA-87 operator keys it rotates to (both
//     halves required: hybrid-signature, key-rotation);
//   - epochs advance by exactly one (no rollback, no skip);
//   - BLAKE3 only for epochs ≤3, sha-256 or sha-384 from Epoch 4, and the
//     new epoch's heads use exactly the algorithm the record names (C7.7.3:
//     every digest's algorithm is identified, none is assumed);
//   - the old head is exactly the one the record names (a truncated or
//     extended old log does not match), checked by its Ed25519 signature
//     only, so no BLAKE3 code is needed here;
//   - the new log's record 0 is the record's first leaf under the recorded
//     algorithm (canonicalization.md "The leaf and the tree", over SHA-256 or
//     SHA-384), states the same old head, and is included under a v2 head of
//     the new epoch signed with Ed25519 and ML-DSA-87, both pinned.
//
// Checking each epoch's own log (every record, every root) is separate:
// `witness verify-export` per epoch.
func VerifyTransition(bundle, prevHead []byte, k TransitionKeys) Result {
	x, err := logepoch.ParseBundle(bundle)
	if err != nil {
		return reject(CodeParse, "%v", err)
	}
	h, err := logepoch.ParseHead(prevHead)
	if err != nil {
		return reject(CodeParse, "%v", err)
	}
	if err := logepoch.VerifyBundle(x, h, k); err != nil {
		return reject(transitionCode(err), "%v", err)
	}
	return Result{Notes: []string{
		"the transition joins the two epochs; each epoch's log is verified on its own (witness verify-export)",
		"the old head is trusted as far as the copy it came from: take it from an independent mirror, not from the new host",
	}}
}

func transitionCode(err error) string {
	switch {
	case errors.Is(err, logepoch.ErrTransitionSig):
		return CodeTransitionSig
	case errors.Is(err, logepoch.ErrHybridSig):
		return CodeHybridSig
	case errors.Is(err, logepoch.ErrKeyRotation):
		return CodeKeyRotation
	case errors.Is(err, logepoch.ErrEpochRollback):
		return CodeEpochRollback
	case errors.Is(err, logepoch.ErrEpochAlg), errors.Is(err, logepoch.ErrEpochUndeclared):
		return CodeEpochAlg
	case errors.Is(err, logepoch.ErrHeadFormat):
		return CodeHeadFormat
	case errors.Is(err, logepoch.ErrBoundaryMismatch):
		return CodeBoundary
	case errors.Is(err, logepoch.ErrFirstEntryMismatch):
		return CodeFirstEntry
	}
	return CodeTransition
}
