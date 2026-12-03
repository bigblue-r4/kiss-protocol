package store

import (
	"errors"
	"fmt"

	"github.com/bigblue-r4/kiss-protocol/pkg/logepoch"
)

// VerifyEpochChain checks two consecutive epochs of a Witness log and the
// signed transition between them, with public material only:
//
//  1. prev, the old epoch's export, verifies under its own algorithm (BLAKE3
//     for a legacy epoch) and prevPins;
//  2. the transition bundle verifies against prev's head, which must be the
//     exact head the record names: an old log cut short, or one that kept
//     growing after the transition, does not match;
//  3. next, the new epoch's export, verifies under the algorithm the record
//     names (sha-256 or sha-384) and nextPins (Ed25519 and ML-DSA-87), its
//     head extends the bundle's new-epoch head (no truncation of the new
//     log), and its record 1 is the one the bundle carries.
//
// Legacy BLAKE3 is accepted for the old side only when its epoch is ≤3.
func VerifyEpochChain(prev Export, prevPins logepoch.Pins, b logepoch.Bundle, operators logepoch.Keys, next Export, nextPins logepoch.Pins) error {
	if _, err := VerifyExport(prev, prevPins, nil); err != nil {
		return fmt.Errorf("old epoch: %w", err)
	}
	if err := logepoch.VerifyBundle(b, prev.Head, logepoch.Keys{Operator: operators.Operator, OperatorPQ: operators.OperatorPQ, NewOperator: operators.NewOperator, Prev: prevPins, New: nextPins}); err != nil {
		return fmt.Errorf("transition: %w", err)
	}
	np, err := HeadParams(next.Head)
	if err != nil {
		return fmt.Errorf("new epoch: %w", err)
	}
	if np.Epoch != b.Record.To.Epoch || np.Alg.String() != b.Record.To.Alg {
		return fmt.Errorf("%w: the new epoch's export is %s, the transition is to epoch %d (%s)", ErrEpochMismatch, np, b.Record.To.Epoch, b.Record.To.Alg)
	}
	if _, err := VerifyExport(next, nextPins, []TreeHead{b.NewHead}); err != nil {
		return fmt.Errorf("new epoch: %w", err)
	}
	if len(next.LeafHashes) == 0 || next.LeafHashes[0] != b.Record.To.FirstLeaf {
		return errors.New("new epoch: record 1 is not the one the transition names")
	}
	return nil
}
