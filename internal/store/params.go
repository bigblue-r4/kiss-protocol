package store

import (
	"errors"
	"fmt"
	"os"

	"github.com/bigblue-r4/kiss-protocol/internal/merkle"
	"github.com/bigblue-r4/kiss-protocol/pkg/logepoch"
)

// Params are a log's epoch parameters: its epoch number and the hash
// algorithm of its Merkle tree. They are fixed for the life of a log and are
// recorded in every head from Epoch 4 (format v2, logepoch.Head).
//
// Epoch 0 means a legacy log whose epoch number was never recorded (epochs
// 1–3). Legacy logs are BLAKE3 and write the legacy (v1) head, unchanged, so
// an existing Epoch 3 log and its off-host verifiers are not affected by this
// code. Every other combination is set explicitly; nothing is defaulted.
type Params struct {
	Epoch uint64
	Alg   merkle.Alg
}

// Legacy is the parameter set of every log written before epochs were
// recorded: BLAKE3, v1 heads. Open and OpenTrusting use it.
var Legacy = Params{Alg: merkle.BLAKE3}

// ErrEpochMismatch reports a log whose recorded epoch or algorithm is not the
// one the caller declared (for example an Epoch 4 log opened as legacy, or a
// legacy log opened as Epoch 4).
var ErrEpochMismatch = errors.New("store: log epoch parameters do not match")

// NewParams validates an epoch and algorithm name, as written in the witness
// config (log_epoch, log_hash_alg).
func NewParams(epoch uint64, alg string) (Params, error) {
	a, err := merkle.ParseAlg(alg)
	if err != nil {
		return Params{}, err
	}
	p := Params{Epoch: epoch, Alg: a}
	return p, p.Check()
}

// Check enforces the epoch rules: legacy (v1) logs are BLAKE3 and epoch ≤3;
// a numbered log from Epoch 4 is SHA-256 or SHA-384, the profile chosen at
// init (logepoch.CheckEpochAlg).
func (p Params) Check() error {
	if p.legacy() {
		if p.Alg != merkle.BLAKE3 {
			return fmt.Errorf("%w: epoch %d with %s", logepoch.ErrEpochAlg, p.Epoch, p.Alg)
		}
		return nil
	}
	return logepoch.CheckEpochAlg(p.Epoch, p.Alg.String())
}

// legacy reports a v1-head log: BLAKE3, epoch 0 (unrecorded) to 3.
func (p Params) legacy() bool { return p.Epoch < logepoch.FirstSHA256Epoch }

func (p Params) String() string {
	if p.Epoch == 0 {
		return "legacy (" + p.Alg.String() + ")"
	}
	return fmt.Sprintf("epoch %d (%s)", p.Epoch, p.Alg)
}

// HeadParams returns the parameters a stored head declares: Legacy for a v1
// head, the recorded epoch and algorithm for a v2 head (checked).
func HeadParams(h TreeHead) (Params, error) {
	if err := h.CheckFormat(); err != nil {
		return Params{}, err
	}
	if h.Legacy() {
		return Legacy, nil
	}
	return NewParams(h.Epoch, h.Alg)
}

// matches reports whether a head of parameters got may belong to a log
// declared as p. A legacy log's head carries no epoch, so any legacy p
// (epoch 0–3) accepts a v1 head.
func (p Params) matches(got Params) bool {
	if p.legacy() || got.legacy() {
		return p.legacy() && got.legacy() && p.Alg == got.Alg
	}
	return p == got
}

// DirParams reads the parameters the stored head in dir declares, without
// verifying the head. ok is false when there is no head yet.
func DirParams(dir string) (p Params, ok bool, err error) {
	h, err := readStoredHead(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return Params{}, false, nil
		}
		return Params{}, false, err
	}
	p, err = HeadParams(h)
	return p, err == nil, err
}

// LeafHash returns the Merkle leaf hash of e for a log with these parameters.
func (p Params) LeafHash(e Entry) merkle.Hash { return leafHash(p.Alg, e) }
