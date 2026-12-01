package adversarial

import (
	"encoding/hex"
	"fmt"

	"github.com/bigblue-r4/kiss-protocol/internal/epochsim"
	"github.com/bigblue-r4/kiss-protocol/internal/merkle"
	"github.com/bigblue-r4/kiss-protocol/internal/pilot/verify"
	"github.com/bigblue-r4/kiss-protocol/internal/store"
	"github.com/bigblue-r4/kiss-protocol/pkg/logepoch"
)

// epochCases attack the Witness log's Epoch 3 → 4 transition (BLAKE3 to
// SHA-256, WP-1): each builds an honest transition with the real store and
// record code (internal/epochsim), changes it, and runs the full cross-epoch
// check (store.VerifyEpochChain). Where an attack needs a key, the case says
// which one the attacker holds; the operator key is never assumed stolen
// except to show that even a signed record cannot roll an epoch back.
func epochCases() []Case {
	run := func(f func(s *epochsim.Scenario) error) func(string) (verify.Status, string, error) {
		return func(dir string) (verify.Status, string, error) {
			s, err := epochsim.Build(dir, 12, 5)
			if err != nil {
				return "", "", err
			}
			if err := f(s); err != nil {
				return verify.Failed, err.Error(), nil
			}
			return verify.Verified, "epoch 3 (blake3) → epoch 4 (sha-256) verified", nil
		}
	}
	chain := func(s *epochsim.Scenario) error { return s.VerifyChain(s.E3Export, s.Bundle, s.E4Export) }
	resignRecord := func(s *epochsim.Scenario, sg epochsim.Signer, f func(t *logepoch.Transition)) error {
		f(&s.Bundle.Record)
		if err := s.Bundle.Record.Sign(sg.Priv); err != nil {
			return err
		}
		return chain(s)
	}
	return []Case{
		{ID: "E01-epoch-honest", Attack: "none: Epoch 3 (BLAKE3) closed, Epoch 4 (SHA-256) joined by an operator-signed transition", ExpectStatus: verify.Verified,
			RunStatus: run(chain)},
		{ID: "E02-transition-forged", Attack: "transition record signed by a key that is not a trusted operator key", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				return resignRecord(s, epochsim.NewSigner(), func(*logepoch.Transition) {})
			})},
		{ID: "E03-transition-edited", Attack: "signed record edited to name an earlier Epoch 3 head", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				s.Bundle.Record.From.Size, s.Bundle.Record.From.Root = s.EarlierE3Head.Size, s.EarlierE3Head.Root
				return chain(s)
			})},
		{ID: "E04-epoch-rollback", Attack: "operator-signed record whose new epoch number goes back (4 → 3)", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				return resignRecord(s, s.Op, func(t *logepoch.Transition) { t.To.Epoch = 3 })
			})},
		{ID: "E05-epoch-skip", Attack: "operator-signed record that skips an epoch (3 → 5)", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				return resignRecord(s, s.Op, func(t *logepoch.Transition) { t.To.Epoch = 5 })
			})},
		{ID: "E06-wrong-alg-record", Attack: "operator-signed record that keeps BLAKE3 for Epoch 4", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				return resignRecord(s, s.Op, func(t *logepoch.Transition) { t.To.Alg = logepoch.AlgBLAKE3 })
			})},
		{ID: "E07-wrong-alg-head", Attack: "Epoch 4 head re-hashed as BLAKE3 and re-signed (attacker holds the Epoch 4 key)", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				x := s.E4Export
				x.Head.Alg = logepoch.AlgBLAKE3
				root := merkle.BLAKE3.Root(leaves(x))
				x.Head.Root = hex.EncodeToString(root[:])
				if err := epochsim.SignHead(&x.Head, s.E4); err != nil {
					return err
				}
				return s.VerifyChain(s.E3Export, s.Bundle, x)
			})},
		{ID: "E08-blake3-record-after-switch", Attack: "a BLAKE3-hashed record slipped into Epoch 4, root and head redone (attacker holds the Epoch 4 key)", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				x := s.E4Export
				last := x.Entries[len(x.Entries)-1]
				l := store.Legacy.LeafHash(last) // BLAKE3 leaf
				x.LeafHashes = append([]string(nil), x.LeafHashes...)
				x.LeafHashes[last.Seq-1] = hex.EncodeToString(l[:])
				root := merkle.SHA256.Root(leaves(x))
				x.Head.Root = hex.EncodeToString(root[:])
				if err := epochsim.SignHead(&x.Head, s.E4); err != nil {
					return err
				}
				return s.VerifyChain(s.E3Export, s.Bundle, x)
			})},
		{ID: "E09-epoch4-as-legacy-head", Attack: "Epoch 4 presented as a legacy (BLAKE3, unnumbered) log, root and head redone (attacker holds the Epoch 4 key)", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				x := s.E4Export
				x.Head.V, x.Head.Epoch, x.Head.Alg, x.Head.MACAlg, x.Head.SigAlg = 0, 0, "", "", ""
				root := merkle.BLAKE3.Root(leaves(x))
				x.Head.Root = hex.EncodeToString(root[:])
				if err := epochsim.SignHead(&x.Head, s.E4); err != nil {
					return err
				}
				return s.VerifyChain(s.E3Export, s.Bundle, x)
			})},
		{ID: "E10-truncate-old-epoch", Attack: "Epoch 3 cut back to an earlier signed head at the boundary", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				x := s.E3Export
				n := s.EarlierE3Head.Size
				x.Head, x.LeafHashes = s.EarlierE3Head, x.LeafHashes[:n]
				var kept []store.Entry
				for _, e := range x.Entries {
					if e.Seq <= n {
						kept = append(kept, e)
					}
				}
				x.Entries = kept
				return s.VerifyChain(x, s.Bundle, s.E4Export)
			})},
		{ID: "E11-old-epoch-extended", Attack: "Epoch 3 keeps growing after the transition (a fork; attacker holds the Epoch 3 key)", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				l, err := store.Open(s.E3Dir, s.Key, s.E3)
				if err != nil {
					return fmt.Errorf("setup: %w", err)
				}
				err = l.Append("INFO", "after_close", "sim", nil)
				_ = l.Close()
				if err != nil {
					return fmt.Errorf("setup: %w", err)
				}
				x, err := store.ExportDir(s.E3Dir, s.Key, store.Filter{})
				if err != nil {
					return fmt.Errorf("setup: %w", err)
				}
				return s.VerifyChain(x, s.Bundle, s.E4Export)
			})},
		{ID: "E12-truncate-new-epoch", Attack: "Epoch 4 cut back below the head the transition was prepared at (attacker holds the Epoch 4 key)", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				x := s.E4Export
				x.LeafHashes = x.LeafHashes[:1]
				x.Entries = x.Entries[:1]
				root := merkle.SHA256.Root(leaves(x))
				x.Head.Size, x.Head.Root = 1, hex.EncodeToString(root[:])
				if err := epochsim.SignHead(&x.Head, s.E4); err != nil {
					return err
				}
				return s.VerifyChain(s.E3Export, s.Bundle, x)
			})},
	}
}

func leaves(x store.Export) [][32]byte {
	out := make([][32]byte, len(x.LeafHashes))
	for i, h := range x.LeafHashes {
		b, _ := hex.DecodeString(h)
		copy(out[i][:], b)
	}
	return out
}
