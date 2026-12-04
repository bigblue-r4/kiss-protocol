package adversarial

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/bigblue-r4/kiss-protocol/internal/epochsim"
	"github.com/bigblue-r4/kiss-protocol/internal/merkle"
	"github.com/bigblue-r4/kiss-protocol/internal/pilot/verify"
	"github.com/bigblue-r4/kiss-protocol/internal/store"
	"github.com/bigblue-r4/kiss-protocol/pkg/logepoch"
)

// epochCases attack the Witness log's Epoch 5 → 6 transition (BLAKE3 to
// SHA-2, WP-1, with the CNSA 2.0 amendment): each builds an honest transition
// with the real store and record code (internal/epochsim), changes it, and
// runs the full cross-epoch check (store.VerifyEpochChain).
//
// Every case runs on both Epoch 6 hash profiles, sha-256 and sha-384, and
// reports its expected status only if both profiles give it; a split result
// is reported UNVERIFIABLE, which matches no case.
//
// Where an attack needs a key, the case says which one the attacker holds.
// The operator keys are never assumed stolen except to show what a signed
// record still cannot do.
func epochCases() []Case {
	run := func(f func(s *epochsim.Scenario) error) func(string) (verify.Status, string, error) {
		return func(dir string) (verify.Status, string, error) {
			var ok, failed []string
			for _, alg := range epochsim.Profiles {
				s, err := epochsim.BuildProfile(dir+"/"+alg, alg, 12, 5)
				if err != nil {
					return "", "", err
				}
				if err := f(s); err != nil {
					failed = append(failed, alg+": "+err.Error())
				} else {
					ok = append(ok, alg)
				}
			}
			switch {
			case len(failed) == 0:
				return verify.Verified, "epoch 5 (blake3) → epoch 6 verified on " + strings.Join(ok, " and "), nil
			case len(ok) == 0:
				return verify.Failed, strings.Join(failed, "; "), nil
			}
			return verify.Unverifiable, fmt.Sprintf("profiles disagree: verified on %s; %s", strings.Join(ok, ", "), strings.Join(failed, "; ")), nil
		}
	}
	chain := func(s *epochsim.Scenario) error { return s.VerifyChain(s.E3Export, s.Bundle, s.E4Export) }
	resignRecord := func(s *epochsim.Scenario, op epochsim.Signer, f func(t *logepoch.Transition)) error {
		f(&s.Bundle.Record)
		n := s.NewOp.HybridKey()
		if err := s.Bundle.Record.Sign(op.HybridKey(), &n); err != nil {
			return err
		}
		return chain(s)
	}
	// redoE4 recomputes the Epoch 6 export's root under alg from its leaves
	// and re-signs the head with sg (an attacker holding those keys).
	redoE4 := func(s *epochsim.Scenario, x store.Export, alg merkle.Alg, sg epochsim.HeadSigner) error {
		ls, err := epochsim.Leaves(x)
		if err != nil {
			return err
		}
		x.Head.Root = hex.EncodeToString(alg.Root(ls))
		if err := epochsim.SignHead(&x.Head, sg); err != nil {
			return err
		}
		return s.VerifyChain(s.E3Export, s.Bundle, x)
	}
	flip := func(h string) string {
		b, _ := hex.DecodeString(h)
		if len(b) > 0 {
			b[len(b)/2] ^= 1
		}
		return hex.EncodeToString(b)
	}
	return []Case{
		{ID: "E01-epoch-honest", Attack: "none: Epoch 5 (BLAKE3) closed, Epoch 6 (sha-256, and sha-384) joined by a transition signed by the old operator key and the new Ed25519 + ML-DSA-87 operator keys", ExpectStatus: verify.Verified,
			RunStatus: run(chain)},
		{ID: "E02-transition-forged", Attack: "transition record signed by a key that is not a trusted operator key", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				return resignRecord(s, epochsim.NewSigner(), func(*logepoch.Transition) {})
			})},
		{ID: "E03-transition-edited", Attack: "signed record edited to name an earlier Epoch 5 head", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				s.Bundle.Record.From.Size, s.Bundle.Record.From.Root = s.EarlierE3Head.Size, s.EarlierE3Head.Root
				return chain(s)
			})},
		{ID: "E04-epoch-rollback", Attack: "operator-signed record whose new epoch number goes back (6 → 5)", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				return resignRecord(s, s.Op, func(t *logepoch.Transition) { t.To.Epoch = logepoch.FirstSHA256Epoch - 1 })
			})},
		{ID: "E05-epoch-skip", Attack: "operator-signed record that skips an epoch (5 → 7)", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				return resignRecord(s, s.Op, func(t *logepoch.Transition) { t.To.Epoch = logepoch.FirstSHA256Epoch + 1 })
			})},
		{ID: "E06-wrong-alg-record", Attack: "operator-signed record that keeps BLAKE3 for Epoch 6", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				return resignRecord(s, s.Op, func(t *logepoch.Transition) {
					t.To.Alg = logepoch.AlgBLAKE3
					l := merkle.BLAKE3.HashLeaf([]byte(s.Bundle.FirstEntry))
					t.To.FirstLeaf = hex.EncodeToString(l)
				})
			})},
		{ID: "E07-wrong-alg-head", Attack: "Epoch 6 head re-hashed as BLAKE3 and re-signed (attacker holds both Epoch 6 keys)", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				x := s.E4Export
				x.Head.Alg, x.Head.MACAlg = logepoch.AlgBLAKE3, ""
				return redoE4(s, x, merkle.BLAKE3, s.E4)
			})},
		{ID: "E08-blake3-record-after-switch", Attack: "a BLAKE3-hashed record slipped into Epoch 6, root and head redone (attacker holds both Epoch 6 keys)", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				x := s.E4Export
				last := x.Entries[len(x.Entries)-1]
				x.LeafHashes = append([]string(nil), x.LeafHashes...)
				x.LeafHashes[last.Seq-1] = hex.EncodeToString(store.Legacy.LeafHash(last)) // BLAKE3 leaf, 32 bytes
				if s.Alg == logepoch.AlgSHA384 {
					// A 32-byte leaf cannot even sit in a sha-384 tree; pad it
					// so the attack reaches the root check.
					x.LeafHashes[last.Seq-1] += strings.Repeat("00", 16)
				}
				return redoE4(s, x, s.Params.Alg, s.E4)
			})},
		{ID: "E09-epoch6-as-legacy-head", Attack: "Epoch 6 presented as a legacy (BLAKE3, unnumbered, Ed25519-only) log: every leaf and the root redone in BLAKE3 (attacker holds the Epoch 6 Ed25519 key)", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				x := s.E4Export
				x.Head = store.TreeHead{Size: x.Head.Size, PrevRoot: x.Head.PrevRoot, Timestamp: x.Head.Timestamp}
				x.LeafHashes = make([]string, len(s.E4Export.LeafHashes))
				for i, e := range x.Entries {
					x.LeafHashes[i] = hex.EncodeToString(store.Legacy.LeafHash(e))
				}
				return redoE4(s, x, merkle.BLAKE3, epochsim.Signer{Priv: s.E4.Priv})
			})},
		{ID: "E10-truncate-old-epoch", Attack: "Epoch 5 cut back to an earlier signed head at the boundary", ExpectStatus: verify.Failed,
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
		{ID: "E11-old-epoch-extended", Attack: "Epoch 5 keeps growing after the transition (a fork; attacker holds the Epoch 5 key)", ExpectStatus: verify.Failed,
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
		{ID: "E12-truncate-new-epoch", Attack: "Epoch 6 cut back below the head the transition was prepared at (attacker holds both Epoch 6 keys)", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				x := s.E4Export
				x.LeafHashes = x.LeafHashes[:1]
				x.Entries = x.Entries[:1]
				x.Head.Size = 1
				return redoE4(s, x, s.Params.Alg, s.E4)
			})},
		// CNSA 2.0 amendment: hybrid signatures, key rotation, recorded profile.
		{ID: "E13-head-pq-stripped", Attack: "Epoch 6 head with its ML-DSA-87 signature removed, Ed25519 intact", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				x := s.E4Export
				x.Head.PQSigAlg, x.Head.PQSignature, x.Head.PQSignerKey = "", "", ""
				return s.VerifyChain(s.E3Export, s.Bundle, x)
			})},
		{ID: "E14-head-pq-invalid", Attack: "Epoch 6 head with a corrupted ML-DSA-87 signature, Ed25519 intact", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				x := s.E4Export
				x.Head.PQSignature = flip(x.Head.PQSignature)
				return s.VerifyChain(s.E3Export, s.Bundle, x)
			})},
		{ID: "E15-head-ed25519-invalid", Attack: "Epoch 6 head with a corrupted Ed25519 signature, ML-DSA-87 intact", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				x := s.E4Export
				x.Head.Signature = flip(x.Head.Signature)
				return s.VerifyChain(s.E3Export, s.Bundle, x)
			})},
		{ID: "E16-head-classical-forgery", Attack: "a record of Epoch 6 rewritten, the head re-signed with the real Ed25519 key (as a quantum attacker could) and the attacker's own ML-DSA-87 key", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				x := s.E4Export
				x.Entries = append([]store.Entry(nil), x.Entries...)
				x.LeafHashes = append([]string(nil), x.LeafHashes...)
				last := len(x.Entries) - 1
				x.Entries[last].Event = "rewritten"
				x.LeafHashes[x.Entries[last].Seq-1] = hex.EncodeToString(s.Params.LeafHash(x.Entries[last]))
				forger := epochsim.Hybrid{Priv: s.E4.Priv, PQ: epochsim.NewHybrid().PQ}
				return redoE4(s, x, s.Params.Alg, forger)
			})},
		{ID: "E17-no-key-rotation", Attack: "transition signed by the old operator key only, no new Ed25519 + ML-DSA-87 operator keys", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				if err := s.Bundle.Record.Sign(s.Op.HybridKey(), nil); err != nil {
					return err
				}
				return chain(s)
			})},
		{ID: "E18-record-pq-missing", Attack: "transition whose new operator ML-DSA-87 signature is removed", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				n := *s.Bundle.Record.NewOperator
				n.PQSig = ""
				s.Bundle.Record.NewOperator = &n
				return chain(s)
			})},
		{ID: "E19-record-pq-invalid", Attack: "transition whose new operator ML-DSA-87 signature is corrupted", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				n := *s.Bundle.Record.NewOperator
				n.PQSig = flip(n.PQSig)
				s.Bundle.Record.NewOperator = &n
				return chain(s)
			})},
		{ID: "E20-stolen-old-operator", Attack: "attacker with the old operator key rotates to keys of its own; the verifier pins the operator's published new keys", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				mine := epochsim.NewHybrid().HybridKey()
				if err := s.Bundle.Record.Sign(s.Op.HybridKey(), &mine); err != nil {
					return err
				}
				k := s.Keys()
				pins := s.NewOp.Pins()
				k.NewOperator = &pins
				return s.VerifyChainKeys(s.E3Export, s.Bundle, s.E4Export, k)
			})},
		{ID: "E21-profile-swap", Attack: "Epoch 6 log re-hashed under the other SHA-2 profile than the record names, head re-signed (attacker holds both Epoch 6 keys)", ExpectStatus: verify.Failed,
			RunStatus: run(func(s *epochsim.Scenario) error {
				other := logepoch.AlgSHA384
				if s.Alg == other {
					other = logepoch.AlgSHA256
				}
				a, _ := merkle.ParseAlg(other)
				x := s.E4Export
				x.Head.Alg, x.Head.MACAlg = other, logepoch.MACAlgFor(other)
				x.LeafHashes = make([]string, len(s.E4Export.LeafHashes))
				for i, e := range x.Entries {
					x.LeafHashes[i] = hex.EncodeToString(store.Params{Epoch: logepoch.FirstSHA256Epoch, Alg: a}.LeafHash(e))
				}
				return redoE4(s, x, a, s.E4)
			})},
	}
}
