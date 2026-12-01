package verify

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/bigblue-r4/kiss-protocol/pkg/pocverify"
)

// PoCToken is a Proof-of-Control Evidence token (JSON rendering) the
// evaluator asks to have checked alongside the log.
type PoCToken struct {
	Name string // shown in the report, e.g. the file name
	Data []byte
}

// PoCResult is one token's outcome.
type PoCResult struct {
	Name   string   `json:"name"`
	SHA256 string   `json:"sha256"`
	Status Status   `json:"status"`
	Code   string   `json:"code,omitempty"`
	Detail string   `json:"detail,omitempty"`
	Notes  []string `json:"not_checked,omitempty"`
}

// pocTokens checks each token with the clean-room verifier in pkg/pocverify.
// The tokens are checked on their own: nothing ties them to this log.
//
// A rejected token is FAILED: it is malformed, or not signed by a pinned
// key. A token signed with an algorithm the verifier does not implement is
// UNVERIFIABLE, never a pass. It runs even when a log check stopped early.
func (r *Result) pocTokens(o Options) {
	if len(o.PoCTokens) == 0 {
		return
	}
	for _, k := range o.PoCKeys {
		r.Manifest.PoCKeys = append(r.Manifest.PoCKeys, hex.EncodeToString(k))
	}
	for i, t := range o.PoCTokens {
		v := pocverify.Verify(t.Data, o.PoCKeys)
		p := PoCResult{Name: t.Name, SHA256: sha(t.Data), Code: v.Code, Detail: v.Detail, Notes: v.Notes}
		r.Manifest.InputSHA256["poc-token "+t.Name] = p.SHA256
		title := "PoC evidence token " + t.Name
		switch {
		case v.OK():
			p.Status = Verified
			ck := r.add(fmt.Sprintf("poc.token.%d", i), title, Verified, "well formed and signed by a pinned key. Limits: "+strings.Join(v.Notes, "; "))
			ck.Warning = "A valid token shows only that a holder of a pinned key signed these claims; it is not tied to this log."
		case v.Code == pocverify.CodeUnsupportedAlg:
			p.Status = Unverifiable
			r.add(fmt.Sprintf("poc.token.%d", i), title, Unverifiable, v.Detail)
		default:
			p.Status = Failed
			r.add(fmt.Sprintf("poc.token.%d", i), title, Failed, fmt.Sprintf("rejected [%s]: %s", v.Code, v.Detail))
		}
		r.PoC = append(r.PoC, p)
	}
	r.Disclosures = append(r.Disclosures, fmt.Sprintf("THIS RUN: %d Proof-of-Control evidence token(s) checked by the clean-room verifier pkg/pocverify against %s. The tokens are checked on their own, not against this log. VALID is not a conformance, certification or Tier claim, and does not show that the recorded action happened.", len(o.PoCTokens), pocverify.Spec))
}

// ParsePoCKey reads an Ed25519 public key in hex, as poc-verify takes it.
func ParsePoCKey(s string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("want a 32-byte Ed25519 public key in hex")
	}
	return b, nil
}
