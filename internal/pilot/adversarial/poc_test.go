package adversarial

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bigblue-r4/kiss-protocol/internal/pilot/verify"
	"github.com/bigblue-r4/kiss-protocol/pkg/pocverify"
)

// Upstream vectors (spec 54a7bc6) and their published test key.
const (
	vectors   = "../../../pkg/pocverify/testdata/upstream-54a7bc6"
	vectorKey = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
)

func vector(t *testing.T, name string) verify.PoCToken {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(vectors, name))
	if err != nil {
		t.Fatal(err)
	}
	return verify.PoCToken{Name: filepath.Base(name), Data: b}
}

// TestPoCTokensInReport checks that evidence tokens given to the pilot
// verifier are checked by pkg/pocverify and change the overall result only
// as the three statuses allow: a valid token never upgrades a result.
func TestPoCTokensInReport(t *testing.T) {
	key, err := verify.ParsePoCKey(vectorKey)
	if err != nil {
		t.Fatal(err)
	}
	other, _, _ := ed25519.GenerateKey(nil)
	valid := vector(t, "positive/allow-read.json")
	es256 := verify.PoCToken{Name: "es256.json", Data: bytes.Replace(valid.Data, []byte(`"alg": "EdDSA"`), []byte(`"alg": "ES256"`), 1)}
	if bytes.Equal(es256.Data, valid.Data) {
		t.Fatal("ES256 mutation did not apply")
	}

	cases := []struct {
		name    string
		missing bool // the log's public directory is absent
		tokens  []verify.PoCToken
		keys    []ed25519.PublicKey
		overall verify.Status
		token   verify.Status
		code    string
	}{
		{"valid token, intact log", false, []verify.PoCToken{valid}, []ed25519.PublicKey{key}, verify.Verified, verify.Verified, ""},
		{"bad signature", false, []verify.PoCToken{vector(t, "negative/bad-signature.json")}, []ed25519.PublicKey{key}, verify.Failed, verify.Failed, pocverify.CodeSignature},
		{"valid token, key not pinned", false, []verify.PoCToken{valid}, []ed25519.PublicKey{other}, verify.Failed, verify.Failed, pocverify.CodeSignature},
		{"unbound merkle_root (upstream #170)", false, []verify.PoCToken{vector(t, "positive/modify-bound.json")}, []ed25519.PublicKey{key}, verify.Failed, verify.Failed, pocverify.CodeLeafRoot},
		{"unsupported algorithm", false, []verify.PoCToken{es256}, []ed25519.PublicKey{key}, verify.Unverifiable, verify.Unverifiable, pocverify.CodeUnsupportedAlg},
		{"valid token, log missing", true, []verify.PoCToken{valid}, []ed25519.PublicKey{key}, verify.Unverifiable, verify.Verified, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			e, err := newEnv(d)
			if err != nil {
				t.Fatal(err)
			}
			defer e.close()
			if err := e.Grow(5); err != nil {
				t.Fatal(err)
			}
			src := e.Public()
			if tc.missing {
				src = filepath.Join(d, "absent")
			}
			r := e.Verify(src, func(o *verify.Options) { o.PoCTokens, o.PoCKeys = tc.tokens, tc.keys })
			if r.Overall != tc.overall {
				t.Fatalf("overall %s, want %s: %s", r.Overall, tc.overall, r.Summary)
			}
			if len(r.PoC) != 1 || r.PoC[0].Status != tc.token || r.PoC[0].Code != tc.code {
				t.Fatalf("token result %+v, want %s %q", r.PoC, tc.token, tc.code)
			}
			if tc.token == verify.Verified && len(r.PoC[0].Notes) == 0 {
				t.Error("a valid token must list what was not checked")
			}
			if _, ok := r.Manifest.InputSHA256["poc-token "+tc.tokens[0].Name]; !ok || len(r.Manifest.PoCKeys) != 1 {
				t.Errorf("manifest does not record the token and key: %+v", r.Manifest)
			}
			var html bytes.Buffer
			if err := r.WriteHTML(&html); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"Proof-of-Control evidence tokens", tc.tokens[0].Name, "not a conformance, certification or Tier claim"} {
				if !strings.Contains(html.String(), want) {
					t.Errorf("HTML report lacks %q", want)
				}
			}
		})
	}

	// No tokens: no PoC section, no disclosure, unchanged result.
	e, err := newEnv(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	if err := e.Grow(3); err != nil {
		t.Fatal(err)
	}
	r := e.Verify(e.Public(), nil)
	var html bytes.Buffer
	_ = r.WriteHTML(&html)
	if r.Overall != verify.Verified || r.PoC != nil || strings.Contains(html.String(), "Proof-of-Control evidence tokens") {
		t.Errorf("without tokens: overall %s, PoC %v", r.Overall, r.PoC)
	}
}
