package anchorpolicy

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"github.com/bigblue-r4/kiss-protocol/internal/pilot/rekor"
	"github.com/bigblue-r4/kiss-protocol/pkg/logepoch"
)

func head(alg string) logepoch.Head {
	return logepoch.Head{V: logepoch.HeadV2, Epoch: logepoch.FirstSHA256Epoch, Alg: alg, Size: 9,
		Root: strings.Repeat("ab", logepoch.AlgSize(alg))}
}

var configs = map[string]Config{"default": {}, "public sha384 on": {PublicSHA384: true}}

// A sha-256 head goes to public Rekor over the same SHA-256 digest the Rekor
// package anchors, whatever the flag says.
func TestSHA256HeadToPublicRekor(t *testing.T) {
	h := head(logepoch.AlgSHA256)
	want, err := rekor.WitnessHeadDigest(h)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range configs {
		d, err := Decide(c, h)
		if err != nil || d.Target != PublicRekor || d.DigestAlg != DigestSHA256 || !bytes.Equal(d.Digest, want[:]) {
			t.Errorf("%s: %+v, %v", name, d, err)
		}
	}
}

// A sha-384 head goes to the second witness by default (flag off).
func TestSHA384HeadDefaultsToSecondWitness(t *testing.T) {
	var zero Config
	if zero.PublicSHA384 {
		t.Fatal("public sha-384 anchoring is on by default")
	}
	d, err := Decide(zero, head(logepoch.AlgSHA384))
	if err != nil || d.Target != SecondWitness || d.Digest != nil || d.DigestAlg != "" {
		t.Fatalf("%+v, %v", d, err)
	}
}

// With the flag on, a sha-384 head goes to public Rekor over a 48-byte
// SHA-384 digest.
func TestSHA384HeadPublicWhenEnabled(t *testing.T) {
	d, err := Decide(Config{PublicSHA384: true}, head(logepoch.AlgSHA384))
	if err != nil || d.Target != PublicRekor || d.DigestAlg != DigestSHA384 || len(d.Digest) != 48 {
		t.Fatalf("%+v, %v", d, err)
	}
}

// The hard rule: never a SHA-256 digest of a sha-384 head, by any path.
func TestNeverSHA256OfSHA384Head(t *testing.T) {
	h := head(logepoch.AlgSHA384)
	for name, c := range configs {
		d, err := Decide(c, h)
		if err != nil {
			t.Fatal(name, err)
		}
		if d.DigestAlg == DigestSHA256 || len(d.Digest) == sha256.Size {
			t.Fatalf("%s: a sha-384 head got a SHA-256 digest: %+v", name, d)
		}
	}
	root, _ := h.RootBytes()
	s := sha256.Sum256(h.SigInput(root))
	for _, c := range []struct {
		alg string
		dg  []byte
	}{{DigestSHA256, s[:]}, {DigestSHA384, s[:]}, {"", s[:]}, {DigestSHA256, nil}} {
		if err := CheckDigest(h, c.alg, c.dg); !errors.Is(err, ErrSHA256OfSHA384) {
			t.Errorf("CheckDigest(%q, %d bytes) = %v, want ErrSHA256OfSHA384", c.alg, len(c.dg), err)
		}
	}
	// The Rekor package's own digest refuses the head too.
	if _, err := rekor.WitnessHeadDigest(h); !errors.Is(err, rekor.ErrNotSHA256Head) {
		t.Fatalf("rekor.WitnessHeadDigest accepted a sha-384 head: %v", err)
	}
}

// CheckDigest accepts only the head's own digest.
func TestCheckDigest(t *testing.T) {
	for _, alg := range []string{logepoch.AlgSHA256, logepoch.AlgSHA384} {
		h := head(alg)
		d, err := Decide(Config{PublicSHA384: true}, h)
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckDigest(h, d.DigestAlg, d.Digest); err != nil {
			t.Errorf("%s: own digest refused: %v", alg, err)
		}
		other := head(alg)
		other.Size = 10
		if err := CheckDigest(other, d.DigestAlg, d.Digest); !errors.Is(err, ErrDigestMismatch) {
			t.Errorf("%s: digest of another head accepted: %v", alg, err)
		}
	}
	h := head(logepoch.AlgSHA256)
	root, _ := h.RootBytes()
	if err := CheckDigest(h, DigestSHA384, root[:0]); err == nil {
		t.Error("sha384 digest of a sha-256 head accepted")
	}
}

// Legacy and malformed heads are never anchored.
func TestNotAnchorable(t *testing.T) {
	bad := map[string]logepoch.Head{
		"legacy BLAKE3":      {Size: 9, Root: strings.Repeat("ab", 32)},
		"v2 blake3":          {V: logepoch.HeadV2, Epoch: logepoch.FirstSHA256Epoch, Alg: logepoch.AlgBLAKE3, Size: 9, Root: strings.Repeat("ab", 32)},
		"v2 last legacy":     {V: logepoch.HeadV2, Epoch: logepoch.FirstSHA256Epoch - 1, Alg: logepoch.AlgSHA256, Size: 9, Root: strings.Repeat("ab", 32)},
		"sha-384 short root": {V: logepoch.HeadV2, Epoch: logepoch.FirstSHA256Epoch, Alg: logepoch.AlgSHA384, Size: 9, Root: strings.Repeat("ab", 32)},
	}
	for name, h := range bad {
		for cn, c := range configs {
			if d, err := Decide(c, h); err == nil {
				t.Errorf("%s (%s): anchored %+v", name, cn, d)
			}
		}
	}
}
