package rekor_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bigblue-r4/kiss-protocol/internal/pilot/rekor"
	"github.com/bigblue-r4/kiss-protocol/internal/pilot/rekor/rekortest"
	"github.com/bigblue-r4/kiss-protocol/pkg/logepoch"
)

// Only a SHA-256 Witness head is anchored. The upload goes to the in-process
// test server only.
func TestWitnessHeadDigestSHA256Only(t *testing.T) {
	root := strings.Repeat("ab", 32)
	v2 := logepoch.Head{V: logepoch.HeadV2, Epoch: logepoch.FirstSHA256Epoch, Alg: logepoch.AlgSHA256, Size: 9, Root: root}
	d, err := rekor.WitnessHeadDigest(v2)
	if err != nil {
		t.Fatal(err)
	}
	other := v2
	other.Epoch = logepoch.FirstSHA256Epoch + 1
	if d2, _ := rekor.WitnessHeadDigest(other); d2 == d {
		t.Fatal("digest does not bind the epoch")
	}
	for name, h := range map[string]logepoch.Head{
		"legacy blake3 head":        {Size: 9, Root: root},
		"v2 head relabelled blake3": {V: logepoch.HeadV2, Epoch: logepoch.FirstSHA256Epoch, Alg: logepoch.AlgBLAKE3, Size: 9, Root: root},
		"v2 head for epoch 5":       {V: logepoch.HeadV2, Epoch: logepoch.FirstSHA256Epoch - 1, Alg: logepoch.AlgSHA256, Size: 9, Root: root},
		// The CNSA 2.0 (sha-384) profile is not anchored until a decision
		// on how (docs/crypto/CNSA2.md "Rekor"): refused, never downgraded.
		"v2 sha-384 head": {V: logepoch.HeadV2, Epoch: logepoch.FirstSHA256Epoch, Alg: logepoch.AlgSHA384, Size: 9, Root: strings.Repeat("ab", 48)},
	} {
		if _, err := rekor.WitnessHeadDigest(h); !errors.Is(err, rekor.ErrNotSHA256Head) {
			t.Errorf("%s: %v", name, err)
		}
	}

	srv := rekortest.New()
	ts := httptest.NewServer(srv)
	defer ts.Close()
	priv, pub, _ := rekor.GenerateKey()
	key, _ := rekor.ParsePrivateKey(priv)
	akey, _ := rekor.ParsePublicKey(pub)
	uuid, raw, err := rekor.Upload(context.Background(), ts.Client(), ts.URL, d, key)
	if err != nil {
		t.Fatal(err)
	}
	a := rekor.Anchor{Format: rekor.AnchorFormat, Size: v2.Size, Rekor: ts.URL, UUID: uuid, Entry: raw}
	if _, err := rekor.VerifyAnchor(a, d, srv.Public(), akey); err != nil {
		t.Fatal(err)
	}
}
