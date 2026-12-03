package signer

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/mldsa"
)

func TestMLDSA87KeyFile(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadMLDSA87(dir); err == nil {
		t.Fatal("loaded a key that does not exist")
	}
	k, err := CreateMLDSA87(dir)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, MLDSA87SeedFilename))
	if err != nil || fi.Mode().Perm() != 0o400 || fi.Size() != mldsa.PrivateKeySize {
		t.Fatalf("seed file: %v %v", fi.Mode(), err)
	}
	if _, err := CreateMLDSA87(dir); err == nil {
		t.Fatal("CreateMLDSA87 replaced an existing key")
	}
	l, err := LoadMLDSA87(dir)
	if err != nil || !l.PQPublicKey().Equal(k.PQPublicKey()) {
		t.Fatalf("reloaded key differs: %v", err)
	}
	pub, _ := os.ReadFile(filepath.Join(dir, MLDSA87PubFilename))
	if strings.TrimSpace(string(pub)) != hex.EncodeToString(k.PQPublicKey().Bytes()) {
		t.Fatal("public key file does not match")
	}
	msg := []byte("head")
	sig, err := l.SignPQ(msg, "ctx")
	if err != nil {
		t.Fatal(err)
	}
	if mldsa.Verify(k.PQPublicKey(), msg, sig, &mldsa.Options{Context: "ctx"}) != nil {
		t.Fatal("signature does not verify")
	}
	if mldsa.Verify(k.PQPublicKey(), msg, sig, &mldsa.Options{Context: "other"}) == nil {
		t.Fatal("signature verifies under another context")
	}
	_ = os.Chmod(filepath.Join(dir, MLDSA87SeedFilename), 0o600)
	_ = os.WriteFile(filepath.Join(dir, MLDSA87SeedFilename), []byte("short"), 0o600)
	if _, err := LoadMLDSA87(dir); err == nil {
		t.Fatal("loaded a malformed seed")
	}
}

func TestGenerateOperatorKeys(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "op")
	pub, err := GenerateOperatorKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	ed, err := os.ReadFile(filepath.Join(dir, OperatorEd25519Seed))
	if err != nil || len(ed) != ed25519.SeedSize {
		t.Fatalf("ed25519 seed: %v", err)
	}
	if !ed25519.NewKeyFromSeed(ed).Public().(ed25519.PublicKey).Equal(pub.Ed25519) {
		t.Fatal("ed25519 seed does not give the reported key")
	}
	pq, err := LoadMLDSA87Seed(filepath.Join(dir, OperatorMLDSA87Seed))
	if err != nil || !pq.PublicKey().Equal(pub.MLDSA87) {
		t.Fatalf("ml-dsa-87 seed: %v", err)
	}
	for _, n := range []string{OperatorEd25519Seed, OperatorMLDSA87Seed} {
		if fi, _ := os.Stat(filepath.Join(dir, n)); fi.Mode().Perm() != 0o400 {
			t.Fatalf("%s mode %v", n, fi.Mode())
		}
	}
	if _, err := GenerateOperatorKeys(dir); err == nil {
		t.Fatal("replaced an existing operator key set")
	}
	// Two runs never give the same keys.
	other, err := GenerateOperatorKeys(filepath.Join(t.TempDir(), "op2"))
	if err != nil || other.Ed25519.Equal(pub.Ed25519) || other.MLDSA87.Equal(pub.MLDSA87) {
		t.Fatal("two key sets are equal")
	}
}

func TestHybridSigner(t *testing.T) {
	dir := t.TempDir()
	ed, err := NewSoftware(dir)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := CreateMLDSA87(dir)
	if err != nil {
		t.Fatal(err)
	}
	var s Signer = NewHybrid(ed, pq)
	if _, ok := s.(PQ); !ok {
		t.Fatal("Hybrid is not a PQ signer")
	}
	if _, ok := Signer(ed).(PQ); ok {
		t.Fatal("an Ed25519 signer claims to be PQ")
	}
}
