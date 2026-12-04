package signer

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"filippo.io/mldsa"
)

// ML-DSA-87 (FIPS 204) is the post-quantum half of every Epoch 4 tree-head
// signature (pkg/logepoch). No hardware token the witness supports holds an
// ML-DSA key today (YubiKey PIV is Ed25519/ECDSA/RSA), so the ML-DSA-87 key
// is always a software key file, whatever backend holds the Ed25519 key.
// docs/crypto/CNSA2.md lists that as a gap.

// MLDSA87SeedFilename is the witness's ML-DSA-87 private key: the 32-byte
// FIPS 204 seed ξ, mode 0400, in the signer's key directory.
const MLDSA87SeedFilename = "signing.mldsa87.seed"

// MLDSA87PubFilename is its public key, hex on one line, for pinning.
const MLDSA87PubFilename = "signing.mldsa87.pub"

// PQ is implemented by a signer that also signs with ML-DSA-87.
type PQ interface {
	// SignPQ returns an ML-DSA-87 signature over message with the FIPS 204
	// context string context.
	SignPQ(message []byte, context string) ([]byte, error)
	// PQPublicKey returns the ML-DSA-87 public key.
	PQPublicKey() *mldsa.PublicKey
}

// MLDSA87 is a software ML-DSA-87 key.
type MLDSA87 struct {
	priv *mldsa.PrivateKey
}

// SignPQ signs (hedged: fresh OS randomness per signature, FIPS 204 §3.4).
func (k *MLDSA87) SignPQ(message []byte, context string) ([]byte, error) {
	return k.priv.Sign(nil, message, &mldsa.Options{Context: context})
}

// PQPublicKey returns the public key.
func (k *MLDSA87) PQPublicKey() *mldsa.PublicKey { return k.priv.PublicKey() }

// CreateMLDSA87 generates a new ML-DSA-87 key in keyDir from the operating
// system's CSPRNG (crypto/rand: getrandom(2) on Linux) and writes the seed
// (0400) and the public key. It refuses to replace an existing seed: that
// would change the witness's identity.
func CreateMLDSA87(keyDir string) (*MLDSA87, error) {
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("ml-dsa-87: create key dir: %w", err)
	}
	seed := make([]byte, mldsa.PrivateKeySize)
	if _, err := rand.Read(seed); err != nil {
		return nil, fmt.Errorf("ml-dsa-87: generate seed: %w", err)
	}
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		return nil, err
	}
	if err := writeNewKey(filepath.Join(keyDir, MLDSA87SeedFilename), seed); err != nil {
		return nil, fmt.Errorf("ml-dsa-87: write key: %w", err)
	}
	pub := []byte(hex.EncodeToString(priv.PublicKey().Bytes()) + "\n")
	if err := os.WriteFile(filepath.Join(keyDir, MLDSA87PubFilename), pub, 0o644); err != nil {
		return nil, fmt.Errorf("ml-dsa-87: write public key: %w", err)
	}
	return &MLDSA87{priv: priv}, nil
}

// LoadMLDSA87 loads the ML-DSA-87 key in keyDir. A missing key is an error,
// never a reason to make one: CreateMLDSA87 runs at witness init.
func LoadMLDSA87(keyDir string) (*MLDSA87, error) {
	path := filepath.Join(keyDir, MLDSA87SeedFilename)
	seed, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("ml-dsa-87: no key at %s: an Epoch 4 log is initialized with one (witness init)", path)
		}
		return nil, fmt.Errorf("ml-dsa-87: read key: %w", err)
	}
	if len(seed) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("ml-dsa-87: key file %s is %d bytes, want a %d-byte seed; refusing to replace it", path, len(seed), mldsa.PrivateKeySize)
	}
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		return nil, err
	}
	return &MLDSA87{priv: priv}, nil
}

// NewMLDSA87FromKey wraps an in-memory key (tests and simulations).
func NewMLDSA87FromKey(priv *mldsa.PrivateKey) (*MLDSA87, error) {
	if priv == nil || priv.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, errors.New("ml-dsa-87: not an ML-DSA-87 key")
	}
	return &MLDSA87{priv: priv}, nil
}

// Hybrid is an Ed25519 signer and an ML-DSA-87 key used together: the
// signer of an Epoch 4 log. It implements Signer and PQ.
type Hybrid struct {
	Ed Signer
	PQ *MLDSA87
}

// NewHybrid pairs ed with pq.
func NewHybrid(ed Signer, pq *MLDSA87) *Hybrid { return &Hybrid{Ed: ed, PQ: pq} }

// Sign is the Ed25519 signature.
func (h *Hybrid) Sign(message []byte) ([]byte, error) { return h.Ed.Sign(message) }

// PublicKey is the Ed25519 public key.
func (h *Hybrid) PublicKey() ed25519.PublicKey { return h.Ed.PublicKey() }

// SignPQ is the ML-DSA-87 signature.
func (h *Hybrid) SignPQ(message []byte, context string) ([]byte, error) {
	return h.PQ.SignPQ(message, context)
}

// PQPublicKey is the ML-DSA-87 public key.
func (h *Hybrid) PQPublicKey() *mldsa.PublicKey { return h.PQ.PQPublicKey() }

// LoadMLDSA87Seed reads an ML-DSA-87 private key from a 32-byte seed file
// (an operator key from GenerateOperatorKeys, or the witness's own).
func LoadMLDSA87Seed(path string) (*mldsa.PrivateKey, error) {
	seed, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(seed) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("%s: not a %d-byte ML-DSA-87 seed", path, mldsa.PrivateKeySize)
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
}

// Operator key set file names, as GenerateOperatorKeys writes them.
const (
	OperatorEd25519Seed = "operator.ed25519.seed"
	OperatorEd25519Pub  = "operator.ed25519.pub"
	OperatorMLDSA87Seed = "operator.mldsa87.seed"
	OperatorMLDSA87Pub  = "operator.mldsa87.pub"
)

// OperatorPublicKeys are the public halves of a new operator key set.
type OperatorPublicKeys struct {
	Ed25519 ed25519.PublicKey
	MLDSA87 *mldsa.PublicKey
}

// GenerateOperatorKeys makes a new operator key set in dir: an Ed25519 seed
// and an ML-DSA-87 seed, both 32 bytes from the operating system's CSPRNG
// (crypto/rand, which on Linux is getrandom(2)), written 0400, and their
// public keys in hex. It refuses to replace any existing key file. It is for
// the operator's own device: `witness epoch keygen` refuses to run in CI.
func GenerateOperatorKeys(dir string) (OperatorPublicKeys, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return OperatorPublicKeys{}, err
	}
	for _, n := range []string{OperatorEd25519Seed, OperatorEd25519Pub, OperatorMLDSA87Seed, OperatorMLDSA87Pub} {
		if _, err := os.Lstat(filepath.Join(dir, n)); err == nil {
			return OperatorPublicKeys{}, fmt.Errorf("%s already exists: refusing to replace a key", filepath.Join(dir, n))
		}
	}
	edSeed := make([]byte, ed25519.SeedSize)
	pqSeed := make([]byte, mldsa.PrivateKeySize)
	if _, err := rand.Read(edSeed); err != nil {
		return OperatorPublicKeys{}, err
	}
	if _, err := rand.Read(pqSeed); err != nil {
		return OperatorPublicKeys{}, err
	}
	ed := ed25519.NewKeyFromSeed(edSeed)
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), pqSeed)
	if err != nil {
		return OperatorPublicKeys{}, err
	}
	if err := writeNewKey(filepath.Join(dir, OperatorEd25519Seed), edSeed); err != nil {
		return OperatorPublicKeys{}, err
	}
	if err := writeNewKey(filepath.Join(dir, OperatorMLDSA87Seed), pqSeed); err != nil {
		return OperatorPublicKeys{}, err
	}
	pub := OperatorPublicKeys{Ed25519: ed.Public().(ed25519.PublicKey), MLDSA87: pq.PublicKey()}
	if err := os.WriteFile(filepath.Join(dir, OperatorEd25519Pub), []byte(hex.EncodeToString(pub.Ed25519)+"\n"), 0o644); err != nil {
		return OperatorPublicKeys{}, err
	}
	if err := os.WriteFile(filepath.Join(dir, OperatorMLDSA87Pub), []byte(hex.EncodeToString(pub.MLDSA87.Bytes())+"\n"), 0o644); err != nil {
		return OperatorPublicKeys{}, err
	}
	return pub, nil
}
