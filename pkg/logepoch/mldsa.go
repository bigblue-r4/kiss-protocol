package logepoch

import (
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"filippo.io/mldsa"
)

// ML-DSA-87 (FIPS 204, the CNSA 2.0 signature) as the Witness uses it.
//
// Library: filippo.io/mldsa v1.0.0, the Go standard library's FIPS 204 code
// (crypto/internal/fips140/mldsa, Go 1.26) published as a module by its
// maintainer. From Go 1.27 it is a type alias for crypto/mldsa. Choice and
// pin: docs/crypto/CNSA2.md.

// MLDSAContextTransition is the FIPS 204 context string of every ML-DSA-87
// signature on a transition record.
const MLDSAContextTransition = "kiss-epoch-transition/v1"

// ParseMLDSA87PublicKey decodes an encoded ML-DSA-87 public key (2592 bytes).
func ParseMLDSA87PublicKey(b []byte) (*mldsa.PublicKey, error) {
	if len(b) != mldsa.MLDSA87PublicKeySize {
		return nil, fmt.Errorf("ML-DSA-87 public key is %d bytes, want %d", len(b), mldsa.MLDSA87PublicKeySize)
	}
	return mldsa.NewPublicKey(mldsa.MLDSA87(), b)
}

// ParseMLDSA87PublicKeyHex decodes a hex ML-DSA-87 public key.
func ParseMLDSA87PublicKeyHex(s string) (*mldsa.PublicKey, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, errors.New("ML-DSA-87 public key is not hex")
	}
	return ParseMLDSA87PublicKey(b)
}

// LoadMLDSA87PublicKeyFile reads a public key file: the key in hex, on one
// line (what witness keygen and witness init write as *.mldsa87.pub).
func LoadMLDSA87PublicKeyFile(path string) (*mldsa.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := ParseMLDSA87PublicKeyHex(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

// VerifyMLDSA87 checks a hex ML-DSA-87 signature over msg with the given
// FIPS 204 context.
func VerifyMLDSA87(pub *mldsa.PublicKey, msg []byte, sigHex, context string) error {
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != mldsa.MLDSA87SignatureSize {
		return errors.New("ML-DSA-87 signature missing or malformed")
	}
	if pub.Parameters() != mldsa.MLDSA87() {
		return errors.New("not an ML-DSA-87 key")
	}
	if err := mldsa.Verify(pub, msg, sig, &mldsa.Options{Context: context}); err != nil {
		return errors.New("ML-DSA-87 signature does not verify")
	}
	return nil
}

// SignMLDSA87 signs msg with context, returning hex. Signing is hedged
// (FIPS 204 §3.4: fresh randomness from the OS on every signature).
func SignMLDSA87(priv *mldsa.PrivateKey, msg []byte, context string) (string, error) {
	if priv == nil || priv.PublicKey().Parameters() != mldsa.MLDSA87() {
		return "", errors.New("not an ML-DSA-87 key")
	}
	sig, err := priv.Sign(nil, msg, &mldsa.Options{Context: context})
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sig), nil
}

// KeyID is a short name for an ML-DSA-87 public key in messages: the first
// 16 hex digits of SHA-384 of its encoding. It is never a pin; pins are
// whole keys.
func KeyID(pub *mldsa.PublicKey) string {
	if pub == nil {
		return "<nil>"
	}
	s := sha512.Sum384(pub.Bytes())
	return hex.EncodeToString(s[:8])
}
