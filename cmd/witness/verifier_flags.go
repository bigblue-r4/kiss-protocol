package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"filippo.io/mldsa"

	"github.com/bigblue-r4/kiss-protocol/internal/soul"
	"github.com/bigblue-r4/kiss-protocol/pkg/logepoch"
)

// parseVerifierPins removes pin flags while preserving command-specific arguments.
//
// --pubkey and --pubkey-file pin Ed25519 keys; --pq-pubkey-file pins an
// ML-DSA-87 key (hex, one per file: the witness's signing.mldsa87.pub). An
// Epoch 6 log verifies only with both kinds pinned.
func parseVerifierPins(args []string) (logepoch.Pins, []string, error) {
	var pins []ed25519.PublicKey
	var pq []*mldsa.PublicKey
	var rest []string
	requested := false
	requirePins := false
	for i := 0; i < len(args); i++ {
		name, value, equal := strings.Cut(args[i], "=")
		if name == "--require-pins" {
			if equal {
				return logepoch.Pins{}, nil, fmt.Errorf("--require-pins does not accept a value")
			}
			requirePins = true
			continue
		}
		if name != "--pubkey" && name != "--pubkey-file" && name != "--pq-pubkey-file" {
			rest = append(rest, args[i])
			continue
		}
		requested = true
		if !equal {
			i++
			if i == len(args) {
				return logepoch.Pins{}, nil, fmt.Errorf("%s requires a value", name)
			}
			value = args[i]
		}
		if name == "--pq-pubkey-file" {
			k, err := logepoch.LoadMLDSA87PublicKeyFile(value)
			if err != nil {
				return logepoch.Pins{}, nil, fmt.Errorf("--pq-pubkey-file: %w", err)
			}
			pq = append(pq, k)
			continue
		}
		if name == "--pubkey" {
			raw, err := hex.DecodeString(value)
			if err != nil || len(raw) != ed25519.PublicKeySize {
				return logepoch.Pins{}, nil, fmt.Errorf("--pubkey requires a 32-byte Ed25519 public key in hex")
			}
			pins = append(pins, ed25519.PublicKey(raw))
		} else {
			entries, err := soul.LoadAllowlist(value)
			if err != nil {
				return logepoch.Pins{}, nil, fmt.Errorf("--pubkey-file: %w", err)
			}
			for _, entry := range entries {
				pins = append(pins, entry.PubKey)
			}
		}
	}
	if len(pq) > 0 && len(pins) == 0 {
		return logepoch.Pins{}, nil, fmt.Errorf("--pq-pubkey-file pins the ML-DSA-87 half: give the Ed25519 key too (--pubkey)")
	}
	if requirePins && len(pins) == 0 {
		return logepoch.Pins{}, nil, fmt.Errorf("--require-pins requires a trusted --pubkey or non-empty --pubkey-file")
	}
	if requested && len(pins) == 0 {
		return logepoch.Pins{}, nil, fmt.Errorf("--pubkey-file contains no public keys")
	}
	return logepoch.Pins{Ed25519: pins, MLDSA87: pq}, rest, nil
}

func verifierPins(args []string) (logepoch.Pins, []string) {
	pins, rest, err := parseVerifierPins(args)
	if err != nil {
		fatal("%v", err)
	}
	if len(pins.Ed25519) == 0 {
		fmt.Fprintln(os.Stderr, "NOTE  signer not pinned: pass --pubkey to check who signed this log")
	}
	return pins, rest
}
