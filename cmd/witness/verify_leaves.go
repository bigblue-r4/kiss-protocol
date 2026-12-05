package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/bigblue-r4/kiss-protocol/internal/merkle"
	"github.com/bigblue-r4/kiss-protocol/internal/mirror"
)

// cmdVerifyLeaves checks that the first --size leaves of a leaf feed (a copy
// of a file mirror's leaves.bin) produce --root. Run off-host by a mirror
// puller that keeps its own copy of the feed: it appends new leaves to that
// copy and checks each signed head (whose signature it verifies itself)
// against it. Needs no key and no access to the log.
//
// Exit: 0 match, 1 mismatch (history differs from the leaves held), 2 usage/IO.
func cmdVerifyLeaves(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-leaves", flag.ContinueOnError)
	fs.SetOutput(stderr)
	leavesPath := fs.String("leaves", "", "leaf feed file (consecutive leaf hashes: 32 bytes, 48 for sha-384)")
	size := fs.Uint64("size", 0, "tree size from the signed head")
	rootHex := fs.String("root", "", "hex Merkle root from the signed head")
	algName := fs.String("alg", "", `the head's tree algorithm: "sha-256" or "sha-384" (Epoch 6 on), or "blake3"; empty: legacy blake3`)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *leavesPath == "" || *rootHex == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: witness verify-leaves --leaves FILE --size N --root HEX [--alg sha-256|sha-384|blake3]")
		return 2
	}
	alg, err := leafAlg(*algName, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "verify-leaves: %v\n", err)
		return 2
	}
	root, err := hex.DecodeString(*rootHex)
	if err != nil || len(root) != alg.Size() {
		fmt.Fprintf(stderr, "verify-leaves: --root must be %d hex characters for %s\n", 2*alg.Size(), alg)
		return 2
	}
	f, err := os.Open(*leavesPath)
	if err != nil {
		fmt.Fprintf(stderr, "verify-leaves: %v\n", err)
		return 2
	}
	defer f.Close()
	leaves, err := mirror.ReadLeaves(f, alg)
	if err != nil {
		fmt.Fprintf(stderr, "verify-leaves: %v\n", err)
		return 2
	}
	if err := mirror.VerifyLeafRoot(alg, leaves, *size, root); err != nil {
		fmt.Fprintf(stderr, "verify-leaves: FAIL size=%d: %v\n", *size, err)
		if errors.Is(err, mirror.ErrLeafRootMismatch) {
			return 1
		}
		return 2
	}
	fmt.Fprintf(stdout, "verify-leaves: OK size=%d root=%s\n", *size, *rootHex)
	return 0
}

// leafAlg resolves --alg for commands that work from a bare leaf feed, which
// carries no head. Empty means a legacy (Epoch ≤3, BLAKE3) feed, the only kind
// that existed before --alg; it is said on stderr so it is never silent.
func leafAlg(name string, stderr io.Writer) (merkle.Alg, error) {
	if name == "" {
		fmt.Fprintln(stderr, "NOTE  --alg not given: treating the feed as a legacy (epoch ≤3) BLAKE3 tree; pass --alg sha-256 or sha-384 for Epoch 6 and later")
		return merkle.BLAKE3, nil
	}
	return merkle.ParseAlg(name)
}
