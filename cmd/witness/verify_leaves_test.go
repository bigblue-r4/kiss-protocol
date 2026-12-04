package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/bigblue-r4/kiss-protocol/internal/merkle"
)

func TestCmdVerifyLeaves(t *testing.T) {
	var leaves []merkle.Hash
	var raw []byte
	for i := 0; i < 9; i++ {
		l := merkle.HashLeaf([]byte{byte(i)})
		leaves = append(leaves, l)
		raw = append(raw, l...)
	}
	path := filepath.Join(t.TempDir(), "leaves.bin")
	if err := os.WriteFile(path, raw, 0644); err != nil {
		t.Fatal(err)
	}
	root7 := merkle.Root(leaves[:7])
	good := hex.EncodeToString(root7[:])
	bad := hex.EncodeToString(make([]byte, 32))

	for _, tc := range []struct {
		name string
		args []string
		want int
	}{
		{"prefix matches", []string{"--leaves", path, "--size", "7", "--root", good}, 0},
		{"wrong root", []string{"--leaves", path, "--size", "7", "--root", bad}, 1},
		{"wrong size", []string{"--leaves", path, "--size", "8", "--root", good}, 1},
		{"feed too short", []string{"--leaves", path, "--size", "10", "--root", good}, 2},
		{"missing file", []string{"--leaves", path + ".x", "--size", "7", "--root", good}, 2},
		{"bad root hex", []string{"--leaves", path, "--size", "7", "--root", "zz"}, 2},
		{"no args", nil, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errb bytes.Buffer
			if got := cmdVerifyLeaves(tc.args, &out, &errb); got != tc.want {
				t.Fatalf("exit %d, want %d (stderr %q)", got, tc.want, errb.String())
			}
		})
	}
}

// Both Epoch 4 profiles: a sha-384 feed has 48-byte leaves and a 48-byte root;
// read under the wrong --alg it does not verify.
func TestCmdVerifyLeavesProfiles(t *testing.T) {
	for _, a := range []merkle.Alg{merkle.SHA256, merkle.SHA384} {
		t.Run(a.String(), func(t *testing.T) {
			var leaves []merkle.Hash
			var raw []byte
			for i := 0; i < 12; i++ { // 12*32 and 12*48 are both multiples of 32 and 48
				l := a.HashLeaf([]byte{byte(i)})
				leaves = append(leaves, l)
				raw = append(raw, l...)
			}
			path := filepath.Join(t.TempDir(), "leaves.bin")
			if err := os.WriteFile(path, raw, 0o644); err != nil {
				t.Fatal(err)
			}
			root := hex.EncodeToString(a.Root(leaves))
			var out, errb bytes.Buffer
			if rc := cmdVerifyLeaves([]string{"--leaves", path, "--size", "12", "--root", root, "--alg", a.String()}, &out, &errb); rc != 0 {
				t.Fatalf("rc %d %s", rc, errb.String())
			}
			other := merkle.SHA384
			if a == merkle.SHA384 {
				other = merkle.SHA256
			}
			if rc := cmdVerifyLeaves([]string{"--leaves", path, "--size", "12", "--root", root, "--alg", other.String()}, &out, &errb); rc == 0 {
				t.Fatalf("%s feed verified as %s", a, other)
			}
		})
	}
}
