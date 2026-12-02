package merkle

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bigblue-r4/kiss-protocol/pkg/pocverify"
	"github.com/bigblue-r4/kiss-protocol/pkg/tlog"
	xtlog "golang.org/x/mod/sumdb/tlog"
)

func TestParseAlg(t *testing.T) {
	for _, a := range []Alg{BLAKE3, SHA256} {
		got, err := ParseAlg(a.String())
		if err != nil || got != a {
			t.Fatalf("ParseAlg(%q) = %v, %v", a.String(), got, err)
		}
	}
	// C7.7.3: no assumed algorithm for an unidentified digest.
	for _, bad := range []string{"", "SHA-256", "sha256", "sha-384", "blake2b"} {
		if _, err := ParseAlg(bad); err == nil {
			t.Errorf("ParseAlg(%q) accepted", bad)
		}
	}
	if Alg(0).Valid() || Alg(9).Valid() {
		t.Fatal("invalid Alg reported valid")
	}
}

func TestInvalidAlgPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("hashing with the zero Alg did not panic")
		}
	}()
	Alg(0).HashLeaf([]byte("x"))
}

// The SHA256 tree is the RFC 6962 tree: compare it with two independent
// implementations, pkg/tlog and the Go checksum database's sumdb/tlog.
func TestSHA256MatchesOracles(t *testing.T) {
	if SHA256.Root(nil) != tlog.Root(nil) {
		t.Fatal("empty root differs from RFC 6962 (SHA-256 of the empty string)")
	}
	var leaves [][32]byte
	var hashes []xtlog.Hash
	for n := 1; n <= 70; n++ {
		data := []byte(fmt.Sprintf("record %d", n))
		lh := SHA256.HashLeaf(data)
		if lh != tlog.HashLeaf(data) || lh != [32]byte(xtlog.RecordHash(data)) {
			t.Fatalf("leaf %d differs from the oracles", n)
		}
		leaves = append(leaves, lh)
		stored, err := xtlog.StoredHashes(int64(n-1), data, xtlog.HashReaderFunc(func(idx []int64) ([]xtlog.Hash, error) {
			out := make([]xtlog.Hash, len(idx))
			for i, x := range idx {
				out[i] = hashes[x]
			}
			return out, nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, stored...)
		want, err := xtlog.TreeHash(int64(n), xtlog.HashReaderFunc(func(idx []int64) ([]xtlog.Hash, error) {
			out := make([]xtlog.Hash, len(idx))
			for i, x := range idx {
				out[i] = hashes[x]
			}
			return out, nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		root := SHA256.Root(leaves)
		if root != [32]byte(want) || root != tlog.Root(leaves) {
			t.Fatalf("root of %d leaves differs from the oracles", n)
		}
		for i := 0; i < n; i += 7 {
			p, err := SHA256.Prove(leaves, uint64(i))
			if err != nil {
				t.Fatal(err)
			}
			if err := SHA256.Verify(root, leaves[i], p); err != nil {
				t.Fatalf("n=%d i=%d: %v", n, i, err)
			}
			if BLAKE3.Verify(root, leaves[i], p) == nil && n > 1 {
				t.Fatalf("n=%d i=%d: a SHA-256 proof verified as BLAKE3", n, i)
			}
		}
		for m := 1; m < n; m += 5 {
			c, err := SHA256.ProveConsistency(leaves, uint64(m))
			if err != nil {
				t.Fatal(err)
			}
			if err := SHA256.VerifyConsistency(SHA256.Root(leaves[:m]), root, c); err != nil {
				t.Fatalf("consistency %d→%d: %v", m, n, err)
			}
		}
	}
}

// The legacy tree is unchanged: the package-level functions are BLAKE3, and
// BLAKE3 and SHA-256 never agree.
func TestLegacyIsBLAKE3(t *testing.T) {
	d := []byte("epoch 3 record")
	if HashLeaf(d) != BLAKE3.HashLeaf(d) || HashLeaf(d) == SHA256.HashLeaf(d) {
		t.Fatal("package-level HashLeaf is not the BLAKE3 leaf")
	}
	// Pinned value, so a change to the legacy hash is caught: BLAKE3-256 of
	// 0x00 || "epoch 3 record".
	got := hex.EncodeToString(func() []byte { h := HashLeaf(d); return h[:] }())
	if got != legacyLeafPin {
		t.Fatalf("legacy BLAKE3 leaf changed: %s", got)
	}
	if Root(nil) != [32]byte{} {
		t.Fatal("legacy empty root changed")
	}
}

// Spec test vectors (ov-poc-standard 54a7bc6, schema/vectors): a positive
// token with tree_size 1 has a merkle_root that is the SHA-256 leaf of
// canonical({"snapshot", "verdict"}) (canonicalization.md "The leaf and the
// tree"). SHA256.Root over that one leaf must give the published root.
// modify-bound.json is excluded: upstream #170 (its root is the ALLOW leaf).
func TestSpecVectorsSHA256Root(t *testing.T) {
	dir := filepath.Join("..", "..", "pkg", "pocverify", "testdata", "upstream-54a7bc6", "positive")
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no vectors in %s: %v", dir, err)
	}
	checked := 0
	for _, f := range files {
		if filepath.Base(f) == "modify-bound.json" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var v struct {
			Claims struct {
				Snapshot   string `json:"canonical_snapshot_hash"`
				Verdict    string `json:"verdict"`
				MerkleRoot string `json:"merkle_root"`
				TreeSize   int    `json:"tree_size"`
			} `json:"poc_claims"`
		}
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatal(err)
		}
		if v.Claims.TreeSize != 1 {
			continue // the other leaves are not in the vector
		}
		snap := strings.TrimPrefix(v.Claims.Snapshot, "sha-256:")
		leaf := pocverify.LeafHash(snap, v.Claims.Verdict)
		// The same leaf through this package's own leaf function.
		canon := fmt.Sprintf(`{"snapshot":"%s","verdict":"%s"}`, snap, v.Claims.Verdict)
		if SHA256.HashLeaf([]byte(canon)) != leaf {
			t.Fatalf("%s: leaf differs from the spec construction", f)
		}
		root := SHA256.Root([][32]byte{leaf})
		if want := strings.TrimPrefix(v.Claims.MerkleRoot, NameSHA256+":"); hex.EncodeToString(root[:]) != want {
			t.Fatalf("%s: root %x, vector says %s", f, root, want)
		}
		checked++
	}
	if checked < 2 {
		t.Fatalf("only %d vectors checked", checked)
	}
}

// legacyLeafPin was computed with lukechampine.com/blake3 directly, not
// through this package.
const legacyLeafPin = "33359d73dcc770da9d65ff4500a475eeb20529e47d7d2c7152edff8373f297da"
