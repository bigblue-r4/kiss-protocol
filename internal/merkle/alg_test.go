package merkle

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"crypto/sha512"

	"github.com/bigblue-r4/kiss-protocol/pkg/pocverify"
	"github.com/bigblue-r4/kiss-protocol/pkg/tlog"
	xtlog "golang.org/x/mod/sumdb/tlog"
)

func TestParseAlg(t *testing.T) {
	for _, a := range []Alg{BLAKE3, SHA256, SHA384} {
		got, err := ParseAlg(a.String())
		if err != nil || got != a {
			t.Fatalf("ParseAlg(%q) = %v, %v", a.String(), got, err)
		}
	}
	// C7.7.3: no assumed algorithm for an unidentified digest.
	for _, bad := range []string{"", "SHA-256", "sha256", "sha384", "SHA-384", "sha-512", "blake2b"} {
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
	if !Equal(SHA256.Root(nil), toSlice(tlog.Root(nil))) {
		t.Fatal("empty root differs from RFC 6962 (SHA-256 of the empty string)")
	}
	var leaves []Hash
	var tleaves []tlog.Hash
	var hashes []xtlog.Hash
	for n := 1; n <= 70; n++ {
		data := []byte(fmt.Sprintf("record %d", n))
		lh := SHA256.HashLeaf(data)
		if !Equal(lh, toSlice(tlog.HashLeaf(data))) || !Equal(lh, toSlice(xtlog.RecordHash(data))) {
			t.Fatalf("leaf %d differs from the oracles", n)
		}
		leaves = append(leaves, lh)
		tleaves = append(tleaves, tlog.HashLeaf(data))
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
		if !Equal(root, toSlice(want)) || !Equal(root, toSlice(tlog.Root(tleaves))) {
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
	if !Equal(HashLeaf(d), BLAKE3.HashLeaf(d)) || Equal(HashLeaf(d), SHA256.HashLeaf(d)) {
		t.Fatal("package-level HashLeaf is not the BLAKE3 leaf")
	}
	// Pinned value, so a change to the legacy hash is caught: BLAKE3-256 of
	// 0x00 || "epoch 3 record".
	got := hex.EncodeToString(HashLeaf(d))
	if got != legacyLeafPin {
		t.Fatalf("legacy BLAKE3 leaf changed: %s", got)
	}
	if !Equal(Root(nil), make(Hash, 32)) {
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
		if !Equal(SHA256.HashLeaf([]byte(canon)), leaf[:]) {
			t.Fatalf("%s: leaf differs from the spec construction", f)
		}
		root := SHA256.Root([]Hash{leaf[:]})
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

func toSlice(h [32]byte) Hash { return h[:] }

// mth384 is RFC 6962 §2.1 MTH over SHA-384, written from the RFC's
// definition directly (not through Alg), as an oracle for the CNSA 2.0
// profile: no third-party SHA-384 RFC 6962 implementation exists to compare.
func mth384(d [][]byte) []byte {
	switch len(d) {
	case 0:
		s := sha512.Sum384(nil)
		return s[:]
	case 1:
		s := sha512.Sum384(append([]byte{0}, d[0]...))
		return s[:]
	}
	k := 1
	for k*2 < len(d) {
		k *= 2
	}
	s := sha512.Sum384(append(append([]byte{1}, mth384(d[:k])...), mth384(d[k:])...))
	return s[:]
}

func TestSHA384MatchesRFC6962Definition(t *testing.T) {
	if !Equal(SHA384.Root(nil), mth384(nil)) || len(SHA384.Root(nil)) != 48 {
		t.Fatal("empty SHA-384 root is not SHA-384 of the empty string")
	}
	var data [][]byte
	var leaves []Hash
	for n := 1; n <= 70; n++ {
		d := []byte(fmt.Sprintf("record %d", n))
		data = append(data, d)
		leaves = append(leaves, SHA384.HashLeaf(d))
		root := SHA384.Root(leaves)
		if len(root) != 48 || !Equal(root, mth384(data)) {
			t.Fatalf("SHA-384 root of %d leaves differs from RFC 6962 MTH", n)
		}
		if Equal(root[:32], SHA256.Root(sha256Leaves(data))) {
			t.Fatal("a SHA-384 root shares a prefix with the SHA-256 root")
		}
	}
	// Known answer, so a change to the profile is caught: MTH over SHA-384 of
	// the three records "a", "b", "c".
	got := hex.EncodeToString(SHA384.Root([]Hash{SHA384.HashLeaf([]byte("a")), SHA384.HashLeaf([]byte("b")), SHA384.HashLeaf([]byte("c"))}))
	if got != sha384ABCPin {
		t.Fatalf("SHA-384 root of a,b,c = %s", got)
	}
}

func sha256Leaves(d [][]byte) []Hash {
	out := make([]Hash, len(d))
	for i := range d {
		out[i] = SHA256.HashLeaf(d[i])
	}
	return out
}

// sha384ABCPin was computed independently with Python hashlib
// (H(1||H(1||H(0||a)||H(0||b))||H(0||c))).
const sha384ABCPin = "f558be2464938cd3266e7a25cc876fd6697768c8a8d312fb7013d006ab98686937d89ad92547b429ad69264c11fc538b"

// Inclusion and consistency, on both Epoch 4 profiles: every proof verifies
// under its own algorithm and under no other, and hashes of the other
// profile's length are refused before any hashing.
func TestProfilesProofs(t *testing.T) {
	for _, a := range []Alg{SHA256, SHA384} {
		t.Run(a.String(), func(t *testing.T) {
			other := SHA384
			if a == SHA384 {
				other = SHA256
			}
			for n := 1; n <= 33; n++ {
				leaves := make([]Hash, n)
				for i := range leaves {
					leaves[i] = a.HashLeaf([]byte{byte(i), byte(n)})
				}
				root := a.Root(leaves)
				if len(root) != a.Size() {
					t.Fatalf("root is %d bytes", len(root))
				}
				for i := 0; i < n; i++ {
					p, err := a.Prove(leaves, uint64(i))
					if err != nil {
						t.Fatal(err)
					}
					if err := a.Verify(root, leaves[i], p); err != nil {
						t.Fatalf("n=%d i=%d: %v", n, i, err)
					}
					if other.Verify(root, leaves[i], p) == nil {
						t.Fatalf("n=%d i=%d: verified under %s", n, i, other)
					}
					if n > 1 {
						q := p
						q.Path = append([]Hash(nil), p.Path...)
						q.Path[0] = q.Path[0][:len(q.Path[0])-1]
						if a.Verify(root, leaves[i], q) == nil {
							t.Fatal("accepted a short path hash")
						}
					}
				}
				for m := 1; m < n; m++ {
					c, err := a.ProveConsistency(leaves, uint64(m))
					if err != nil {
						t.Fatal(err)
					}
					if err := a.VerifyConsistency(a.Root(leaves[:m]), root, c); err != nil {
						t.Fatalf("consistency %d→%d: %v", m, n, err)
					}
					if other.VerifyConsistency(a.Root(leaves[:m]), root, c) == nil {
						t.Fatalf("consistency %d→%d verified under %s", m, n, other)
					}
				}
			}
		})
	}
}
