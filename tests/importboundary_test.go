// Package tests holds repository-wide checks that no single package can make.
package tests

import (
	"os/exec"
	"strings"
	"testing"
)

const module = "github.com/bigblue-r4/kiss-protocol"

// listDeps returns every package in the module with its full transitive
// dependency set, as reported by `go list -deps`.
func listDeps(t *testing.T) map[string][]string {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("the import-boundary check needs the go tool on PATH: %v", err)
	}
	cmd := exec.Command(goBin, "list", "-f", `{{.ImportPath}}{{range .Deps}} {{.}}{{end}}`, module+"/...")
	cmd.Dir = ".."
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			t.Fatalf("go list: %v\n%s", err, ee.Stderr)
		}
		t.Fatalf("go list: %v", err)
	}
	deps := map[string][]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(line)
		if len(f) > 0 {
			deps[f[0]] = f[1:]
		}
	}
	return deps
}

// isStd reports whether an import path is in the standard library: its first
// element has no dot (golang.org/x/... and every module path do).
func isStd(p string) bool {
	first, _, _ := strings.Cut(p, "/")
	return !strings.Contains(first, ".")
}

func under(pkg, prefix string) bool {
	p := module + "/" + prefix
	return pkg == p || strings.HasPrefix(pkg, p+"/")
}

// TestImportBoundaries makes the process-isolation claims in
// docs/enforcer-arch.md and docs/gate-arch.md compiler-checked: Go would let
// any command import any internal package of this module.
//
//   - the witness (cmd/witness) never links the enforcer or the gate;
//   - the gate (cmd/gate, internal/gate/...) never links the enforcer;
//   - the enforcement-point library (pkg/gateenforce) and the wire formats
//     (internal/gate/proto) depend on the standard library only, so protected
//     services can vendor them cheaply. pkg/gateenforce/witnessproof is the one
//     exception: it needs BLAKE3 for the legacy (epoch ≤3) witness Merkle tree;
//   - the off-host verifiers pkg/logepoch and pkg/pocverify, and pkg/tlog,
//     depend on the standard library only (and on each other), with one
//     named exception: filippo.io/mldsa, the standard library's own FIPS 204
//     ML-DSA code published as a module until crypto/mldsa ships (Go 1.27),
//     for the ML-DSA-87 half of Epoch 6 signatures (docs/crypto/CNSA2.md).
func TestImportBoundaries(t *testing.T) {
	deps := listDeps(t)
	if _, ok := deps[module+"/cmd/witness"]; !ok {
		t.Fatal("cmd/witness not found by go list: the check would pass vacuously")
	}
	rules := []struct {
		from      string   // package prefix the rule applies to
		forbidden []string // prefixes it must not depend on
	}{
		{"cmd/witness", []string{"internal/enforcer", "cmd/enforcer", "internal/gate", "cmd/gate"}},
		{"cmd/gate", []string{"internal/enforcer", "cmd/enforcer", "cmd/witness"}},
		{"internal/gate", []string{"internal/enforcer", "cmd"}},
	}
	// pkg/logepoch and pkg/pocverify are the off-host verifiers of the Witness
	// epoch transition and of PoC tokens: standard library only (and
	// pkg/tlog, itself standard library only), so an evaluator can build them
	// without the witness's BLAKE3 code.
	stdOnly := []string{"pkg/gateenforce", "internal/gate/proto", "pkg/logepoch", "pkg/pocverify", "pkg/tlog"}
	allowed := []string{"internal/gate/proto", "pkg/logepoch", "pkg/tlog"}
	// thirdParty are the only non-standard modules a stdOnly package may use.
	thirdParty := []string{"filippo.io/mldsa"}
	for pkg, ds := range deps {
		for _, so := range stdOnly {
			if !under(pkg, so) || under(pkg, "pkg/gateenforce/witnessproof") {
				continue
			}
			for _, d := range ds {
				ok := isStd(d)
				for _, a := range allowed {
					ok = ok || under(d, a)
				}
				for _, m := range thirdParty {
					ok = ok || d == m || strings.HasPrefix(d, m+"/")
				}
				if !ok {
					t.Errorf("%s depends on %s: %s must use the standard library only", pkg, d, so)
				}
			}
		}
		for _, r := range rules {
			if !under(pkg, r.from) {
				continue
			}
			for _, d := range ds {
				for _, f := range r.forbidden {
					if under(d, f) {
						t.Errorf("%s depends on %s: %s must not import %s", pkg, d, r.from, f)
					}
				}
			}
		}
	}
}
