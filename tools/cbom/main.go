// Command cbom writes a CycloneDX 1.6 cryptographic bill of materials for
// this repository: every cryptographic algorithm the Go code calls, the key
// material it holds, and the protocols it speaks, each with the file:line
// occurrences found by parsing the source (test files and testdata excluded).
//
//	go run ./tools/cbom > docs/crypto/CBOM.json
//
// The output is deterministic (sorted, no timestamp; the serial number is
// derived from the content), so a diff shows what changed. The classification
// (purpose, quantum exposure, CNSA 2.0 replacement) is the table below, kept
// by hand; docs/crypto/CBOM.md summarises it.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// asset describes one cryptographic asset.
type asset struct {
	ref, name, assetType string
	algo                 *algoProps
	material             *materialProps
	protocol             *protocolProps
	oid                  string
	purpose              string
	quantumVulnerable    string // "yes", "no", "partial" (Grover only), "n/a"
	cnsa2                string // CNSA 2.0 replacement or status
	// match selects call sites: import path and (optional) selector names.
	match []matcher
	// defs are constants or identifiers whose definition marks key material.
	defs []string
}

type matcher struct {
	path  string
	names []string // empty: every selector of the package
}

type algoProps struct {
	Primitive              string   `json:"primitive"`
	ParameterSetIdentifier string   `json:"parameterSetIdentifier,omitempty"`
	Curve                  string   `json:"curve,omitempty"`
	Mode                   string   `json:"mode,omitempty"`
	ExecutionEnvironment   string   `json:"executionEnvironment"`
	CertificationLevel     []string `json:"certificationLevel"`
	CryptoFunctions        []string `json:"cryptoFunctions"`
	ClassicalSecurityLevel int      `json:"classicalSecurityLevel,omitempty"`
	NISTQuantumLevel       *int     `json:"nistQuantumSecurityLevel,omitempty"`
}

type materialProps struct {
	Type         string `json:"type"`
	AlgorithmRef string `json:"algorithmRef,omitempty"`
	Size         int    `json:"size,omitempty"`
	Format       string `json:"format,omitempty"`
}

type protocolProps struct {
	Type    string `json:"type"`
	Version string `json:"version,omitempty"`
}

func lvl(n int) *int { return &n }

func sw(primitive string, fns ...string) *algoProps {
	return &algoProps{Primitive: primitive, ExecutionEnvironment: "software-plain-ram", CertificationLevel: []string{"none"}, CryptoFunctions: fns}
}

// assets is the classification table.
var assets = func() []asset {
	ed := sw("signature", "keygen", "sign", "verify")
	ed.ParameterSetIdentifier, ed.Curve, ed.ClassicalSecurityLevel, ed.NISTQuantumLevel = "Ed25519", "Ed25519", 128, lvl(0)
	ml := sw("signature", "keygen", "sign", "verify")
	ml.ParameterSetIdentifier, ml.ClassicalSecurityLevel, ml.NISTQuantumLevel = "ML-DSA-87", 256, lvl(5)
	s256 := sw("hash", "digest")
	s256.ParameterSetIdentifier, s256.ClassicalSecurityLevel, s256.NISTQuantumLevel = "256", 128, lvl(2)
	s384 := sw("hash", "digest")
	s384.ParameterSetIdentifier, s384.ClassicalSecurityLevel, s384.NISTQuantumLevel = "384", 192, lvl(4)
	b3 := sw("hash", "digest", "tag")
	b3.ParameterSetIdentifier, b3.ClassicalSecurityLevel = "256", 128
	hm := sw("mac", "tag")
	hm.ParameterSetIdentifier = "SHA-256, SHA-384"
	ec := sw("signature", "keygen", "sign", "verify")
	ec.ParameterSetIdentifier, ec.Curve, ec.ClassicalSecurityLevel, ec.NISTQuantumLevel = "P-256", "secp256r1", 128, lvl(0)
	aes := sw("ae", "encrypt", "decrypt")
	aes.ParameterSetIdentifier, aes.Mode, aes.ClassicalSecurityLevel, aes.NISTQuantumLevel = "256", "gcm", 256, lvl(5)
	hk := sw("kdf", "keyderive")
	hk.ParameterSetIdentifier = "SHA-256"
	rnd := sw("drbg", "generate")
	ct := sw("other", "other")
	return []asset{
		{ref: "crypto/algorithm/ed25519", name: "Ed25519", assetType: "algorithm", algo: ed, oid: "1.3.101.112",
			purpose:           "witness tree-head signatures (all epochs), operator approvals and transition records, soul signatures, gate tokens, harborlight-log checkpoints, PoC token verification",
			quantumVulnerable: "yes", cnsa2: "ML-DSA-87; from Epoch 6 every tree head and transition record also carries ML-DSA-87 and both are required (hybrid)",
			match: []matcher{{path: "crypto/ed25519"}}},
		{ref: "crypto/algorithm/ml-dsa-87", name: "ML-DSA-87", assetType: "algorithm", algo: ml, oid: "2.16.840.1.101.3.4.3.19",
			purpose:           "post-quantum half of Epoch 6 tree-head and transition-record signatures (FIPS 204), via filippo.io/mldsa v1.0.0",
			quantumVulnerable: "no", cnsa2: "is the CNSA 2.0 signature",
			match: []matcher{{path: "filippo.io/mldsa"}}},
		{ref: "crypto/algorithm/sha-256", name: "SHA-256", assetType: "algorithm", algo: s256, oid: "2.16.840.1.101.3.4.2.1",
			purpose:           "Epoch 6 evidence tree (default profile), C2SP checkpoints (pkg/tlog), PoC leaf hashes, action/policy hashes, Rekor anchor digests, HKDF",
			quantumVulnerable: "partial", cnsa2: "SHA-384 (the sha-384 profile for the Witness tree; C2SP checkpoints and the PoC draft fix SHA-256)",
			match: []matcher{{path: "crypto/sha256"}}},
		{ref: "crypto/algorithm/sha-384", name: "SHA-384", assetType: "algorithm", algo: s384, oid: "2.16.840.1.101.3.4.2.2",
			purpose:           "Epoch 6 evidence tree, CNSA 2.0 profile; HMAC-SHA-384 head MAC; ML-DSA key ids",
			quantumVulnerable: "no", cnsa2: "is the CNSA 2.0 hash",
			match: []matcher{{path: "crypto/sha512", names: []string{"New384", "Sum384"}}}},
		{ref: "crypto/algorithm/blake3", name: "BLAKE3", assetType: "algorithm", algo: b3,
			purpose:           "legacy Witness tree (epochs 1–5, and the live log until the SHA-2 switch) and the legacy keyed head MAC",
			quantumVulnerable: "partial", cnsa2: "SHA-384 or SHA-256 from the SHA-2 epoch; kept only to verify legacy epochs",
			match: []matcher{{path: "lukechampine.com/blake3"}}},
		{ref: "crypto/algorithm/hmac", name: "HMAC", assetType: "algorithm", algo: hm, oid: "1.2.840.113549.2.9",
			purpose:           "Epoch 6 tree-head MAC under the machine key (HMAC-SHA-256, or HMAC-SHA-384 for the sha-384 profile)",
			quantumVulnerable: "partial", cnsa2: "HMAC-SHA-384 (sha-384 profile)",
			match: []matcher{{path: "crypto/hmac"}}},
		{ref: "crypto/algorithm/ecdsa-p256", name: "ECDSA P-256", assetType: "algorithm", algo: ec, oid: "1.2.840.10045.4.3.2",
			purpose:           "Rekor anchor key and Rekor checkpoint/SET verification (internal/pilot/rekor); not used for the Witness log",
			quantumVulnerable: "yes", cnsa2: "ML-DSA-87 (needs a transparency log that accepts it); ECDSA P-384 is not CNSA 2.0 either",
			match: []matcher{{path: "crypto/ecdsa"}, {path: "crypto/elliptic"}}},
		{ref: "crypto/algorithm/aes-256-gcm", name: "AES-256-GCM", assetType: "algorithm", algo: aes, oid: "2.16.840.1.101.3.4.1.46",
			purpose:           "Witness log record encryption and genesis encryption under the machine key",
			quantumVulnerable: "no", cnsa2: "is CNSA 2.0 (AES-256)",
			match: []matcher{{path: "crypto/aes"}, {path: "crypto/cipher"}}},
		{ref: "crypto/algorithm/hkdf-sha256", name: "HKDF-SHA-256", assetType: "algorithm", algo: hk, oid: "1.2.840.113549.1.9.16.3.28",
			purpose:           "derives the machine key from /etc/machine-id (which is not secret)",
			quantumVulnerable: "partial", cnsa2: "HKDF-SHA-384; the input is the larger problem (machine-id is not a secret)",
			match: []matcher{{path: "golang.org/x/crypto/hkdf"}}},
		{ref: "crypto/algorithm/os-csprng", name: "OS CSPRNG (crypto/rand, getrandom(2))", assetType: "algorithm", algo: rnd,
			purpose:           "every key generation, nonce and token id",
			quantumVulnerable: "n/a", cnsa2: "n/a",
			match: []matcher{{path: "crypto/rand"}}},
		{ref: "crypto/algorithm/constant-time", name: "constant-time comparison", assetType: "algorithm", algo: ct,
			purpose: "MAC and token comparisons", quantumVulnerable: "n/a", cnsa2: "n/a",
			match: []matcher{{path: "crypto/subtle"}}},
		{ref: "crypto/protocol/tls", name: "TLS 1.2/1.3 (Go crypto/tls defaults)", assetType: "protocol", protocol: &protocolProps{Type: "tls", Version: "1.2, 1.3"},
			purpose:           "mirror S3/static backends (client), Rekor client, harborlight-cf-adapter (optional server). Go 1.26 defaults offer X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 first",
			quantumVulnerable: "partial", cnsa2: "SecP384r1MLKEM1024 first (ML-KEM-1024) and ML-DSA certificates; today hybrid ML-KEM-768 is negotiated with peers that support it",
			match: []matcher{{path: "crypto/tls"}, {path: "crypto/x509"}}},
		// Key material: where it is defined or loaded.
		{ref: "crypto/key/witness-ed25519", name: "Witness tree-head key (Ed25519)", assetType: "related-crypto-material",
			material: &materialProps{Type: "private-key", AlgorithmRef: "crypto/algorithm/ed25519", Size: 256, Format: "raw seed (signing.key, dev-signing.key) or YubiKey PIV slot 9a"},
			purpose:  "signs every tree head", quantumVulnerable: "yes", cnsa2: "paired with the ML-DSA-87 key from Epoch 6",
			defs: []string{"softwareKeyFilename", "devKeyFilename"}},
		{ref: "crypto/key/witness-ml-dsa-87", name: "Witness tree-head key (ML-DSA-87)", assetType: "related-crypto-material",
			material: &materialProps{Type: "private-key", AlgorithmRef: "crypto/algorithm/ml-dsa-87", Size: 256, Format: "32-byte FIPS 204 seed (signing.mldsa87.seed)"},
			purpose:  "second signature on every Epoch 6 head; generated by witness init from the OS CSPRNG", quantumVulnerable: "no", cnsa2: "is CNSA 2.0",
			defs: []string{"MLDSA87SeedFilename"}},
		{ref: "crypto/key/operator", name: "Operator keys (Ed25519; from Epoch 6 Ed25519 + ML-DSA-87)", assetType: "related-crypto-material",
			material: &materialProps{Type: "private-key", AlgorithmRef: "crypto/algorithm/ed25519", Size: 256, Format: "raw seeds (operator.ed25519.seed, operator.mldsa87.seed); kept off the witness host"},
			purpose:  "drift approvals, soul signatures, epoch transition records; rotated to a hybrid key set at Epoch 6", quantumVulnerable: "yes (until the rotation)", cnsa2: "the rotated set's ML-DSA-87 half",
			defs: []string{"OperatorEd25519Seed", "OperatorMLDSA87Seed"}},
		{ref: "crypto/key/machine", name: "Machine log key (AES-256, also the head MAC key)", assetType: "related-crypto-material",
			material: &materialProps{Type: "secret-key", AlgorithmRef: "crypto/algorithm/aes-256-gcm", Size: 256, Format: "derived in memory by HKDF-SHA-256 from /etc/machine-id"},
			purpose:  "encrypts records; MACs heads", quantumVulnerable: "partial (derived from a non-secret input)", cnsa2: "AES-256 is CNSA 2.0; the derivation input should be a real secret",
			defs: []string{"DeriveKey"}},
		{ref: "crypto/key/rekor-anchor", name: "Rekor anchor key (ECDSA P-256)", assetType: "related-crypto-material",
			material: &materialProps{Type: "private-key", AlgorithmRef: "crypto/algorithm/ecdsa-p256", Size: 256, Format: "PEM (PKCS#8)"},
			purpose:  "signs Rekor hashedrekord entries for head anchors (pilot)", quantumVulnerable: "yes", cnsa2: "ML-DSA-87 when a transparency log accepts it",
			defs: []string{"GenerateKey"}},
	}
}()

type occ struct {
	Location         string `json:"location"`
	Line             int    `json:"line"`
	AdditionalContex string `json:"additionalContext,omitempty"`
}

func main() {
	root := "."
	if len(os.Args) > 1 {
		root = os.Args[1]
	}
	occs := map[string][]occ{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "testdata", "vendor", "node_modules", "tools":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		names := map[string]string{} // local name → import path
		for _, im := range f.Imports {
			p, _ := strconv.Unquote(im.Path.Value)
			n := p[strings.LastIndex(p, "/")+1:]
			if im.Name != nil {
				n = im.Name.Name
			}
			names[n] = p
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				id, ok := x.X.(*ast.Ident)
				if !ok {
					return true
				}
				p, ok := names[id.Name]
				if !ok {
					return true
				}
				for _, a := range assets {
					for _, m := range a.match {
						if m.path != p && !strings.HasPrefix(p, m.path+"/") {
							continue
						}
						if len(m.names) > 0 && !contains(m.names, x.Sel.Name) {
							continue
						}
						occs[a.ref] = append(occs[a.ref], occ{rel, fset.Position(x.Pos()).Line, id.Name + "." + x.Sel.Name})
					}
				}
			case *ast.ValueSpec:
				for _, nm := range x.Names {
					markDef(occs, rel, fset.Position(nm.Pos()).Line, nm.Name)
				}
			case *ast.FuncDecl:
				if x.Recv == nil {
					markDef(occs, rel, fset.Position(x.Name.Pos()).Line, x.Name.Name)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "cbom:", err)
		os.Exit(1)
	}

	var comps []map[string]any
	var refs []string
	for _, a := range assets {
		os := occs[a.ref]
		sort.Slice(os, func(i, j int) bool {
			if os[i].Location != os[j].Location {
				return os[i].Location < os[j].Location
			}
			return os[i].Line < os[j].Line
		})
		cp := map[string]any{"assetType": a.assetType}
		switch {
		case a.algo != nil:
			cp["algorithmProperties"] = a.algo
		case a.material != nil:
			cp["relatedCryptoMaterialProperties"] = a.material
		case a.protocol != nil:
			cp["protocolProperties"] = a.protocol
		}
		if a.oid != "" {
			cp["oid"] = a.oid
		}
		c := map[string]any{
			"type": "cryptographic-asset", "bom-ref": a.ref, "name": a.name, "cryptoProperties": cp,
			"properties": []map[string]string{
				{"name": "kiss:purpose", "value": a.purpose},
				{"name": "kiss:quantum-vulnerable", "value": a.quantumVulnerable},
				{"name": "kiss:cnsa2", "value": a.cnsa2},
				{"name": "kiss:occurrences", "value": strconv.Itoa(len(os))},
			},
		}
		if len(os) > 0 {
			c["evidence"] = map[string]any{"occurrences": os}
		}
		comps = append(comps, c)
		refs = append(refs, a.ref)
	}
	bom := map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
		"metadata": map[string]any{
			"component": map[string]any{"type": "application", "bom-ref": "kiss-protocol", "name": "kiss-protocol (Harborlight Witness)"},
			"tools":     map[string]any{"components": []map[string]string{{"type": "application", "name": "kiss-protocol tools/cbom"}}},
		},
		"components":   comps,
		"dependencies": []map[string]any{{"ref": "kiss-protocol", "dependsOn": refs}},
	}
	body, _ := json.Marshal(bom)
	sum := sha256.Sum256(body)
	sum[6] = sum[6]&0x0f | 0x50 // a name-based (v5-style) UUID from the content
	sum[8] = sum[8]&0x3f | 0x80
	bom["serialNumber"] = fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
	out, _ := json.MarshalIndent(bom, "", "  ")
	os.Stdout.Write(append(out, '\n'))
}

func markDef(occs map[string][]occ, file string, line int, name string) {
	for _, a := range assets {
		if contains(a.defs, name) {
			occs[a.ref] = append(occs[a.ref], occ{file, line, "defines " + name})
		}
	}
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
