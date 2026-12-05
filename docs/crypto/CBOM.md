# Cryptographic bill of materials: summary

**File:** `docs/crypto/CBOM.json` (CycloneDX 1.6, `cryptographic-asset` components with `evidence.occurrences` file:line).
**Regenerate:** `go run ./tools/cbom > docs/crypto/CBOM.json`.
- The generator parses the Go source (test files and testdata excluded) and records every call into a cryptographic package, plus the definitions of the key files.
- The purpose, quantum exposure and CNSA 2.0 columns come from a table in `tools/cbom/main.go`, kept by hand.
- The output is deterministic: no timestamp, and a content-derived serial number. Regenerating unchanged code gives an identical file.

Generated at the head of PR #87 (CNSA 2.0 amendment). Occurrence counts move with the code; the file is the reference.

| Asset | Type | Occurrences | Quantum-vulnerable | CNSA 2.0 |
|---|---|---|---|---|
| Ed25519 | algorithm | 164 in 35 files | yes | ML-DSA-87; from Epoch 6 every tree head and transition record also carries ML-DSA-87 and both are required (hybrid) |
| ML-DSA-87 | algorithm | 67 in 12 files | no | is the CNSA 2.0 signature |
| SHA-256 | algorithm | 39 in 23 files | partial | SHA-384 (the sha-384 profile for the Witness tree; C2SP checkpoints and the PoC draft fix SHA-256) |
| SHA-384 | algorithm | 5 in 4 files | no | is the CNSA 2.0 hash |
| BLAKE3 | algorithm | 2 in 2 files | partial | SHA-384 or SHA-256 from the SHA-2 epoch; kept only to verify legacy epochs |
| HMAC | algorithm | 2 in 2 files | partial | HMAC-SHA-384 (sha-384 profile) |
| ECDSA P-256 | algorithm | 34 in 6 files | yes | ML-DSA-87 (needs a transparency log that accepts it); ECDSA P-384 is not CNSA 2.0 either |
| AES-256-GCM | algorithm | 4 in 1 files | no | is CNSA 2.0 (AES-256) |
| HKDF-SHA-256 | algorithm | 3 in 3 files | partial | HKDF-SHA-384; the input is the larger problem (machine-id is not a secret) |
| OS CSPRNG (crypto/rand, getrandom(2)) | algorithm | 25 in 16 files | n/a | n/a |
| constant-time comparison | algorithm | 1 in 1 files | n/a | n/a |
| TLS 1.2/1.3 (Go crypto/tls defaults) | protocol | 12 in 3 files | partial | SecP384r1MLKEM1024 first (ML-KEM-1024) and ML-DSA certificates; today hybrid ML-KEM-768 is negotiated with peers that support it |
| Witness tree-head key (Ed25519) | related-crypto-material | 2 in 1 files | yes | paired with the ML-DSA-87 key from Epoch 6 |
| Witness tree-head key (ML-DSA-87) | related-crypto-material | 1 in 1 files | no | is CNSA 2.0 |
| Operator keys (Ed25519; from Epoch 6 Ed25519 + ML-DSA-87) | related-crypto-material | 2 in 1 files | yes (until the rotation) | the rotated set's ML-DSA-87 half |
| Machine log key (AES-256, also the head MAC key) | related-crypto-material | 1 in 1 files | partial (derived from a non-secret input) | AES-256 is CNSA 2.0; the derivation input should be a real secret |
| Rekor anchor key (ECDSA P-256) | related-crypto-material | 1 in 1 files | yes | ML-DSA-87 when a transparency log accepts it |

## Reading it

- **Quantum-vulnerable and in use:**
  - **Ed25519:** heads, operator, soul, gate and checkpoints. From the SHA-2 epoch every Witness head and transition record also carries ML-DSA-87, and both are required, so Ed25519 alone no longer authenticates the log.
  - **ECDSA P-256:** the pilot's Rekor anchor only.
- **Partial:**
  - SHA-256, BLAKE3, HMAC and HKDF-SHA-256 are sound against quantum attackers, but CNSA 2.0 asks for SHA-384. The `sha-384` profile covers the Witness tree and head MAC.
  - The C2SP checkpoints, the PoC tokens and HKDF stay SHA-256 (`docs/crypto/CNSA2.md`, "Not changed").
- **Already CNSA 2.0:** AES-256-GCM, SHA-384 and ML-DSA-87.
- **Key material:** the machine key's input (`/etc/machine-id`) is not secret. That is the largest non-quantum gap, and it is already in the C07 assessment (7.3.2).
- **Not in this CBOM:** the release pipeline (cosign/Sigstore, SBOM, provenance; see `RELEASE-SIGNING-PLAN.md`), SSH used by operations (mirror, D13), and third-party binaries (Pipelock, omniwitness).
