# CNSA 2.0 alignment of the Witness log (WP-1 amendment)

**Status:** code in PR #87, **not rolled out**. The amendment needs Chris's approval before merge.
**Format reference:** `pkg/logepoch` (heads, transition record, pins), `internal/merkle` (trees), `internal/signer/mldsa.go` (keys).
**Related:**
- `docs/epoch6-migration.md`: the rollout steps;
- `docs/crypto/KEY-ROTATION-RUNBOOK.md`: the operator keys;
- `docs/crypto/CBOM.json` and `CBOM.md`: what the code uses, by file and line;
- `docs/crypto/RELEASE-SIGNING-PLAN.md`: release signing.

This is a design note, not a compliance claim. CNSA 2.0 compliance is a property of a deployed system and its validated modules. Nothing here is FIPS-validated (see "Library" below).

## What changed

| | Legacy epochs (BLAKE3) | SHA-2 epoch, `sha-256` profile (default) | SHA-2 epoch, `sha-384` profile (CNSA 2.0) |
|---|---|---|---|
| Tree | BLAKE3, RFC 6962 prefixes | RFC 6962 SHA-256 (the PoC draft's evidence tree) | RFC 6962 over SHA-384, 48-byte hashes |
| Head MAC | BLAKE3-keyed | HMAC-SHA-256 | HMAC-SHA-384 |
| Head signature | Ed25519 | Ed25519 **and** ML-DSA-87, both required | Ed25519 **and** ML-DSA-87, both required |
| Leaf feed (`leaves.bin`) | 32 bytes a leaf | 32 bytes a leaf | 48 bytes a leaf |
| Transition record | n/a | old operator Ed25519 + new operator Ed25519 + new operator ML-DSA-87 | the same |

## A: hash profiles

- A log chooses its profile once, at `witness init`, in the config:
  - `"log_hash_alg": "sha-256"` (the default profile: the draft's evidence tree, interoperable with C2SP tooling);
  - `"log_hash_alg": "sha-384"` (CNSA 2.0).
- Nothing is defaulted in code. A SHA-2 epoch with no `log_hash_alg` is refused (C7.7.3).
- The profile is **recorded per epoch**:
  - in every v2 head (`alg`, and `mac_alg`, which must match it);
  - in the signed transition record (`to.alg`).
- A verifier rejects any algorithm that is not the one recorded for that epoch:
  - a head of the other profile (`logepoch.CheckRecordedAlg`; adversarial E21);
  - a log opened under the other profile (`store.ErrEpochMismatch`);
  - a leaf feed read under the other profile (`verify-leaves --alg`);
  - BLAKE3 at any SHA-2 epoch.
- **Both profiles are tested:**
  - `internal/merkle` checks SHA-384 against an independent RFC 6962 implementation written from the RFC, plus a known answer from Python's `hashlib`;
  - the store, logepoch, gate-evidence, witnessproof, mirror, `poc-verify` and `witness epoch` tests run on both profiles;
  - every adversarial epoch case runs on both, and counts only if both give the expected result.

## B: hybrid signatures

- Every SHA-2-epoch head and every transition record is signed with Ed25519 and ML-DSA-87 (FIPS 204).
- Both signatures are over the same message:
  - heads: `SigInputV2` (`"kiss-witness-tree-head/v2\n" ‖ epoch ‖ alg ‖ size ‖ root`);
  - records: `Transition.SigInput`, which covers every key in the record.
- ML-DSA-87 also gets a FIPS 204 context string (`kiss-witness-tree-head/v2`, `kiss-epoch-transition/v1`), so a head signature cannot be presented as a record signature.
- **Verification requires both halves.** A head with one signature and not the other is malformed (`logepoch.ErrHybridSig`). A missing, invalid, unpinned or wrong-context half is rejected. The tests and adversarial cases cover each:
  - E13: ML-DSA-87 stripped;
  - E14: ML-DSA-87 corrupted;
  - E15: Ed25519 corrupted;
  - E16: real Ed25519 key with the attacker's ML-DSA-87;
  - E18 and E19: the record's ML-DSA-87 missing or corrupted.
- **Pins:** an Epoch 6 head verifies only when both its Ed25519 and its ML-DSA-87 keys are pinned (`logepoch.Pins`).
  - CLI: `--pq-pubkey-file` on `witness verify|audit|prove|verify-export|verify-consistency`; `--pq-pubkey-file` on `poc-verify --transition` and `witness epoch verify`.
  - Gate: `global.witness_mldsa87_keys` in the policy, so the policy hash covers the pin.
- The ML-DSA-87 key travels in the head (`pq_signer_key`, 2,592 bytes) and is checked against whole-key pins. A v2 head grows from about 0.5 KB to about 15 KB. The mirror's `heads.jsonl` grows by that much per pull.
- Signing is hedged: fresh OS randomness per signature, as FIPS 204 recommends.

### Library: `filippo.io/mldsa` v1.0.0

- Go 1.26.11 (the pinned toolchain) has ML-DSA only as an internal package, `crypto/internal/fips140/mldsa`, with no public API. `crypto/mldsa` arrives in Go 1.27.
- `filippo.io/mldsa` is that same standard-library code, published as a module by Filippo Valsorda, who maintains Go's cryptography:
  - on Go 1.25–1.26 it is the extracted implementation, with very few changes;
  - from Go 1.27 it is a type alias for `crypto/mldsa`, so switching later needs no code change;
  - it has no dependencies;
  - it is tested with Wycheproof and the standard library's ACVP and known-answer vectors.
- **Pinned:**
  - `go.mod`: `filippo.io/mldsa v1.0.0`;
  - `go.sum`: `h1:DSyjDhIEKrGEO/RZfI60iuXI83Yzy8jDcbqMuPySK5U=`;
  - checked against the Go checksum database (`go mod verify`).
- **Why not Cloudflare's CIRCL:** CIRCL is maintained and implements FIPS 204 as well. It is a larger module, though, with an API that will not become the standard library's.
- **Not FIPS-validated:** neither library is a validated module. The Go Cryptographic Module's ML-DSA will be, once validated, under `GOFIPS140`. No CMVP certificate covers it today.
- `pkg/logepoch` and `pkg/pocverify` (the off-host verifiers) were standard-library-only. `filippo.io/mldsa` is now the one named exception (`tests/importboundary_test.go`).

## C: key rotation at the SHA-2 boundary

- The **old** operator key (Ed25519, on the USB stick) signs the transition record. That is what lets a verifier who trusts only today's key accept the new epoch.
- In the same record the operator **rotates** to a new Ed25519 + ML-DSA-87 key set, and both new keys sign too (proof of possession).
- From then on, an operator signature on a transition must be hybrid. A later transition signed by a classical key alone is refused (`TestLaterTransitionNeedsHybridOperator`).
- At the boundary a record without a rotation is refused (E17, `ErrKeyRotation`).
- A record whose new key set equals the old key is refused.
- **Limit, stated plainly:** at the boundary the authority is still the classical old key. An attacker who can forge it (with a quantum computer, or by stealing it before the switch) could rotate to keys of their own.
  - Defence: publish the new operator public keys out of band and pin them (`--new-operator-pubkey`, `--new-operator-pq-pubkey-file`). Adversarial E20 shows a stolen old key failing against a verifier that pinned them.
  - The post-quantum assurance starts at the first pinned hybrid key.
- **Key generation:**
  - Operator keys: `witness epoch keygen --out DIR`, on the operator's own device. It reads the OS CSPRNG (Go `crypto/rand`, which is `getrandom(2)` on Linux) and refuses to run when a CI environment variable is set.
  - Witness ML-DSA-87 key: `witness init` creates it on the witness host from the same source, and refuses to reuse one left by an earlier epoch.
  - Tests use throwaway keys only.

### Keys sourced from IBM Quantum jobs (C, report only)

**None found.** Searched on 2026-12-02:
- the LAB home directory: notes, scripts, configs, Claude and Codex transcripts;
- `~/src` and the other repos;
- the sentinel-backup stick: text files under 1 MB, and `operator-key-backup/`.

The searches looked for `qiskit`, IBM Quantum service names, backend names (`ibm_*`), "QRNG" and "quantum random/entropy/seed/key". There is no Qiskit install, no `~/.qiskit`, and no IBM Quantum token or job record.

The case-insensitive hits were all base64 noise in transcripts, quantum-chromodynamics test text in memory-engine, an SBH benchmark prompt, or this mission's own text.

Known keys and where their material came from:

| Key | Generated by | Random source |
|---|---|---|
| Witness host key `ec1e1c11…` (Epochs 3–5) | `signer.NewSoftware` on the OptiPlex | Go `crypto/rand` |
| Operator key (`optiplex-operator.key.gpg` on the stick) | `witness accept keygen` (`accept.Keygen`) | Go `crypto/rand` (`ed25519.GenerateKey(rand.Reader)`) |
| SSH keys (LAB → OptiPlex) | `ssh-keygen` | OpenSSH, OS random source |
| Release signing | cosign keyless (Sigstore, ephemeral ECDSA P-256) | Sigstore client |
| Rekor anchor key (pilot) | `harborlight-log anchor-keygen` | Go `crypto/rand` |

**Not searched:**
- the OptiPlex, because no agent runs there;
- the ann-backup drive, which is not attached;
- the inside of `optiplex-operator.key.gpg`, which stays encrypted.

If any key was made from IBM Quantum output, it was made on one of those, and only Chris can say.

## D: post-quantum key exchange on the links (report)

Observed 2026-12-02 from the LAB:

| Link | Transport | Key exchange in use | Hybrid PQ? | Gap |
|---|---|---|---|---|
| Witness event feeds (`event_feeds`, SBH, Pipelock, farm events) | local NDJSON files the witness tails | none: no network | n/a | none for transport. The files are as safe as the host |
| Mirror pull (`witness-mirror-pull`, LAB → OptiPlex) | SSH | `sntrup761x25519-sha512@openssh.com`. LAB client OpenSSH 9.6p1; OptiPlex server OpenSSH 10.2p1 | **yes, but not ML-KEM** (Streamlined NTRU Prime + X25519) | LAB OpenSSH 9.6 has no `mlkem768x25519-sha256` (added in 9.9); the OptiPlex offers it. Even so, no OpenSSH offers ML-KEM-1024, which CNSA 2.0 names. Host and user keys are Ed25519 (classical authentication) |
| D13 link (LAB → OptiPlex witness B) | `ssh -L` over the same pinned host, then plain HTTP inside the tunnel to 127.0.0.1:18101 | the same: `sntrup761x25519-sha512` | the same | the same. The inner HTTP has no TLS and relies on the tunnel |
| Pilot `harborlight-log` and `harborlight-verify` | plain HTTP on 127.0.0.1 | none | n/a | local only |
| `harborlight-cf-adapter` TLS (optional) and Go TLS clients (mirror S3/static backends, Rekor) | Go 1.26 `crypto/tls` defaults (no `CurvePreferences` set anywhere; no `tlsmlkem` GODEBUG) | offers `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, in that order | yes with a peer that supports it | CNSA 2.0 wants `SecP384r1MLKEM1024` (ML-KEM-1024) first; certificates stay classical |

**To close the gaps:**
- upgrade the LAB's OpenSSH to 9.9 or later (Ubuntu 26.04 ships 10.x) and set `KexAlgorithms mlkem768x25519-sha256` for `Host optiplex`;
- for CNSA 2.0 proper, a WireGuard- or TLS-based link with ML-KEM-1024;
- set `CurvePreferences: [SecP384r1MLKEM1024, …]` on the Go TLS configs that matter.

None of these were changed: they are host and configuration changes for Chris.

## Rekor anchoring (decided 2026-12-04)

**Policy (`internal/anchorpolicy`):**
- A sha-256-profile head may be anchored to a public Rekor, over SHA-256 of its v2 signed input (`rekor.WitnessHeadDigest`).
- A sha-384-profile head goes to the second witness (D13) by default.
- `anchor_public_sha384` in the witness config (default **off**) allows public anchoring of sha-384 heads, as a `hashedrekord` with algorithm `sha384` over SHA-384 of the signed input.
- **Hard rule:** a sha-384 head is never anchored by a SHA-256 digest. `Decide` never produces one; `CheckDigest`, which every uploader must call, refuses one; `rekor.WitnessHeadDigest` refuses sha-384 heads. Tests cover all three.
- Legacy (BLAKE3) heads are never anchored.

**Staging test (2026-12-04), Sigstore Rekor staging `rekor.sigstage.dev`, not production:**
- One `hashedrekord` v0.0.1 entry, algorithm `sha384`, over a throwaway random digest, signed with a throwaway ECDSA P-384 key: **accepted** (HTTP 201). UUID `71d46696179fcd5ddef08d0e6a3a0f8f75900e884915a25104fa4d60477e147481970616feef0ec4`, global log index 57193948.
- The stored entry keeps `"algorithm": "sha384"` and the 48-byte digest.
- End to end, checked independently of Rekor's client: the RFC 6962 inclusion proof reaches the checkpoint root (tree size 25,511,537); the signed entry timestamp and the checkpoint signature verify under the staging log key; the log ID is SHA-256 of that key.
- Negative control: a P-384 signature over a different SHA-384 digest is **rejected** (HTTP 400, "invalid signature"). Staging verifies the signature against the sha384 digest; it does not just store it.
- Not tested: production Rekor (never contacted). Rekor's own key and checkpoints are ECDSA P-256 and its tree is SHA-256, so a public anchor is not post-quantum whatever the entry's digest.

**Gap: D13 cannot cosign sha-384 heads today.** D13's witness B is unmodified omniwitness (pinned `v0.0.0-20261125093440-4aa9dadc1f0b`), and it checks consistency proofs with the RFC 6962 SHA-256 hasher only (`witness/witness.go:321`). The first sha-384 checkpoint it sees needs no proof and could be cosigned; every later one needs a SHA-256 consistency proof and fails. Delivering sha-384 heads to D13 needs a decision: a kiss-native verifier on D13 that understands both profiles, or the LAB mirror's existing verification counted as the second witness. Until then the policy routes them to D13, and nothing delivers them.

## Not changed, and why

- **C2SP checkpoints** (`pkg/checkpoint`, `pkg/tlog`, the pilot log and its omniwitness cosigners) stay SHA-256 and Ed25519. C2SP tlog-checkpoint and tlog-cosignature fix those. The witness network has no ML-DSA cosignatures. The "checkpoints" this amendment signs hybrid are the Witness log's tree heads.
- **PoC tokens** (`pkg/pocverify`) verify EdDSA only, as the draft defines. A CNSA 2.0 profile there is an upstream question (`docs/poc/upstream/cnsa2-profile.md`, draft PR #88).
- **YubiKey PIV** cannot hold an ML-DSA key. On a PIV install the ML-DSA-87 key is always a file, readable by root, which is the same exposure as the software Ed25519 key.
- **Log encryption** is already AES-256-GCM, which is CNSA 2.0. Its key comes from HKDF-SHA-256 over `/etc/machine-id`, which is not secret. That is a known gap (C07 7.3.2), not a CNSA one.

## Epoch numbering (decided 2026-12-04)

- **The first SHA-2, hybrid-signed epoch is 6** (`logepoch.FirstSHA256Epoch = 6`). BLAKE3 is accepted for epochs 1–5.
- **Evidence:** the LAB ledger `witness-mirror/optiplex/EPOCHS.txt` records Epochs 1–5. Epoch 3 began with the R5 re-key (2026-11-20, host key `ec1e1c11…`), Epoch 4 on 2026-11-21 and Epoch 5 on 2026-11-22. The live mirror (`heads.jsonl`) is one continuous log since 2026-11-22T20:51Z: its size only grows, and every head is signed by `ec1e1c11…`. No later number was used, by a re-init or a test run. Legacy heads carry no epoch number, so this comes from the ops ledger, not from the log.
- **Rule:** next epoch = the highest number ever used + 1. Numbers are never reused; gaps are allowed.
- **One counter:** an epoch is one (hash profile, key set). The code has no separate key epoch: the hash profile and the hybrid keys both change at `FirstSHA256Epoch`, and the transition record names both. The gate's `epoch` (`internal/gate/proto`) is a different thing, the breaker state counter, and is not a log epoch.
