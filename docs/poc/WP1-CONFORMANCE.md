# WP-1 conformance notes: SHA-256 from Epoch 4

**Spec:** LFDT-ProofOfControl/ov-poc-standard `54a7bc6` (Working Draft v0.1). Prose and schema documents only (clean room).
**Decision:** Option B, `docs/poc/WP1-HASH-DECISION.md` (PR #86). **Runbook:** `docs/epoch4-migration.md`.
**Scope of this note:** what the code in this change does against the draft's clauses. It is **not a conformance claim**: no row passes until the code runs on a deployed log, and the matrix (branch `poc/phase1-gap-matrix`) is re-measured.

## Clause by clause

| Clause | What the draft asks | What this change does | Evidence |
|---|---|---|---|
| `canonicalization.md`, "The leaf and the tree" | leaf = SHA-256(0x00 ‖ data), node = SHA-256(0x01 ‖ l ‖ r) | Epoch 4 trees use exactly this (`merkle.SHA256`) | `internal/merkle/alg_test.go`: matches `pkg/tlog` and `x/mod/sumdb/tlog` for sizes 1–70; the spec's positive vectors with `tree_size` 1 reproduce their `merkle_root` |
| `poc-evidence.cddl:54`, `schema.json:50` | algorithms limited to sha-256, sha-384, sha-512, sha3-256 | Epoch 4 uses `sha-256`. `blake3` is refused for any epoch ≥4 | `logepoch.CheckEpochAlg`; `TestCheckEpochAlg`; adversarial E06, E07 |
| C7.7.3 | every digest and signature carries an algorithm identifier; an unidentified digest is rejected, not assumed | v2 heads carry `alg`, `mac_alg`, `sig_alg`; parsers refuse empty or unknown names. The one rule for unlabelled heads is explicit: a legacy head is BLAKE3 and only valid for epochs ≤3 | `logepoch.Head.CheckFormat`; `TestHeadFormat`; `TestEpochHeadTamper`; witnessproof `TestVerifyEpoch4` |
| C6.3.4 | a declared cryptographic migration path that does not invalidate published evidence | the operator-signed transition record is the migration path. Epoch 3 data is not rewritten and verifies as before | `pkg/logepoch/transition.go`; `TestLegacyHeadUnchanged`; adversarial E01–E12 |
| C7.3.4 | inclusion proof against an RFC 6962 (or equivalent) tree | Epoch 4 proofs are RFC 6962 SHA-256 proofs, so no "equivalent" (SD-13) is needed | `TestEpoch4StoreRoundTrip` |
| C7.3.5 | consistency against previously published roots | unchanged mechanics, now in SHA-256 from Epoch 4. A proof never crosses an epoch; the transition record joins epochs | `TestConsistencyAcrossEpochsRefused`; adversarial E10–E12 |

## Gap matrix rows this moves (pending re-measurement)

Measured at `a78b609` on branch `poc/phase1-gap-matrix`. Nothing changes there until this merges and a release is measured.

| Row | Measured | Expected after WP-1 lands on a deployed log | Why not further |
|---|---|---|---|
| 6.3.4 | FAIL | PARTIAL | Heads name their algorithms and a migration path exists. Records (log entries) still carry no algorithm identifiers, and the conformance claim does not yet declare the path |
| 7.7.3 | FAIL | PARTIAL | Heads, tokens and transition records are labelled; record-level digests (inside entries) are not |
| 7.3.4 | PARTIAL | PARTIAL | SHA-256 now. Proofs are still produced on the operator's host, and the root is published only to an operator-controlled mirror (WP-4) |
| 7.7.1 | FAIL | FAIL | No published JSON Schema yet (rest of WP-1) |
| 7.4.1 | PARTIAL | PARTIAL | The trust disclosure must add SHA-256, HMAC-SHA-256 and the epoch rule (the C07 math-assumptions probe) |

## The rest of roadmap WP-1

Roadmap WP-1 also asks for a published schema, a written canonical form, duplicate-key rejection for feed lines, and published vectors (7.7.1, 7.7.2, 7.7.4, 7.7.5). They are not in this change.
