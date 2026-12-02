# WP-1 hash decision: BLAKE3 with a mapping, or a SHA-256 profile

**Status:** draft for decision. Nothing here is implemented. Chris decides.
**Spec:** LFDT-ProofOfControl/ov-poc-standard `54a7bc67140b39c9107216cd390dd47c1d42946d` (Working Draft v0.1). Only the prose and schema documents were read; `impl/` and the Python tools were not (clean room).
**Scope:** the Witness log (`internal/merkle`, `internal/store`). The Stage 2 pilot log already uses SHA-256 (`pkg/tlog`).

## 1. What the draft says about hash algorithms

| Where | Text | Effect |
|---|---|---|
| C7.7.3 | "every digest and signature carries an explicit **algorithm identifier**, and … a verifier presented with an unidentified digest rejects it rather than assuming an algorithm" | **Mandated:** tagging. Silent on which algorithms |
| C6.3.4 | "every evidence record and capability identifies the signature algorithm used, and … the conformance claim declares a cryptographic migration path … without invalidating already-published evidence" | **Mandated:** a declared migration path. The clause is about signatures; the schema applies the same reasoning to digests |
| C7.7.1 | the claim set is defined by a machine-readable schema "and … the deployed implementation's own output validates against it" | Our output must validate against the schema below |
| `schema/poc-evidence.cddl:54` | `hash-alg = &( sha-256: 1, sha-384: 2, sha-512: 3, sha3-256: 4 )` | **Allowed set** (CBOR). BLAKE3 is not in it |
| `schema/poc-evidence.schema.json:50` | digest pattern `^(sha-256:…{64}\|sha-384:…{96}\|sha-512:…{128}\|sha3-256:…{64})$` | **Allowed set** (JSON). A `blake3:` digest fails schema validation |
| `schema/canonicalization.md` rule 6 | "Digests are algorithm-tagged lowercase strings of the form `sha-256:<hex>` … a verifier MUST reject an untagged digest rather than assume SHA-256" | Tagging; SHA-256 is the example |
| `schema/canonicalization.md`, "The leaf and the tree" | `leaf_t = SHA-256(0x00 \|\| canonical({"snapshot", "verdict"}))`, `node = SHA-256(0x01 \|\| left \|\| right)`; "inside the hash computation the algorithm is already fixed by the tree's declared parameters" | **The evidence tree is specified with SHA-256.** Other registered algorithms are implied by "declared parameters", but not spelled out |
| C7.3.4 | "an inclusion proof against an append-only Merkle tree (RFC 6962) or equivalent" | **Silent** on the hash. "Or equivalent" is undefined; we raised this as SD-13 (branch `poc/phase1-gap-matrix`, `docs/poc/spec-defects.md`) |
| C7.3.5 | consistency "by a consistency proof or equivalent", comparing the recomputed root against the anchored value | Silent on the hash |
| C1.1.1 | "the cryptographic digest (e.g., SHA-256) of the model weights…" | An example only |

**In one line:** the draft does **not** mandate BLAKE3 and does not list it. It requires algorithm tags, allows only SHA-256, SHA-384, SHA-512 and SHA3-256, and specifies the evidence tree with SHA-256.

## 2. Where kiss-protocol uses each hash today (main, e43064f)

| Use | Algorithm | Where |
|---|---|---|
| Witness log leaf, RFC 6962 `0x00` prefix | **BLAKE3**-256 | `internal/merkle/tree.go:24` |
| Witness log node, `0x01` prefix | **BLAKE3**-256 | `internal/merkle/tree.go:35` |
| Tree-head MAC over `size_be8 ‖ root` | **BLAKE3** keyed | `internal/store/store.go:771` (`computeMAC`) |
| Tree-head chain | links each head to the previous root (`prev_root`), no separate hash | `internal/store/store.go:77`, `:626` |
| Tree-head signature | Ed25519 over `size_be8 ‖ root` | `internal/store/store.go:761` (`treeHeadSigInput`), `internal/signer/dev.go:48` |
| Packages built on the BLAKE3 tree | — | `cmd/witness/prove.go`, `internal/enforcer/reader.go`, `internal/gate/evidence/{frontier,inclusion}.go`, `internal/mirror/leaves.go`, `internal/store/{consistency,export,store}.go`, `pkg/gateenforce/witnessproof/witnessproof.go` |
| Stage 2 pilot log leaf and node | **SHA-256** | `pkg/tlog/tlog.go:28`, `:38` |
| Pilot checkpoints and cosignatures (C2SP) | SHA-256 trees; Ed25519 notes | `pkg/checkpoint/checkpoint.go` |
| PoC evidence tokens (verify only) | **SHA-256** leaf; tagged digests | `pkg/pocverify/verify.go:316` (`LeafHash`) |
| Rekor anchor digest | **SHA-256** of the checkpoint body | `internal/pilot/rekor/rekor.go:81` |
| Rekor log ID, key hint, SET payload | SHA-256 | `internal/pilot/rekor/rekor.go:141`, `:293`, `:399` |
| Release artefacts (cosign, checksums) | SHA-256 | `.github/workflows/release.yml` |
| Genesis, death records, PD export, gate actions | SHA-256 | `internal/genesis/genesis.go:255`, `internal/death/death.go:148`, `internal/pd/export/export.go:150`, `internal/gate/proto/action.go:76` |

BLAKE3 survives in exactly one place: the Witness log tree and its head MAC (`lukechampine.com/blake3 v1.4.1`).

## 3. The options

### Option A: keep BLAKE3, add a mapping

The Witness tree stays BLAKE3. Heads and exported digests gain an algorithm tag (`blake3:`), and a mapping document says how the BLAKE3 tree corresponds to the spec's tree.

| Criterion | Assessment |
|---|---|
| **Spec conformance** | **Fails C7.7.1 as the draft stands.** A `blake3:` digest does not validate against the published schema, and the CDDL `hash-alg` registry has no BLAKE3 entry. Conformance needs a spec change: register BLAKE3, or define "equivalent" (SD-13). Not in our control |
| **Clean-room verifier** | `pkg/pocverify` is standard library only. It would need a BLAKE3 dependency or its own BLAKE3 implementation, plus tests. Moderate |
| **FIPS** | BLAKE3 is not a FIPS-approved hash. A FIPS 140-3 deployment could not use the Witness tree as its integrity mechanism |
| **Rekor / RFC 9162 fit** | RFC 6962 fixes SHA-256; the RFC 9162 algorithm registry defines SHA-256 only. C2SP checkpoints, `tlog-witness` and omniwitness verify SHA-256 consistency proofs only, so **the public witness network cannot cosign a BLAKE3 tree**. Rekor can still anchor the checkpoint text (it hashes that with SHA-256 either way), but a verifier must recompute the root in BLAKE3 |
| **Migration steps** | (1) tag digests in heads and exports; (2) write the mapping; (3) propose BLAKE3 registration upstream (needs approval: upstream contact); (4) wait |
| **Estimated diff** | Small in code: about 200–400 lines (tags, head format field, verifier support, tests). The conformance gap stays open until upstream changes |

*Variant A′, a dual tree:* keep BLAKE3 and also maintain a SHA-256 tree over the same leaves. This conforms on the SHA-256 side but doubles the trust surface: two roots to sign, witness and anchor, and two that can disagree. Not recommended.

### Option B: SHA-256 profile, as Epoch 4

New Witness log segments use RFC 6962 SHA-256 (the same construction as `pkg/tlog`). The change is a new log epoch: the last BLAKE3 head is closed with a **signed algorithm-transition record**, and Epoch 3 is left untouched and remains verifiable with the BLAKE3 code, kept read-only.

| Criterion | Assessment |
|---|---|
| **Spec conformance** | Matches the allowed set and the specified leaf and node construction. Satisfies C7.7.3 (tags) and gives C6.3.4 its declared migration path: the transition record *is* the documented migration |
| **Clean-room verifier** | No change: `pkg/pocverify` and `pkg/tlog` already use SHA-256 |
| **FIPS** | SHA-256 is FIPS 180-4 approved and part of Go's FIPS 140-3 module. It does not by itself make the product FIPS-validated |
| **Rekor / RFC 9162 fit** | Native. Checkpoints in C2SP form can be cosigned by `tlog-witness` / omniwitness and the public witness network (once approved), and anchored as the pilot already does. One tree construction across the Witness and the pilot |
| **Migration steps** | (1) make `internal/merkle` take the algorithm from the log's declared parameters (BLAKE3 for epochs ≤ 3, SHA-256 from 4); (2) add `alg` to the tree-head format and its signed input; (3) define the transition record (old epoch, last BLAKE3 size and root, new epoch, algorithm, timestamp), signed by the log key and the operator key; (4) teach `witness audit`, the mirror, the enforcer reader, gate evidence and `witnessproof` to cross the epoch boundary; (5) replace the BLAKE3 head MAC with HMAC-SHA-256 for new heads; (6) tests: old-epoch verification unchanged, the transition is checked both ways, a forged transition is rejected, mixed-epoch inclusion is rejected; (7) release, then roll out to the OptiPlex (needs a go) |
| **Estimated diff** | About 800–1,500 lines, including tests, across the 9 packages listed in §2. No change to existing on-disk Epoch 3 data |

## 4. Recommendation

**Option B (SHA-256 profile, as Epoch 4).**

The draft does not mandate BLAKE3. Its schema does not allow it, and its tree is specified with SHA-256. Option A cannot conform without an upstream change, and it keeps the Witness out of the C2SP witness ecosystem the pilot already uses. Option B costs more code once, but it converges the Witness and the pilot on one tree construction, needs no verifier change, and turns the hash change into the migration record C6.3.4 asks for.

**This does not decide:**
- whether to keep BLAKE3 for non-evidence uses;
- when to roll out Epoch 4 on the OptiPlex (a host action, needs a go);
- whether to raise SD-13 upstream (an external contact, needs approval).
