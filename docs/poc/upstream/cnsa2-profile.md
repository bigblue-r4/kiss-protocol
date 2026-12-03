<!-- DRAFT, not posted. Intended as a new issue (proposal). Needs Chris's review before posting. -->

# [C06/C07] Proposal: an explicit CNSA 2.0 profile, SHA-384 tree and ML-DSA-87 signatures

## Requirement

- [`schema/poc-evidence.cddl:54`](https://github.com/LFDT-ProofOfControl/ov-poc-standard/blob/152a6bfde5cfca2566261cf747882eb0aae75c78/schema/poc-evidence.cddl#L54): `hash-alg = &( sha-256: 1, sha-384: 2, sha-512: 3, sha3-256: 4 )`. Digests may be SHA-384.
- [`schema/poc-evidence.cddl:79-80`](https://github.com/LFDT-ProofOfControl/ov-poc-standard/blob/152a6bfde5cfca2566261cf747882eb0aae75c78/schema/poc-evidence.cddl#L79-L80): `alg-id = &( eddsa: -8, es256: -7, ml-dsa-44: -48, ml-dsa-65: -49, hybrid-eddsa-mldsa44: -1000 ) ; provisional`.
- [`schema/poc-evidence.schema.json:133-134`](https://github.com/LFDT-ProofOfControl/ov-poc-standard/blob/152a6bfde5cfca2566261cf747882eb0aae75c78/schema/poc-evidence.schema.json#L133-L134): `"alg"` is one of `EdDSA`, `ES256`, `ML-DSA-44`, `ML-DSA-65`, `Ed25519+ML-DSA-44`.
- `schema/canonicalization.md`, "The leaf and the tree": `leaf = SHA-256(0x00 ‖ …)`, `node = SHA-256(0x01 ‖ left ‖ right)`.
- C6.3.4: a declared cryptographic migration path. C7.7.3: every digest and signature carries an algorithm identifier.

## Issue

An operator under CNSA 2.0 (the US NSA's Commercial National Security Algorithm Suite 2.0, required for National Security Systems on a published timeline) cannot produce conforming evidence today:

1. **Signatures.** CNSA 2.0 names ML-DSA-87 (FIPS 204, Category 5). The `alg-id` registry stops at ML-DSA-65, and the only hybrid is Ed25519 + ML-DSA-44. A CNSA 2.0 token has no identifier to carry.
2. **The tree.** CNSA 2.0 names SHA-384 or SHA-512. `hash-alg` already includes `sha-384`, so a digest can be SHA-384, but the evidence tree is defined over SHA-256 only (`canonicalization.md`). A SHA-384 tree then has to rely on 7.3.4's "or equivalent", which is undefined (our separate issue on SD-13).
3. **Anchors and capabilities.** `poc-anchor.alg` and `poc-capability.alg` (cddl:101, cddl:116) use the same registry, so they inherit gap 1.

A deployment that wants post-quantum assurance for evidence that must outlive classical signatures can therefore not do it within the schema. Evidence of agent actions is exactly that kind of record: it is retained for years and verified by parties who were not there.

## Proposed text

**`alg-id` (cddl:79), add:**

```
ml-dsa-87: -50,                        ; FIPS 204 Category 5 (COSE value, as for -48 and -49)
hybrid-eddsa-mldsa87: -1001            ; provisional, as -1000
```

**schema.json `alg` enum (line 133), add:** `"ML-DSA-87"`, `"Ed25519+ML-DSA-87"`.

**Hybrid rule** (new text in "What is signed", or C7.7.3): "For a hybrid identifier, the record carries both signatures over the same signing input. A verifier MUST verify both and MUST reject the record if either is missing or invalid. A hybrid signature is never accepted on the strength of one component."

**`canonicalization.md`, "The leaf and the tree", add:** "The tree's hash is the hash-alg declared in its parameters. `sha-256` is the default. With `sha-384` the same construction is used with SHA-384: `leaf = SHA-384(0x00 ‖ …)`, `node = SHA-384(0x01 ‖ left ‖ right)`, 48-byte nodes. A tree's hash never changes within a log; a change is a migration (C6.3.4)."

**A named profile** (new short section, e.g. in Appendix or C06):

> **CNSA 2.0 profile.** Evidence conforms to the CNSA 2.0 profile when:
> - every digest uses `sha-384` (or `sha-512`);
> - the evidence tree uses `sha-384`;
> - every signature uses `ml-dsa-87`, or `hybrid-eddsa-mldsa87` during transition;
> - the profile is declared in the conformance claim.
>
> A verifier that claims profile support rejects any other algorithm in such evidence.

## Auditor evidence

- Present a CNSA 2.0 profile token signed `hybrid-eddsa-mldsa87` with the ML-DSA-87 component removed, then with it corrupted. Confirm the verifier rejects both.
- Present a profile token whose tree is SHA-256. Confirm it is rejected under the profile.

**Suggested vectors:**
- `positive/cnsa2-hybrid.json`
- `negative/cnsa2-hybrid-missing-pq.json`
- `negative/cnsa2-tree-sha256.json`

## Grounding

We implemented the equivalent for our own evidence log ([Harborlight Witness](https://github.com/bigblue-r4/kiss-protocol), [PR #87](https://github.com/bigblue-r4/kiss-protocol/pull/87), not yet merged or deployed):
- two tree profiles recorded per log epoch, `sha-256` and `sha-384`;
- every tree head signed with Ed25519 and ML-DSA-87, both required;
- an operator-signed transition record that rotates the operator to a hybrid key set.

Its adversarial suite includes the missing-component and wrong-profile cases above. The design note is `docs/crypto/CNSA2.md` in that PR.

We do not claim the tokens our verifier checks (`pkg/pocverify`) support this. It checks EdDSA only, as the current schema intends.

---
Submitted by: SGAIL LLC — contact Chris Howard (@bigblue-r4)
