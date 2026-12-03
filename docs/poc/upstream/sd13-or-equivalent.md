<!-- DRAFT, not posted. Intended as a new issue. Spec defect SD-13 of SGAIL's Phase 1 matrix (kiss-protocol branch poc/phase1-gap-matrix, docs/poc/spec-defects.md). -->

# [C07] "RFC 6962 or equivalent" does not say which hash, so two conforming verifiers can disagree (7.3.4, 7.3.5, 7.7.3)

## Requirement

- [7.3.4](https://github.com/LFDT-ProofOfControl/ov-poc-standard/blob/152a6bfde5cfca2566261cf747882eb0aae75c78/0.1/en/0x10-C07-Evidence-Generation-and-Properties.md#L64) (Level 3): "… by an inclusion proof against an append-only Merkle tree ([RFC 6962](https://www.rfc-editor.org/rfc/rfc6962)) **or equivalent** …"
- [7.3.5](https://github.com/LFDT-ProofOfControl/ov-poc-standard/blob/152a6bfde5cfca2566261cf747882eb0aae75c78/0.1/en/0x10-C07-Evidence-Generation-and-Properties.md#L65) (Level 3): "… by a consistency proof **or equivalent** …"
- [7.7.3](https://github.com/LFDT-ProofOfControl/ov-poc-standard/blob/152a6bfde5cfca2566261cf747882eb0aae75c78/0.1/en/0x10-C07-Evidence-Generation-and-Properties.md#L128) (Level 2): every digest and signature carries an explicit algorithm identifier.
- [`schema/poc-evidence.cddl:54`](https://github.com/LFDT-ProofOfControl/ov-poc-standard/blob/152a6bfde5cfca2566261cf747882eb0aae75c78/schema/poc-evidence.cddl#L54): `hash-alg = &( sha-256: 1, sha-384: 2, sha-512: 3, sha3-256: 4 )`.
- `schema/canonicalization.md`, "The leaf and the tree": `leaf = SHA-256(0x00 ‖ …)`, `node = SHA-256(0x01 ‖ left ‖ right)`; "the algorithm is already fixed by the tree's declared parameters".

Numbering is unchanged on `master` at `152a6bf`.

## Issue

- RFC 6962 fixes both the tree structure and the hash, which is SHA-256.
- "Or equivalent" is not defined. It could mean "the same structure with any hash", or "any authenticated data structure with the same properties".
- 7.7.3 requires an algorithm identifier, but says nothing about which identifiers a verifier must accept.
- The CDDL registry lists four algorithms. The prose never says the tree must use one of them.

**Why this breaks interoperability:** an evidence producer can build an RFC 6962-shaped tree over a hash outside the registry and claim 7.3.4 "or equivalent". One verifier accepts it. Another, following the CDDL, rejects the identifier. Both can say they conform. A relying party cannot tell from the claim which verifier it needs.

**Concrete case, from our own log:**
- Our evidence log ([Harborlight Witness](https://github.com/bigblue-r4/kiss-protocol)) used an RFC 6962 tree over **BLAKE3** through its third epoch. Under "or equivalent" we could not tell whether it conformed.
- We chose not to rely on the phrase. From its fourth epoch the log uses SHA-256 with an algorithm-identified head, and an operator-signed record joins the BLAKE3 epoch to the SHA-256 one ([kiss-protocol PR #87](https://github.com/bigblue-r4/kiss-protocol/pull/87), not yet merged).
- The decision memo is [PR #86](https://github.com/bigblue-r4/kiss-protocol/pull/86).
- Others will face the same choice without guidance.

Related: #177 (conformance should not depend on one evidence *format*). That issue and this one fit together. A format may vary, but a verifier still needs to know which hash and tree construction to recompute.

## Proposed text

**7.3.4 and 7.3.5:** replace "or equivalent" with:

> "… by an inclusion proof (7.3.4) / consistency proof (7.3.5) over a Merkle tree with the structure of RFC 6962 §2.1: distinct domain-separated leaf and interior-node hashes, the RFC 6962 split rule, and append order. The tree's hash algorithm is declared in its published parameters with an identifier from the registered set (7.7.3, `hash-alg`). A verifier rejects a tree whose algorithm is unidentified or unregistered rather than assuming one."

**7.7.3, append:** "Algorithm identifiers are taken from the registered set in `schema/`. An algorithm outside it may be registered with a stated security level before it is used in conforming evidence."

**Alternative, if the working group wants to keep "equivalent":** define it in the glossary with the three structural properties above, and require the claim to name the algorithm and the construction, so a verifier can be chosen from the claim alone.

## Auditor evidence

**Add to auditor evidence for 7.3.4:** "Present a tree with an unregistered hash identifier and confirm the verifier rejects it for that reason. Present a tree with no identifier and confirm the same."

**Suggested negative vector:** `negative/unregistered-tree-hash.json`, rejected because its tree's algorithm is not in `hash-alg`.

## Grounding

- Phase 1 gap matrix, spec defect SD-13 (kiss-protocol branch [`poc/phase1-gap-matrix`](https://github.com/bigblue-r4/kiss-protocol/tree/poc/phase1-gap-matrix), `docs/poc/spec-defects.md`).
- Decision memo: [PR #86](https://github.com/bigblue-r4/kiss-protocol/pull/86), `docs/poc/WP1-HASH-DECISION.md`.
- Implementation: [PR #87](https://github.com/bigblue-r4/kiss-protocol/pull/87). Its tests include rejecting BLAKE3 at an epoch that must be SHA-256, and rejecting an unidentified algorithm.

---
Submitted by: SGAIL LLC — contact Chris Howard (@bigblue-r4)
