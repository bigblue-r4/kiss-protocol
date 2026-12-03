# Release signing plan: cosign plus a detached ML-DSA-87 signature

**Status:** plan only. Nothing in `.github/workflows/release.yml` changes in this PR. It applies to the deferred tag (the first release with the SHA-2 epoch code), which waits for Chris.

## Today (v3.4.0)

- Each of the 20 binaries gets a `.sha256` file, a cosign keyless signature (Sigstore: Fulcio certificate, ECDSA P-256, logged in public Rekor), an SBOM and a GitHub build-provenance attestation.
- All of it is classical: a future quantum attacker who can forge ECDSA P-256 could forge a Fulcio certificate or a Rekor entry. Sigstore has no post-quantum signing yet.

## Plan: keep cosign, add a detached ML-DSA-87 signature per artifact

1. **A release key, separate from the operator key.**
   - Chris generates it on his own device, never in CI: `witness epoch keygen --out DIR` (it refuses CI). Only the ML-DSA-87 half is used. The Ed25519 half is discarded, or kept as a second classical check.
   - The private seed stays offline (the stick, gpg-encrypted). The public key `release.mldsa87.pub` is committed to the repo and published on sgaillabs.com.
   - A key that signs releases is never in a GitHub secret. A CI runner is someone else's machine, and the rule for these keys is "never in CI".
2. **Sign offline, after CI.** The release workflow is unchanged: it builds, cosign-signs, attests and publishes a **draft** release. Then, on the LAB:
   - download the draft's artifacts and their `.sha256` files;
   - check them (`sha256sum -c`, `cosign verify-blob`, `gh attestation verify`);
   - sign with a small `witness release sign` command (to be written, about 60 lines over `pkg/logepoch.SignMLDSA87`). It writes `ARTIFACT.mldsa87.sig`: ML-DSA-87 over `"kiss-release/v1\n" ‖ name ‖ SHA-384(artifact)`, with FIPS 204 context `kiss-release/v1`.
   - Upload the `.mldsa87.sig` files to the draft, and Chris publishes it.
3. **Verify:** `witness release verify --pq-pubkey-file release.mldsa87.pub ARTIFACT` (and a ten-line Go or Python example in the release notes). The notes tell users to check cosign **and** the ML-DSA-87 signature, both.
4. **Checksums:** add a `.sha384` beside each `.sha256` (CNSA 2.0 hash).
5. **Tests before the tag:**
   - sign and verify round trip;
   - a tampered artifact, a signature for another artifact, and a wrong context must all fail;
   - the workflow's draft step;
   - a dry run on a throwaway tag in a fork, never on this repo.

## Why detached and offline

- cosign keeps its transparency log entry and the provenance attestations, which a key of ours cannot replace.
- The ML-DSA-87 signature adds a post-quantum signature that does not depend on Sigstore's classical PKI.
- The key's exposure is the operator's own device, as for the operator key.

## Open

- Whether the release key is its own key or the rotated operator key. A separate key is recommended: release signing and log transitions are different authorities.
- Publishing the release public key out of band (the website and the README), and how a key change is announced.
