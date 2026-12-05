# Epoch 6 migration runbook: Witness log from BLAKE3 to SHA-2, hybrid-signed

**Status:** code in this release; **not rolled out**. Rolling Epoch 6 out on a host is a host action and needs the operator's go.
**Decision:** Option B of `docs/poc/WP1-HASH-DECISION.md` (PR #86): new Witness log epochs use RFC 6962 SHA-256; Epoch 5 and earlier stay BLAKE3, untouched and verifiable.
**CNSA 2.0 amendment (2026-12-02):**
- the new epoch's hash profile is `sha-256` (default) or `sha-384` (CNSA 2.0);
- heads and transition records are signed Ed25519 **and** ML-DSA-87;
- the operator key rotates to a hybrid key set at the boundary.

See `docs/crypto/CNSA2.md` and `docs/crypto/KEY-ROTATION-RUNBOOK.md`.
**Epoch number (decided 2026-12-04):** the live OptiPlex log is Epoch 5 (BLAKE3, since 2026-11-22; LAB `witness-mirror/optiplex/EPOCHS.txt`), so the first SHA-2, hybrid-signed epoch is **6** (`logepoch.FirstSHA256Epoch`). Epoch numbers are never reused; gaps are allowed. One epoch is one (hash profile, key set): there is no separate key epoch.
**Format reference:** `pkg/logepoch` (heads, the epoch rule, the transition record), `internal/store/params.go`.

## What changes and what does not

| | Epochs 1–5 (legacy) | Epoch 6 and later |
|---|---|---|
| Tree hash | BLAKE3, RFC 6962 prefixes | RFC 6962 over SHA-256 (the draft's `canonicalization.md` "The leaf and the tree"), or over SHA-384 (CNSA 2.0 profile) |
| Head format | unchanged: `size, root, prev_root, ts, mac, sig, signer_key` | adds `v: 2`, `epoch`, `alg` (`sha-256` or `sha-384`), `mac_alg`, `sig_alg: "ed25519"`, `pq_sig_alg: "ml-dsa-87"`, `pq_sig`, `pq_signer_key` |
| Head MAC | BLAKE3-keyed over `size_be8 ‖ root` | HMAC-SHA-256 or HMAC-SHA-384 (matching the profile) over the v2 signed input |
| Head signature | Ed25519 over `size_be8 ‖ root` | Ed25519 **and** ML-DSA-87 (context `kiss-witness-tree-head/v2`) over `"kiss-witness-tree-head/v2\n" ‖ epoch_be8 ‖ len(alg) ‖ alg ‖ size_be8 ‖ root`; both required |
| Config | no `log_epoch` / `log_hash_alg` | `"log_epoch": 6, "log_hash_alg": "sha-256"` or `"sha-384"`, both required |
| Witness keys | Ed25519 | Ed25519 (as before) plus `signing.mldsa87.seed`, made by `witness init` |
| Leaf feed | 32-byte leaves | 32-byte leaves (sha-256) or 48-byte (sha-384) |
| Record 1 | `genesis` | `epoch_transition` (names the previous epoch's final head); `genesis` is record 2 |

Rules the code enforces (`logepoch.CheckEpochAlg`, `store.Params.Check`, `logepoch.Head.CheckFormat`):
- BLAKE3 is accepted only for epochs ≤3, and only in the legacy head format.
- From Epoch 6 the algorithm is `sha-256` or `sha-384`, as recorded for that epoch. Nothing is defaulted: an empty, unknown or mismatched algorithm is refused, and so is a head of the other profile.
- An Epoch 6 head carries both signatures or none. Verifiers need both keys pinned (`--pubkey` and `--pq-pubkey-file`).
- A log's parameters are fixed. The witness refuses to open an Epoch 6 log as legacy, a legacy log as Epoch 6, or Epoch 6 as Epoch 7.
- A v2 signature is domain-separated, so it cannot be replayed as a legacy one, or the reverse.

An existing Epoch 5 log is not converted. Installing this binary on an Epoch 5 host changes nothing: with no `log_epoch` in the config, the log stays legacy and writes the same heads as before. The LAB mirror puller and every existing verifier keep working.

## The transition record

`witness epoch prepare` writes a **bundle**: the record, record 1 of the new log exactly as hashed, a signed Epoch 6 head and the inclusion proof of record 1 under it. The operator signs the record with the **operator key**, which the witness never holds. A verifier checks, with public keys only (`logepoch.VerifyTransition`):

1. the record is signed by a trusted operator key (the old, classical one) and, at the boundary, by the new operator Ed25519 and ML-DSA-87 keys it rotates to;
2. the epoch advances by exactly one (no rollback, no skip);
3. each side uses the algorithm its epoch allows;
4. the old epoch's final head, **taken from the verifier's own copy** (the LAB mirror history, never from the new host), is signed by the old witness key and is exactly the head the record names. A truncated old log, or one that kept growing after the transition, does not match;
5. record 1 of the new log is the record's first leaf under the recorded algorithm, is an `epoch_transition` record, and names the same old head;
6. a v2 head of the new epoch, signed with both of the new witness keys the record names, includes record 1.

`store.VerifyEpochChain` adds both epochs' full exports on either side of the bundle. `poc-verify --transition` and `witness epoch verify` run the bundle check.

## Steps (when approved)

Nothing below has been run on a real host. Commands use the OptiPlex layout (`/var/lib/witness`, user `witness`); adjust to yours.

**On the witness host, as the operator (sudo where shown):**

1. Stop the Epoch 5 witness: `sudo systemctl stop witness`. Its last head is now final.
2. Keep Epoch 5 as it is. Do not move or edit its primary directory. Copy its final head somewhere readable:
   `sudo cp /var/lib/witness/.witness/primary/tree-head.json ~/epoch5-final-head.json`
3. Check it against the LAB's mirror history: the last line of `heads.jsonl` must have the same `size` and `root`. If it does not, **stop**: the mirror never saw the final head, so the transition cannot be checked independently.
4. Edit the witness config: a **new, empty** `primary_dir`, plus `"log_epoch": 6` and `"log_hash_alg": "sha-256"` (or `"sha-384"` for the CNSA 2.0 profile); see `docs/ops/witness-epoch6.config.snippet.json`. The record that step 7 prepares has the shape of `docs/ops/epoch6-transition.template.json`. Keep a backup of the old config. Move the previous epoch's key files aside, `signing.key` included, so Epoch 6 gets a new Ed25519 witness key as well as a new ML-DSA-87 one (one epoch = one key set; `docs/ops/RUNBOOK-EPOCH-ROTATION.md` §4). Init refuses to reuse an ML-DSA-87 key, but it does not notice a reused `signing.key`.
5. As the witness user, start the new epoch:
   `sudo -u witness witness init --prev-head ~/epoch5-final-head.json --prev-pubkey <EPOCH5 WITNESS KEY, ec1e1c11…>`
   It refuses a head that is not signed by that key, a head that is not a legacy head, and a primary directory that already holds records. It also creates the witness's ML-DSA-87 key from the OS random source and prints the path of its public key (`signing.mldsa87.pub`). Copy that public key to the LAB.
6. `sudo systemctl start witness`. The daemon signs Epoch 6 heads with both of its keys.
7. `sudo -u witness witness epoch prepare --prev-head ~/epoch5-final-head.json --prev-pubkey <EPOCH5 KEY> --pubkey <EPOCH6 KEY> --pq-pubkey-file <signing.mldsa87.pub> --out ~/epoch6-transition.json`

**On the LAB, with the operator key from the USB stick:**

8. Copy the bundle over: `scp optiplex:epoch6-transition.json ~/`
9. Generate the new operator key set and sign: follow `docs/crypto/KEY-ROTATION-RUNBOOK.md` and `docs/ops/RUNBOOK-EPOCH-ROTATION.md`. In short: `witness epoch keygen --out $D/new`, then `witness epoch sign --key <old operator seed> --new-key $D/new/operator.ed25519.seed --new-pq-key $D/new/operator.mldsa87.seed ~/epoch6-transition.json`.
10. Verify it against the LAB's own copy of the final Epoch 5 head, pinning the new operator keys:
    `poc-verify --transition ~/epoch6-transition.json --prev-head <final head from heads.jsonl> --operator-pubkey <OLD OPERATOR KEY> --prev-pubkey <EPOCH5 KEY> --pubkey <EPOCH6 KEY> --pq-pubkey-file <EPOCH6 signing.mldsa87.pub> --new-operator-pubkey <NEW OPERATOR ED25519> --new-operator-pq-pubkey-file operator.mldsa87.pub`
11. Keep the signed bundle with the mirror history (LAB and the backup stick). Publish it next to the Epoch 6 mirror.

**Mirror and verifiers after the switch:**
- The LAB puller pins the Epoch 5 key and checks the legacy signed input. For Epoch 6 it needs:
  - both new keys, and the v2 input with both signatures;
  - `witness verify-leaves --alg sha-256` (or `sha-384`, whose feed has 48-byte leaves);
  - room for heads of about 15 KB each.

  Update it before step 6, and keep the Epoch 5 history read-only.
- `verify-leaves` and `prove-consistency --leaves` take `--alg`. Without it they assume a legacy feed and **say so on stderr**.
- Consistency proofs never cross an epoch: the bundle joins epochs.

## Rollback

Before step 9 (nothing signed): stop the witness, restore the old config (Epoch 5 `primary_dir`, no `log_epoch`), start it. The Epoch 5 log was never touched; it continues with a gap, which the daemon records as downtime. Keep the abandoned Epoch 6 directory for inspection; do not delete it.

After step 9: the transition is signed. Do not reopen Epoch 5. If Epoch 6 must be abandoned, start Epoch 7 from Epoch 6's final head the same way (SHA-256 to SHA-256).

## Not covered here

- A published JSON Schema for heads and records (C7.7.1), a written canonical form (C7.7.2) and published vectors for them (C7.7.4): the rest of roadmap WP-1.
- Anchoring Epoch 6 heads in a public Rekor: `rekor.WitnessHeadDigest` refuses anything but a sha-256-profile head (a sha-384 head is refused until that is decided). Nothing anchors to the public instance without the operator's approval.
