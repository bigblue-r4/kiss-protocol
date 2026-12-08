# Operator key rotation at the SHA-2 epoch boundary

**Who:** Chris, by hand. **Where:** the machine that holds the operator key (the LAB, with the sentinel-backup stick plugged in). **Never:** in CI, on the witness host, or by an agent.
**When:** during the epoch switch, between `witness epoch prepare` (step 7 of `docs/epoch6-migration.md`) and `witness epoch sign` (step 9).
**Why:** from the SHA-2 epoch every operator signature is Ed25519 + ML-DSA-87. The current operator key is Ed25519 only, so it signs one last time to hand over to a new hybrid key set (`docs/crypto/CNSA2.md`, section C).

## What you end up with

| File | What | Where it lives |
|---|---|---|
| `operator.ed25519.seed` | new operator Ed25519 private key (32-byte seed, mode 0400) | the stick only, encrypted like today's key |
| `operator.mldsa87.seed` | new operator ML-DSA-87 private key (32-byte FIPS 204 seed, mode 0400) | the stick only, encrypted |
| `operator.ed25519.pub`, `operator.mldsa87.pub` | the public keys, hex | published: next to the mirror, in the repo's trust files, with the signed bundle |

The old key (`operator-key-backup/optiplex-operator.key.gpg`) is kept. It signs nothing after the transition, but verifiers of older approvals still need its public key.

## Steps

1. **Work in RAM, offline.** Unplug the network, or at least make sure nothing syncs the working directory.
   ```bash
   umask 077
   D=$(mktemp -d /dev/shm/opkeys.XXXXXX)
   ```
2. **Generate the new key set.** The command reads the OS random source (`getrandom(2)`) and refuses to run if a CI variable (`CI`, `GITHUB_ACTIONS`, …) is set:
   ```bash
   witness epoch keygen --out "$D/new"
   ```
   It prints the new Ed25519 public key and the ML-DSA-87 key id. Write both down on paper.
3. **Decrypt the old key into RAM:**
   ```bash
   gpg --decrypt /media/christopher/sentinel-backup/operator-key-backup/optiplex-operator.key.gpg > "$D/old.seed"
   ```
4. **Sign the bundle.** It prints what it signs; read it first.
   ```bash
   witness epoch sign --key "$D/old.seed" \
     --new-key "$D/new/operator.ed25519.seed" --new-pq-key "$D/new/operator.mldsa87.seed" \
     ~/epoch-transition.json
   ```
5. **Verify,** pinning the new keys you just wrote down:
   ```bash
   poc-verify --transition ~/epoch-transition.json --prev-head <final head from the LAB mirror> \
     --operator-pubkey <OLD OPERATOR KEY> --prev-pubkey <OLD WITNESS KEY> \
     --pubkey <NEW WITNESS ED25519> --pq-pubkey-file <NEW WITNESS signing.mldsa87.pub> \
     --new-operator-pubkey "$(cat "$D/new/operator.ed25519.pub")" \
     --new-operator-pq-pubkey-file "$D/new/operator.mldsa87.pub"
   ```
6. **Store the new private keys encrypted on the stick,** the same way as the old one:
   ```bash
   mkdir -p /media/christopher/sentinel-backup/operator-key-backup/hybrid-$(date +%F)
   for k in ed25519 mldsa87; do
     gpg --symmetric --cipher-algo AES256 \
       -o /media/christopher/sentinel-backup/operator-key-backup/hybrid-$(date +%F)/operator.$k.seed.gpg \
       "$D/new/operator.$k.seed"
   done
   cp "$D"/new/*.pub /media/christopher/sentinel-backup/operator-key-backup/hybrid-$(date +%F)/
   ```
   Make the second copy you have been meaning to make (save spot 2026-11-22: "a 2nd operator key copy").
7. **Wipe the RAM copies:** `shred -u "$D"/old.seed "$D"/new/*.seed && rm -rf "$D"`.
8. **Publish the public keys:**
   - add the new Ed25519 key to the witness's `trust/operators.txt`;
   - give the ML-DSA-87 key to every verifier that pins operator keys;
   - put both next to the signed bundle in the mirror history.

## Checks

- `witness epoch sign` refuses an Epoch 6 bundle without `--new-key` and `--new-pq-key`.
- `witness epoch keygen` refuses to overwrite any existing key file.
- `poc-verify` reports:
  - `[key-rotation]` for a record with no new key set;
  - `[hybrid-signature]` when one half of a new key's signature is missing or bad;
  - `[transition-signature]` for an untrusted or edited record.

## Rollback

Before step 4 nothing is signed: delete `$D` and keep using the old key.

After step 4 the bundle names the new keys. If they are lost before step 6, prepare and sign the transition again with a fresh key set: the record is only final once it is published.
