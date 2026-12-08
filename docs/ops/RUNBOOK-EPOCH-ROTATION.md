# RUNBOOK: Epoch 6 key rotation (Epoch 5 → 6)

**Who runs it:** Chris, by hand, on the LAB and on the OptiPlex. OptiPlex commands assume you are logged in as `ann`, the account the LAB's `ssh optiplex` uses, so `optiplex:FILE` means `~ann/FILE`. No agent runs anything on the OptiPlex. No key is generated in CI or from an outside entropy service.
**What it does:**
- closes the live BLAKE3 Epoch 5;
- opens Epoch 6 (sha-256 or sha-384; Ed25519 + ML-DSA-87);
- has the **old** operator key sign the transition, after which the new hybrid operator keys take over;
- retires the old keys to offline, verify-only use.

**Decided 2026-12-04:**
- The epoch number is 6: the live log is Epoch 5, `docs/crypto/CNSA2.md` "Epoch numbering".
- One epoch is one (hash profile, key set). Every signing key that belongs to the log is new in Epoch 6.

**Related:**
- `docs/epoch6-migration.md`: the same switch, step by step, for the log itself.
- `docs/crypto/KEY-ROTATION-RUNBOOK.md`: the operator key detail.
- `docs/ops/epoch6-transition.template.json`: the record's shape.
- `docs/ops/witness-epoch6.config.snippet.json`: the config change.

**Do not start until:**
- kiss-protocol #89, #90 and #91 are merged;
- a release built from that main is installed on both machines (`witness version` shows it);
- sgail-stack-usb #5 (the mirror puller verifies Epoch 6 hybrid heads) is merged **and installed on the LAB** (its `ops-log/2026-12-05/README.md`, "Now").

---

## 1. Signing-key inventory (2026-12-04)

Public data only. No private key material is in this file or was read to write it.

| # | Key | Type | Where the private key is | Public key / fingerprint | What it signs | At Epoch 6 |
|---|---|---|---|---|---|---|
| 1 | **Operator key** | Ed25519 | sentinel-backup stick: `operator-key-backup/optiplex-operator.key.gpg`, gpg symmetric (AES-256; the passphrase KDF is the default iterated SHA-1 S2K) | `576e9b6ea4065ffb8f13746581c77998ba6d7fc03c52b758b0e725d0e87ff296` (`optiplex-operator.pub`, label `chris`) | drift approvals (`witness accept`, trusted through `trust/operators.txt`); the Epoch 5 → 6 transition record (its last signature) | signs the transition, then **retired** (verify-only) |
| 2 | **Witness tree-head key, OptiPlex** | Ed25519 | OptiPlex, the witness's `signing.key` (software signer, 32-byte seed, mode 0400). Default layout: `/var/lib/witness/.witness/signing.key`. Chris confirms the path. | `ec1e1c11efeee6e85c07310b899e3eea1877f5f3e059e0735330d865720dfbcc` | every Witness tree head of Epochs 3, 4 and 5 | signs the final Epoch 5 head, then **retired** |
| 2a | Witness tree-head key (already retired) | Ed25519 | retired 2026-11-20 (R5), exposed 2026-11-19 | `c506ed62121ddd731aa998e45e2e67022e051217da65eed58800923163a37f36` | Epochs 1–2 | stays pinned for Epochs 1–2 only |
| 3 | Witness key, LAB | none | the LAB runs no Witness log; it only mirrors and verifies the OptiPlex's | none | none | none |
| 4 | SSH host keys, OptiPlex | Ed25519 / ECDSA / RSA | OptiPlex `/etc/ssh/ssh_host_*_key` | ED25519 `SHA256:w0bew1fAJGjlJ+0Ur7eTzUuZvSkYG4ZIpFk/i/KzZ30`; ECDSA `SHA256:2YZ0WjgCFyJu6cfMz6Cx58bdBp5/1DuoUrRS3KRBULg`; RSA `SHA256:CAlVpVkZjsH5YMdiIgFjVW2QuVJV08XsahpPeISw2lE` (as pinned on the LAB for `192.168.1.188`) | the OptiPlex's SSH handshake (mirror pull, D13 tunnel) | optional rotation, §6; re-pin if rotated |
| 5 | SSH host keys, LAB | Ed25519 / ECDSA / RSA | LAB `/etc/ssh/ssh_host_*_key` | ED25519 `SHA256:EUj2E4tYaEVwEFN4I/4re5cz8A8rsvGGiJfCkS3pyWw`; ECDSA `SHA256:KpU/8J8BxhrKApOq32wKMkYfvaAY0AsR3vZMZALyfyI`; RSA `SHA256:o8skSMOfp0x2blULX/NldE5QxgqsRfPWFAS3b/WjER0` | the LAB's SSH handshake (inbound only) | unchanged |
| 6 | SSH client key LAB → OptiPlex (`ann`) | Ed25519 | LAB `~/.ssh/optiplex_ed25519` | `SHA256:c+1NIBJ2+3jYM8ELCSCDgeJWJTaml5gpn3HYFLvj/8g` | logins for the mirror pull and the D13 tunnel | unchanged |
| 7 | SSH client key LAB → OptiPlex (root) | Ed25519 | LAB `~/.ssh/optiplex_root`, comment `claude@lab-to-optiplex` | `SHA256:LEq8FJ2bBYcF3ciKTzVAbPsm3zG252IX548wTFXUHmY` | root logins on the OptiPlex, if its `authorized_keys` still has it | **review:** no agent runs on the OptiPlex, so this key probably should be removed there (§6) |
| 8 | SSH client key `exp1-runner` | Ed25519 | LAB `~/.ssh/exp1_runner` | `SHA256:NqBF9suOl2d75Ws8d6flb7J2QOw5e7Tg0CC6wSF5j1M` | Exp 1 runner logins (parked project) | review; not part of the epoch |
| 9 | D13 log key | Ed25519 (C2SP note) | LAB `~/d13/keys/log.key`, written by `d13-lab.sh` | **not generated yet** (`~/d13` does not exist on the LAB) | the D13 pilot log's checkpoints | unaffected by the epoch |
| 10 | D13 witness A | Ed25519 (C2SP cosignature) | LAB `~/d13/keys/witness-a.sec` | **not generated yet** | cosignatures on D13 checkpoints | unaffected |
| 11 | D13 witness B | Ed25519 (C2SP cosignature) | OptiPlex, made on-device, never leaves it (RUNBOOK-D13) | unknown from the LAB; Chris reads it on the OptiPlex | cosignatures on D13 checkpoints | unaffected |
| 12 | **Release signing, kiss-protocol** | ECDSA P-256, ephemeral | none kept: cosign keyless (a Fulcio certificate bound to the GitHub Actions OIDC identity of `release.yml`) plus GitHub build-provenance attestations | identity: this repo's `release.yml` workflow | release binaries, checksums, SBOM | unchanged; ML-DSA-87 detached signatures per `docs/crypto/RELEASE-SIGNING-PLAN.md` |
| 13 | Pilot Rekor anchor key | ECDSA P-256 | made per run by `harborlight-log anchor-keygen` (demo and tests); no long-lived key on the LAB | none long-lived | pilot checkpoint anchors | unaffected |
| 14 | **New in Epoch 6:** operator key set | Ed25519 + ML-DSA-87 | to be made on the LAB (§3), stored only gpg-encrypted on the stick | written down at §3 step 3 | the transition record (with key 1), drift approvals (Ed25519 half, §5) and later transitions (both) | new |
| 15 | **New in Epoch 6:** witness key set | Ed25519 + ML-DSA-87 | to be made on the OptiPlex: ML-DSA-87 by `witness init`, Ed25519 by the first `witness start` (§4) | ML-DSA-87 id printed by init; Ed25519 read from the first head | every Epoch 6 tree head (both required) | new |

**Not inventoried:**
- **The ann-backup drive** is not attached to the LAB, and nothing on the LAB or the stick names a signing key on it. Chris checks it with §2.
- **The OptiPlex itself:** read-only commands for Chris are in §2.
- **Other repos:** no long-lived signing key was found in git config, gpg or the repos. SLATE's truncation anchor and the deobfuscate publishing token are not in `~/src` on the LAB. The full per-repo crypto list is `sgail-registry/CRYPTO-INVENTORY.md`.
- **Keys from IBM Quantum jobs:** none, per the 2026-12-02 search (`docs/crypto/CNSA2.md`, section C).

## 2. Before you start: read-only checks

**On the OptiPlex (Chris):**
```bash
sudo ls -l /var/lib/witness/.witness/                     # signing.key present, no signing.mldsa87.seed yet
sudo -u witness witness version
sudo -u witness witness status
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub         # must be SHA256:w0bew1f…
cat /sys/class/tpm/tpm0/tpm_version_major 2>/dev/null || echo "no TPM"
sudo grep -c . ~ann/.ssh/authorized_keys /root/.ssh/authorized_keys 2>/dev/null
sudo ssh-keygen -lf /root/.ssh/authorized_keys 2>/dev/null  # is key 7 (LEq8FJ2…) there?
```

**On the LAB:**
```bash
witness version
ls /media/christopher/sentinel-backup/operator-key-backup/      # optiplex-operator.key.gpg, .pub
tail -1 /media/christopher/sentinel-backup/witness-mirror/optiplex/heads.jsonl   # the live head
```

**The ann-backup drive, if you have it:** mount it on the LAB read-only and list anything that looks like a key, without opening it:
```bash
find /media/christopher/<ann-backup> \( -name '*.key' -o -name '*.seed' -o -name '*.sec' -o -name '*.gpg' -o -name 'id_*' -o -name '*.pem' \) -printf '%p %s\n'
```
Add any signing key it holds to the table in §1 before going on.

## 3. Generate the new operator keys (LAB, offline, from the OS CSPRNG)

`witness epoch keygen` reads Go's `crypto/rand`, which on Linux is the `getrandom(2)` system call. It refuses to run when `CI`, `GITHUB_ACTIONS` or a similar variable is set. Never run it in CI, and never feed it entropy from an outside service.

```bash
# 1. work in RAM; pull the network cable (or at least stop anything that syncs)
umask 077
D=$(mktemp -d /dev/shm/opkeys.XXXXXX)
env | grep -E '^(CI|GITHUB_ACTIONS|GITLAB_CI|BUILDKITE|JENKINS_URL)=' && echo "STOP: CI variable set"

# 2. generate
witness epoch keygen --out "$D/new"

# 3. write both public values on paper
cat "$D/new/operator.ed25519.pub"; sha256sum "$D/new/operator.mldsa87.pub"
```

Keep `$D` until §5 is done. Do not close the terminal.

**TPM option.** The LAB has a TPM 2.0 (`/dev/tpm0`); the OptiPlex's is checked in §2.
- **Entropy:** the kernel already mixes the TPM's RNG into the pool behind `getrandom(2)` when its hwrng driver is loaded (`cat /sys/class/misc/hw_random/rng_current`). Nothing else is needed. Do not use `tpm2_getrandom` output as the key source; it would bypass the kernel's mixing.
- **Holding the keys:** no TPM here can hold an ML-DSA-87 key, so the TPM cannot be the signer.
- **Sealing at rest, on the OptiPlex:** the TPM can seal the witness's seed files to that machine (`systemd-creds encrypt --with-key=tpm2`, then `LoadCredentialEncrypted=` in the unit). The witness reads its keys from its own directory today, so this needs a small code change first. It is an option, not part of this run.

## 4. Close Epoch 5 and open Epoch 6 (OptiPlex, Chris)

```bash
# 1. stop the Epoch 5 witness: its last head is final
sudo systemctl stop witness
sudo cp /var/lib/witness/.witness/primary/tree-head.json ~/epoch5-final-head.json
sudo chown "$USER" ~/epoch5-final-head.json

# 2. retire the Epoch 5 witness key from the live directory, not from existence
#    (it signed Epochs 3–5; verifiers keep its PUBLIC key forever)
sudo install -d -m 0700 -o root -g root /root/retired-keys/epoch5
sudo mv /var/lib/witness/.witness/signing.key /root/retired-keys/epoch5/signing.key.ec1e1c11

# 3. config: a NEW, EMPTY primary_dir, plus the epoch and profile
#    (docs/ops/witness-epoch6.config.snippet.json)
sudo cp /var/lib/witness/.witness/config.json /root/retired-keys/epoch5/config.json.epoch5
sudoedit /var/lib/witness/.witness/config.json     # "primary_dir": <new empty dir>, "log_epoch": 6, "log_hash_alg": "sha-256" (or "sha-384")

# 4. open Epoch 6: checks the old head against the OLD witness key and makes the
#    NEW ML-DSA-87 witness key from getrandom (it prints its id)
sudo -u witness witness init --prev-head ~/epoch5-final-head.json \
  --prev-pubkey ec1e1c11efeee6e85c07310b899e3eea1877f5f3e059e0735330d865720dfbcc
sudo cp /var/lib/witness/.witness/signing.mldsa87.pub ~/epoch6-witness.mldsa87.pub

# 5. start; the first start makes the NEW Ed25519 witness key (signing.key was moved
#    away in step 2), and the daemon signs Epoch 6 heads with both keys
sudo systemctl start witness
sudo -u witness witness status
#    read the new Ed25519 witness key from the first Epoch 6 head, and write it down:
sudo python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["signer_key"])' <NEW primary_dir>/tree-head.json
#    it must NOT be ec1e1c11…; if it is, stop: the old signing.key is still in use

# 6. the unsigned transition bundle
sudo -u witness witness epoch prepare --prev-head ~/epoch5-final-head.json \
  --prev-pubkey ec1e1c11efeee6e85c07310b899e3eea1877f5f3e059e0735330d865720dfbcc \
  --pubkey <NEW EPOCH 6 WITNESS ED25519, from step 5> \
  --pq-pubkey-file ~/epoch6-witness.mldsa87.pub --out ~/epoch6-transition.json
```

If step 4 says a `signing.mldsa87.seed` already exists, stop: a test run left keys behind. Move them aside with step 2's pattern and run init again.

**Afterwards, move the retired Epoch 5 key off the host.** Copy `/root/retired-keys/epoch5/signing.key.ec1e1c11` onto the stick, gpg-encrypted like the operator key, under `operator-key-backup/retired/`. Then `sudo shred -u` the OptiPlex copy. A retired key is kept only so a future incident can be examined; it never signs again.

## 5. Sign the transition: old key first, new keys take over (LAB)

```bash
# 1. fetch the bundle and the new witness PQ key
scp optiplex:epoch6-transition.json optiplex:epoch6-witness.mldsa87.pub ~/

# 2. check the old head against the LAB's OWN mirror copy, never the OptiPlex's
tail -1 /media/christopher/sentinel-backup/witness-mirror/optiplex/heads.jsonl > ~/epoch5-final-head.lab.json
python3 -c 'import json,sys;a=json.load(open(sys.argv[1]));b=json.load(open(sys.argv[2]));print("MATCH" if (a["size"],a["root"])==(b["size"],b["root"]) else "STOP: MISMATCH")' \
  ~/epoch5-final-head.lab.json <(ssh optiplex cat epoch5-final-head.json)

# 3. decrypt the OLD operator key into RAM ($D from §3)
gpg --decrypt /media/christopher/sentinel-backup/operator-key-backup/optiplex-operator.key.gpg > "$D/old.seed"

# 4. sign: the old operator key, then the new Ed25519 and ML-DSA-87 operator keys
witness epoch sign --key "$D/old.seed" \
  --new-key "$D/new/operator.ed25519.seed" --new-pq-key "$D/new/operator.mldsa87.seed" \
  ~/epoch6-transition.json

# 5. verify, pinning everything from your own notes
witness epoch verify --bundle ~/epoch6-transition.json --prev-head ~/epoch5-final-head.lab.json \
  --operator-pubkey 576e9b6ea4065ffb8f13746581c77998ba6d7fc03c52b758b0e725d0e87ff296 \
  --prev-pubkey ec1e1c11efeee6e85c07310b899e3eea1877f5f3e059e0735330d865720dfbcc \
  --pubkey <NEW EPOCH 6 WITNESS ED25519> --pq-pubkey-file ~/epoch6-witness.mldsa87.pub \
  --new-operator-pubkey "$(cat "$D/new/operator.ed25519.pub")" \
  --new-operator-pq-pubkey-file "$D/new/operator.mldsa87.pub"

# 6. store the new operator keys encrypted on the stick; make the second copy too
B=/media/christopher/sentinel-backup/operator-key-backup/hybrid-epoch6
mkdir -p "$B"
for k in ed25519 mldsa87; do gpg --symmetric --cipher-algo AES256 --s2k-digest-algo SHA512 \
  -o "$B/operator.$k.seed.gpg" "$D/new/operator.$k.seed"; done
cp "$D"/new/*.pub "$B/"

# 7. wipe RAM copies
shred -u "$D/old.seed" "$D"/new/*.seed && rm -rf "$D"

# 8. send the signed bundle back
scp ~/epoch6-transition.json optiplex:
```

**Drift approvals after the switch.** `witness accept` approvals are Ed25519-only. Approvals then come from the **new** operator Ed25519 half, and the old key stops approving. On the OptiPlex:
```bash
sudoedit /var/lib/witness/.witness/trust/operators.txt   # add the new Ed25519 operator key; remove 576e9b6e…f296
```
Past approvals stay valid: each is recorded in the log, signed, when it was made. ML-DSA-87 is not part of `witness accept` yet; that is a known gap (`docs/crypto/CNSA2.md`).

## 6. Re-pin in sgail-stack-usb (PR there; the LAB side)

| Pin | File | Today | After |
|---|---|---|---|
| Witness head key | `ops-log/2026-12-05/witness-mirror-pull` (sgail-stack-usb #5), installed on the LAB as `~/bin/witness-mirror-pull`: `PUBKEY` for the legacy Epoch 5, `V2_EPOCHS` for Epoch 6 on | `PUBKEY = ec1e1c11…` (Epoch 3 on); `V2_EPOCHS = {}` | `V2_EPOCHS[6]` = `alg`, new Ed25519 key, `mldsa87_sha384`; the ML-DSA-87 public key file at `~/.config/witness-mirror/epoch6-witness.mldsa87.pub`. `PUBKEY` stays `ec1e1c11…` for the Epoch 3–5 history (`c506ed62…` for Epochs 1–2) |
| Operator key | stick `operator-key-backup/optiplex-operator.pub` | `576e9b6e…` | add `hybrid-epoch6/operator.{ed25519,mldsa87}.pub`; keep the old file, marked retired |
| OptiPlex SSH host key | LAB `~/.ssh/known_hosts` (`HostKeyAlias 192.168.1.188`), RUNBOOK-D13 §3 table | `SHA256:w0bew1f…` | unchanged, unless you also rotate the host key (below) |

- **The puller (sgail-stack-usb #5).** Python on the LAB has no ML-DSA-87.
  - The puller checks the Ed25519 half of an Epoch 6 head in Python.
  - It then hands the head to this release's `witness verify-consistency --pq-pubkey-file`, giving the head as both old and new with an empty proof. That command checks the format and **both** signatures.
  - An unpinned epoch, or a `~/bin/kiss-witness` older than this release, is an ALERT and is never trusted.
- **The re-pin, right after §4 step 5:**
  1. Follow sgail-stack-usb `ops-log/2026-12-05/README.md`, "At the rotation": install the `.mldsa87.pub` file and compute its `sha384sum`.
  2. Fill `V2_EPOCHS[6]` by PR there, and install it again.
  3. Until the re-pin, the puller ALERTs "epoch 6 is not pinned". That is the intended fail-closed state.
- **Optional, OptiPlex SSH host key rotation.** Do this only if you want it, and on its own day:
  1. On the OptiPlex: `sudo ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key.new -N ''`, then swap the files and `sudo sshd -t && sudo systemctl reload ssh`.
  2. On the LAB: `ssh-keygen -R 192.168.1.188`, connect once, and compare the fingerprint with `ssh-keygen -lf` read on the OptiPlex console.
  3. Update the RUNBOOK-D13 table.
- **Key 7 (`claude@lab-to-optiplex`, root).** If §2 shows it in `/root/.ssh/authorized_keys`, remove that line on the OptiPlex. Then delete `~/.ssh/optiplex_root*` on the LAB.

## 7. Verify after the rotation

**On the LAB:**
```bash
# the transition, again, from the LAB's own copies (§5 step 5)
# Epoch 6 heads verify with BOTH new witness keys and fail with the Ed25519 key alone:
#   (first, on the OptiPlex: sudo -u witness witness export --out /tmp/e6-export.json && sudo cp /tmp/e6-export.json ~ann/ && sudo chown ann ~ann/e6-export.json)
scp optiplex:e6-export.json ~/
witness verify-export ~/e6-export.json --pubkey <NEW ED25519> --pq-pubkey-file ~/epoch6-witness.mldsa87.pub && echo OK
witness verify-export ~/e6-export.json --pubkey <NEW ED25519> && echo "BAD: verified without ML-DSA-87" || echo "OK: refused without ML-DSA-87"
# the old key no longer verifies new heads:
witness verify-export ~/e6-export.json --pubkey ec1e1c11efeee6e85c07310b899e3eea1877f5f3e059e0735330d865720dfbcc && echo BAD || echo "OK: old key refused"
# the mirror keeps running and verifies Epoch 6 (after the V2_EPOCHS re-pin, §6):
systemctl --user start witness-mirror-pull.service; journalctl --user -u witness-mirror-pull -n 5 --no-pager   # "EPOCH 6 begins", "continuity OK"
tail -3 /media/christopher/sentinel-backup/witness-mirror/optiplex/heads-epoch6.jsonl   # Epoch 5 stays frozen in heads.jsonl
```

**On the OptiPlex:**
```bash
sudo -u witness witness status            # epoch 6, sha-256 (or sha-384), heads advancing
sudo ls /var/lib/witness/.witness/        # signing.key is NEW (not ec1e1c11), signing.mldsa87.seed present
```

The Epoch 1–5 history stays verifiable with the retired public keys: `ec1e1c11…` for Epochs 3–5 and `c506ed62…` for Epochs 1–2, against the stick's `heads-epoch*.jsonl` files.

## 8. Rollback

- **Before §5 step 4 (nothing signed by the operator):**
  1. On the OptiPlex: `sudo systemctl stop witness`.
  2. Restore `/root/retired-keys/epoch5/config.json.epoch5` and move `signing.key.ec1e1c11` back to `/var/lib/witness/.witness/signing.key`.
  3. Move the Epoch 6 `signing.mldsa87.*` and the new `signing.key` aside, under `/root/retired-keys/epoch6-abandoned/`.
  4. `sudo systemctl start witness`.
  5. Epoch 5 continues with its old key; its primary directory was never touched.
  6. Epoch 6 is **burned**: the next attempt is Epoch 7 (never reuse a number). Add a line to `EPOCHS.txt`, then change `FirstSHA256Epoch` in a PR. Today the code refuses a transition that skips a number; see the open question in the report.
- **After §5 step 4 (the transition is signed):**
  - Do not reopen Epoch 5.
  - If Epoch 6 must be abandoned, close it and start Epoch 7 from its final head the same way, signed by the new hybrid operator keys.
  - If the new operator keys are lost before they are stored (§5 step 6), the transition cannot be extended. Stop and decide; do not re-sign with the old key.
- **Mirror puller:** revert the sgail-stack-usb PR. The Epoch 5 history on the stick is untouched either way.
