# RUNBOOK: LAB OpenSSH with hybrid post-quantum key exchange (ML-KEM-768 + X25519)

**Who runs it:** Chris, on the LAB. Nothing here was run by an agent: this is preparation only.
**Rules:**
- Packages from Ubuntu's own archive only: no source build, no PPA.
- Keep a second session open the whole time.
- Run `sshd -t` before every restart.

**What it buys:** `mlkem768x25519-sha256` (ML-KEM-768 + X25519) on the LAB → OptiPlex links (the mirror pull and the D13 tunnel). That protects recorded traffic against later decryption ("harvest now, decrypt later"). **It is not CNSA 2.0 compliance.** CNSA 2.0 names ML-KEM-1024, and no OpenSSH release offers an ML-KEM-1024 key exchange.

## 1. Where things stand (checked 2026-12-04)

| | LAB | OptiPlex |
|---|---|---|
| OS | Ubuntu 24.04.5 LTS (noble) | Ubuntu 26.04.1 LTS (resolute) |
| OpenSSH | `1:9.6p1-3ubuntu13.20` (client and server) | 10.2p1 |
| Hybrid PQ key exchange offered | `sntrup761x25519-sha512@openssh.com` (NTRU Prime + X25519; post-quantum, but not ML-KEM) | `mlkem768x25519-sha256` (the default from OpenSSH 10.0) and `sntrup761x25519-sha512` |
| Negotiated LAB → OptiPlex today | `sntrup761x25519-sha512@openssh.com` | |

- **The LAB is the client on both links,** so the LAB's client version decides. The OptiPlex's server already offers ML-KEM; it is waiting for the LAB.
- **Ubuntu 24.04 has no OpenSSH with ML-KEM.** ML-KEM arrived in OpenSSH 9.9. Ubuntu's archive, queried through the Launchpad API on 2026-12-04, publishes these OpenSSH versions:

| Series | Pocket | OpenSSH | Note |
|---|---|---|---|
| noble 24.04 LTS (the LAB) | release, updates, security | 9.6p1 (`-3ubuntu13.20` latest) | no ML-KEM |
| noble 24.04 LTS | **backports** | none | nothing to install |
| questing 25.10 | updates | 10.0p1 | not LTS and past its support window; not an option |
| resolute 26.04 LTS | updates, security | 10.2p1-2ubuntu3.8 | what the OptiPlex runs |

- **So the only distro route is a release upgrade of the LAB to 26.04 LTS** (`do-release-upgrade`). It upgrades every package on the LAB, not just OpenSSH: Python, Node, the services the LAB runs, and the agent tooling. That is a bigger change than "upgrade OpenSSH", and it is Chris's call when.
- **The alternative is to stay on 24.04.** `sntrup761x25519` is already a hybrid post-quantum key exchange, and it is what runs today. That is the "do nothing" option, and it is reasonable until the next maintenance window.

## 2. Before you start

1. **Take a full system snapshot of the LAB.** It is the only real rollback for a release upgrade. Timeshift is **not installed on the LAB** today. It is in Ubuntu's archive. The stick's `timeshift/` directory is from earlier snapshots; check that it has room before using it:
   ```bash
   sudo apt install timeshift
   sudo timeshift --create --comments "before 26.04 upgrade (OpenSSH ML-KEM)"
   ```
2. **Git bundles of the repos with no remote** (the LAB backup routine, `project_lab_backup`), onto the stick.
3. **Record what works now,** to compare afterwards:
   ```bash
   ssh -V
   ssh -Q kex | tr '\n' ' '; echo
   ssh -v optiplex true 2>&1 | grep -E 'kex: algorithm|Remote protocol|OpenSSH'
   sudo sshd -T | grep -iE '^(kexalgorithms|port|passwordauthentication|permitrootlogin)'
   sudo cp -a /etc/ssh /root/etc-ssh.before-upgrade
   systemctl --user list-timers | grep witness-mirror-pull
   ```
4. **Open a second session** and leave it open: a local console (Ctrl+Alt+F3) if you are at the LAB, or a second SSH session if you are not. Do not close it until §5 passes.

## 3. Upgrade (distro only)

```bash
sudo apt update && sudo apt full-upgrade           # fully patched 24.04 first
sudo do-release-upgrade                             # 24.04 → 26.04 LTS; read every prompt
```

- When it asks about `/etc/ssh/sshd_config`, **keep your local version**, then compare it with the package's version (`/etc/ssh/sshd_config.ucf-dist`) afterwards.
- Do not let it remove `openssh-server` or the snaps and repos you rely on without reading the list.
- Reboot when it asks. Your second session will drop at the reboot; that is expected. Log back in at the console first.

## 4. Check the configuration, then restart sshd

```bash
ssh -V                                              # OpenSSH_10.2p1 (or later)
ssh -Q kex | grep -x mlkem768x25519-sha256          # must print the name
sudo sshd -t && echo "sshd config OK"               # ALWAYS before a restart
sudo systemctl restart ssh
```

Optional: make the order explicit. It is already the default in OpenSSH 10. Keep the fallbacks until every machine you connect to is upgraded. Add this to `/etc/ssh/ssh_config.d/50-pq.conf` (client) and `/etc/ssh/sshd_config.d/50-pq.conf` (server):
```
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org
```
Then run `sudo sshd -t` and `sudo systemctl restart ssh` again. Keep the second session open.

## 5. Verify the negotiated key exchange

```bash
# LAB → OptiPlex (the links that matter)
ssh -v optiplex true 2>&1 | grep 'kex: algorithm'         # want: kex: algorithm: mlkem768x25519-sha256
# the LAB's own server, from the LAB
ssh -v localhost true 2>&1 | grep 'kex: algorithm'
# the mirror pull and the D13 tunnel still work
systemctl --user start witness-mirror-pull.service; journalctl --user -u witness-mirror-pull -n 5 --no-pager
tail -1 /media/christopher/sentinel-backup/witness-mirror/optiplex/heads.jsonl     # a fresh ts
systemctl --user status d13-tunnel.service 2>/dev/null | head -3                   # if D13 is running
# host keys did not change
ssh-keygen -F 192.168.1.188 -l | grep ED25519            # SHA256:w0bew1fAJGjlJ+0Ur7eTzUuZvSkYG4ZIpFk/i/KzZ30
```

If `optiplex` still shows `sntrup761x25519`, check the client config (`ssh -G optiplex | grep -i kexalgorithms`): an old `KexAlgorithms` line may be pinning it.

Only now close the second session.

## 6. Rollback

- **sshd will not start, or logins fail, but the system is fine:** from the second session or the console:
  ```bash
  sudo rm -f /etc/ssh/sshd_config.d/50-pq.conf /etc/ssh/ssh_config.d/50-pq.conf
  sudo cp -a /root/etc-ssh.before-upgrade/sshd_config /etc/ssh/sshd_config   # only if you changed it
  sudo sshd -t && sudo systemctl restart ssh
  ```
- **The release upgrade broke something else:** restore the snapshot from §2 at the console with `sudo timeshift --restore`, or from the Timeshift entry in the GRUB menu, then reboot. You are back on 24.04 with OpenSSH 9.6 and `sntrup761x25519`. Nothing on the OptiPlex needs to change.
- **Do not** downgrade `openssh-*` packages by hand on 26.04: the dependencies do not line up across releases.

## 7. What stays open after this

- **ML-KEM-1024:** not in any OpenSSH release. ML-KEM-768 is NIST category 3; CNSA 2.0 wants category 5.
- **The D13 inner HTTP is plain** inside the tunnel. Within the tunnel it is covered by the SSH key exchange above.
- **Go TLS** (Rekor, the mirror backends): Go 1.26 offers X25519MLKEM768 first and P-384 + ML-KEM-1024 third (`docs/crypto/CNSA2.md`, D). That is separate from SSH.
