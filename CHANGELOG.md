# Changelog

All notable changes to Harborlight / kiss-protocol are documented here.

---

## [Unreleased]

### Fixed
- **Release checksum files now verify as documented.** Since v3.1.0, the first release to ship them, each `<binary>.sha256` named `dist/<binary>`, so `sha256sum -c witness_linux_amd64.sha256`, as the release notes say, failed with "No such file or directory" in the download directory. The files now name the binary alone, and the release fails if one names a path or does not verify. The published hashes were always correct; for v3.1.0 to v3.4.0 check with `sed 's#dist/##' witness_linux_amd64.sha256 | sha256sum -c`. The cosign signatures and build provenance were not affected.

### Added
- **Witness log Epoch 4: SHA-256, with a signed transition from Epoch 3 (WP-1, Option B of PR #86).** Code only; no host has been migrated. See `docs/epoch4-migration.md` and `docs/poc/WP1-CONFORMANCE.md`.
  - A log declares its epoch and tree algorithm (`log_epoch`, `log_hash_alg` in the config). From Epoch 4 the tree is RFC 6962 SHA-256, the Proof-of-Control draft's evidence tree. BLAKE3 is accepted only for epochs ≤3. Nothing is defaulted: a missing, unknown or mismatched algorithm is refused, and the witness will not open a log as a different epoch.
  - Epoch 4 heads (format v2) name `epoch`, `alg`, `mac_alg` and `sig_alg`, and their MAC (HMAC-SHA-256) and domain-separated signature cover the epoch and algorithm. **Legacy logs and heads are unchanged, byte for byte**: an Epoch 3 host that installs this release keeps writing the same heads, and the mirror puller and existing verifiers keep working.
  - `witness init --prev-head FILE --prev-pubkey HEX` starts a new epoch whose record 1 names the old epoch's final head; `witness epoch prepare|sign|verify` builds the transition bundle, has the operator key sign it, and checks it. `poc-verify --transition` checks it off-host with the standard library only (`pkg/logepoch`, `pkg/pocverify`).
  - Verifiers cross the boundary: exports, consistency proofs, `prove`, the gate's evidence view and token proofs (`witnessproof`), the enforcer reader and the mirror leaf check follow the head's algorithm. `verify-leaves` and `prove-consistency --leaves` take `--alg` (without it they treat the feed as legacy and say so).
  - `rekor.WitnessHeadDigest` refuses to anchor anything but a SHA-256 head. No public Rekor upload was made.
  - Tests: 12 new adversarial cases (E01–E12: forged and edited records, epoch rollback and skip, BLAKE3 at Epoch 4, a BLAKE3 record after the switch, a downgraded head, truncation and extension at the boundary, a truncated new epoch), see below for the CNSA 2.0 cases; spec vectors and two independent SHA-256 oracles for the tree; a fuzz target for the transition verifier.
- **CNSA 2.0 alignment of the Epoch 4 Witness log (amendment to WP-1).** Code only; not rolled out. See `docs/crypto/CNSA2.md`.
  - Two hash profiles, chosen per log and recorded per epoch: `sha-256` (default) and `sha-384` (CNSA 2.0: RFC 6962 over SHA-384, HMAC-SHA-384 head MAC, 48-byte leaf feed). A verifier rejects any algorithm not recorded for the epoch.
  - Hybrid signatures: every Epoch 4 head and transition record is signed with Ed25519 and ML-DSA-87 (FIPS 204, `filippo.io/mldsa` v1.0.0, the standard library's implementation as a module). Verification requires both. Verifiers pin the ML-DSA-87 key with `--pq-pubkey-file`; the gate with `witness_mldsa87_keys`.
  - Operator key rotation at the boundary: the old operator key signs the transition, and so do the new Ed25519 + ML-DSA-87 operator keys. `witness epoch keygen` makes them on the operator's device and refuses to run in CI. `witness init` makes the witness's ML-DSA-87 key.
  - `docs/crypto/CBOM.json`: a CycloneDX 1.6 cryptographic bill of materials (`go run ./tools/cbom`). Also a release signing plan and a key rotation runbook.
  - Tests: 9 more adversarial cases (E13–E21: a stripped, corrupted or foreign ML-DSA-87 signature, a corrupted Ed25519 signature, no key rotation, a missing or corrupted record signature, a stolen old operator key, a profile swap). Every epoch case runs on both profiles, for 50 cases in all. SHA-384 is checked against an independent RFC 6962 implementation.
  - `witness prove` output is unchanged for legacy logs. Leaf hashes are now variable-length internally (`merkle.Hash`).
- **Stage 2 pilot (new, separate from the Witness log): witnessed, independently verifiable evidence for shadow-mode telemetry.** Synthetic or explicitly authorised non-sensitive data only; no certification or Proof-of-Control Tier 3/4 claim. See `pilot/README.md` and `docs/stage2/`.
  - `pkg/tlog`: RFC 6962 SHA-256 tree with inclusion and consistency proofs, cross-checked against `golang.org/x/mod/sumdb/tlog`.
  - `pkg/checkpoint`: C2SP checkpoints, `cosignature/v1` and a `tlog-witness` client; tested against an unmodified `transparency-dev/witness` omniwitness.
  - `harborlight-log`: plaintext records in a SHA-256 log, signed checkpoints cosigned by witnesses, torn-write quarantine, and a refusal to start over altered or lost evidence.
  - `harborlight-verify`: the standalone verifier (public material and pinned keys only), with results `VERIFIED`, `FAILED` or `UNVERIFIABLE` (a stale or absent witness is never a pass), `--state` rollback detection, and HTML and JSON reports.
  - `harborlight-verify --poc-key HEX --poc-token FILE`: Proof-of-Control evidence tokens checked by the clean-room `pkg/pocverify` and shown in the HTML and JSON reports with the limits of each check. A rejected token is FAILED; an unsupported signature algorithm is UNVERIFIABLE. The tokens are checked on their own, not against the pilot log.
  - `harborlight-cf-adapter`: a Cloudflare Logpush HTTP-destination sink built from the public documentation, plus a synthetic `ai_gateway_events` generator.
  - Signed release binaries for `harborlight-log`, `harborlight-cf-adapter` and `harborlight-verify` (Linux and macOS, amd64 and arm64), with checksums, cosign signatures, SBOMs and build provenance like `witness` and `enforcer`.
  - `harborlight-adversarial`: 29 attack cases, two of them pinned known limits (collusion without Rekor pins; a re-anchored rewrite checked offline).
  - Optional Rekor v1 anchoring, off by default: `harborlight-log anchor-keygen` and `run --rekor-url --anchor-key`; `harborlight-verify --rekor-key --anchor-key [--rekor-url]` checks the latest anchor offline and, online, every anchor Rekor holds for the anchoring key. Catches a rewrite of anchored records even if the log key and every witness collude. Offline checks tested against a real public Rekor entry; nothing has been uploaded to a real Rekor.
  - `pilot/demo.sh`, `pilot/compose.yaml`, `pilot/bench.sh`.
  - New dependency: `golang.org/x/mod`. The Witness log, its formats and the release binaries are unchanged.
- **Merkle consistency proofs** (RFC 6962 §2.1.2, verified per RFC 9162 §2.1.4.2): `witness prove-consistency` (from the local log, or from a copy of the leaf feed with no keys) and `witness verify-consistency`, which checks off-host, with two signed heads, the proof and the signer's public key, that the newer head extends the older one. A rewritten or rolled-back history fails, even if it was re-signed with the witness key. Cross-checked against `transparency-dev/merkle` for every tree size up to 130 (as a test oracle only; not a dependency). Two new fuzz targets. See `docs/mirror-setup.md`. No log or head format change.
- **`pkg/pocverify` and `poc-verify`: a clean-room Proof-of-Control evidence verifier** (Go standard library only), written from the PoC Working Draft v0.1 schema documents at `54a7bc6` without reading upstream's validator or reference implementation.
  - Strict parser (duplicate keys rejected), full RFC 8785 canonicalization, Ed25519, and a leaf-to-root binding check.
  - 16 of the 17 upstream vectors agree with the upstream manifest, each negative rejected for its stated reason. `positive/modify-bound.json` is rejected on purpose: its root does not bind its MODIFY leaf (upstream #170).
  - Upstream's validator accepts the tokens it signs. Not part of the release binaries.

---

## [3.4.0] — 2026-11-24

Highlights: a hash-pinned way to approve known drift (`witness accept`); drift that reports new files and new executables, not just changed ones; a log that survives a power cut and can be checked read-only while the daemon runs; an off-host leaf-hash feed and pinned audits that catch rewritten history; the first `gate` (source only); and release binaries that ship with a signed SBOM and GitHub build provenance. Built with Go 1.26.11, which clears 37 standard-library vulnerabilities the code reached on Go 1.25.

### Upgrading
- **No log, head or encryption format changes.** An existing witness log, genesis and soul open as before, and old `death_*` files are left alone.
- **Several drift improvements take effect only at the next `witness init`,** because drift checks what its genesis recorded: watching `/usr/local/bin` and `/usr/local/sbin`, the `watch_files`/`watch_dirs` config keys, the list of unreadable entries, and process executable identities. Re-initialising starts a new baseline (a new epoch); plan it, don't do it as part of the upgrade.
- **Run `witness init` as the user the daemon runs as.** Initialising as root and then running unprivileged makes the process paths root could read show up as drift on every check.
- **Approvals made before this release by process name only still match any executable with that name.** To pin one to a path, `witness accept revoke` it and approve the process again; the CLI now shows the path before signing.
- **The installers need a complete checkout or release bundle.** Running `install.sh` on its own (piped from the web, or without the files beside it) is refused instead of fetching helpers from `main` or the witness from `@latest`. Pipelock is installed at a pinned release commit (v3.8.0); `@latest` had resolved to the much older v1.5.0. An existing pipelock is never replaced; a version that differs from the pin is reported as a warning.
- **Building from source needs Go 1.26** (the `go` directive moved from 1.22 to 1.26.0; `toolchain go1.26.11`).
- **A log that a power cut already left behind its own head still will not open.** This release stops that from happening again (see Fixed) but does not recover a log already in that state; that needs an owner-approved recovery step.

### Security
- **`verify`, `prove` and `audit` can pin the tree-head signing key, and a scheduled audit requires it.** They can now pin local tree-head signing keys with repeatable `--pubkey HEX` and `--pubkey-file PATH` flags. Pins require a valid signature by an accepted key, rejecting attacker-key substitutions and unsigned heads. Without flags, legacy behavior remains with an explicit signer-not-pinned notice. No log format changes. `--require-pins` makes a missing pin an error before any local state or mirror is read, and the new `packaging/systemd/witness-audit.service` with a five-minute timer always runs `audit --require-pins` against an administrator-provisioned `/etc/witness/trusted-signers.txt`, as the `witness` user with a read-only filesystem; there is no unpinned fallback. The installers do not install them: `docs/mirror-setup.md` shows how, after the key file and the mirror are in place. `docs/mirror-setup.md` no longer recommends an unpinned scheduled audit and now says plainly that `audit` does not authenticate remote heads or detect a coordinated rollback.
- **Process approvals are pinned to the executable, not just the name.** An approval for `pipelock` hid any process named `pipelock`. New-process drift on Linux now records the resolved `/proc/PID/exe` path, and an approval with a path matches only that name and that exact path. New genesis snapshots record each process's name and executable (`process_identities`), so a known name running from a new path is reported as `new_process`. A process whose executable cannot be read stays visible without a path and never matches a path-pinned approval; one that exited between `ps` and the lookup is dropped instead of being reported. Old name-only approvals and genesis snapshots load unchanged and keep their old, broader matching. Path pinning does not hash the binary at that path; file drift covers that.
- **A damaged signing key file is refused instead of silently replaced.** A key file that was not exactly 32 bytes (truncated or empty after a crash or full disk) was treated as missing and overwritten with a new key, which changed the witness's (and the gate's) signing identity and destroyed the old key without a word. Only a missing file is generated now, with exclusive create and fsync; a wrong-length or unreadable one is an error naming the path and is left untouched. `docs/keys.md` has a recovery note.
- **Built with Go 1.26.11 and `golang.org/x/crypto` 0.59.0.** `govulncheck` found 37 standard-library vulnerabilities reachable on Go 1.25, among them GO-2026-6859 (a `net/http` server crash reachable through the gate daemon); on Go 1.26.11 it finds none, and x/crypto 0.59.0 clears four advisories the older version carried (none reached by our code). `x/sys` moves to 0.50.0.
- **Merkle proof checks reject a proof of the wrong length,** and the tree split point no longer overflows for very large tree sizes (gate design item C18).
- **Installers build only from a complete, reviewed bundle,** and pipelock is pinned to an immutable module version (see Upgrading).
- **Supply chain:** every release binary now ships a CycloneDX SBOM (`<binary>.cdx.json`, signed like the binary) and a GitHub build-provenance attestation (`gh attestation verify <binary> --repo bigblue-r4/kiss-protocol`); CI and release actions are pinned to commit hashes, checkouts no longer keep credentials, and write and OIDC permissions are limited to the release job; a weekly `govulncheck` workflow checks dependencies for known vulnerabilities.

### Added
- **Mirror leaf-hash feed and `witness verify-leaves`.** A mirror puller that only checks "signed, and bigger than last time" accepts a re-signed head over a rewritten history, since root on the host holds the signing key. The file mirror now also keeps `leaves.bin`, the 32-byte leaf hash of every record in order (no record content), published before the head it covers. `witness verify-leaves --leaves FILE --size N --root HEX` lets the puller check each signed head against its own held copy of earlier leaves. A feed that disagrees with the log (a re-initialised log, a tampered mirror) is rewritten and recorded as `mirror_leaf_feed_reset`. See `docs/mirror-setup.md`.
- **`witness accept`: approve known drift so it stops being listed on every check.** An approval pins exact values: a path with the hash (or mode) it has now, a removed path, or a process name. The same binary stays approved; a later, different change to that file is reported again. Approvals are signed by a separate operator key (`witness accept keygen`, listed in `~/.witness/trust/operators.txt`); the witness's own signing key is refused outside `--dev`. The CLI leaves a signed request in `<primary>/accept-spool/` and the daemon, the log's only writer, records it on the next drift check as INFO `drift_accepted` (or WARN `drift_accept_rejected` with the reason). At start the approvals are rebuilt from the log and every signature is checked again. `drift_detected` now lists only unapproved changes; `drift_clean` carries `{"approved": N}` when approvals hid something. `revoke ID` withdraws one. Requests can be prepared on the box (`--out`), signed elsewhere (`sign --key`) and submitted back. The event-feed source `operator` is now reserved. See `docs/witness-accept-design.md`.
- **Drift now reports files added to a watched directory (`file_added`).** Drift only re-checked the files genesis recorded, so a new binary dropped into `/usr/bin` (or any watched directory) was never reported. Each drift check now lists the watched directories (one level deep, as at genesis) and reports every file genesis did not record as `file_added` with its SHA-256. A file the witness cannot read is reported too, with `new: "unreadable"`, so a planted root-only binary cannot hide. A directory reached through a symlink to one already scanned (`/bin` → `/usr/bin`) is scanned once. `witness accept` approves a `file_added` by path and hash, like `file_changed`, so a different file at that path is reported again. Genesis now records the directories it scanned (`watched_dirs`) and the entries it could not read (`unreadable`); both are omitted when empty, so an existing genesis keeps its hash. **An existing log needs no re-init:** a genesis without `watched_dirs` is scanned in the built-in directories that hold at least one of its files, so a directory added to the built-in list later (like `/usr/local/bin`) is not scanned against a genesis that never looked at it. Such a genesis kept no list of unreadable entries, so for it only readable new files are reported. On a desktop with 4,271 watched files the scan adds about 3 ms to a check and reports nothing right after genesis.
- **The witness now watches locally installed binaries, and the operator can add paths.** Genesis hashed `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin` and a few `/etc` files, but not `/usr/local/bin`, where the witness itself, `enforcer`, pipelock and split-brain-harness are installed, so replacing any of them was never reported as drift. `/usr/local/bin` and `/usr/local/sbin` are now in the built-in list. New config keys `watch_files` and `watch_dirs` (clean absolute paths; dirs one level deep, like the built-in ones) add site-specific paths, such as a compiler toolchain under `/opt`. `witness init` refuses a relative path and warns about one it cannot read. **Takes effect at the next `witness init`:** drift checks the paths its genesis recorded, so an existing log keeps its list until it is re-initialised. Every watched file is read in full on every drift check, so list the executables and libraries that matter rather than a whole toolchain tree.
- **`witness export` and `witness verify-export`: a copy of the log anyone can check.** `export` writes the signed tree head, every leaf hash, and the decrypted records matching `--since`/`--until`/`--source` (JSON, format `witness-export/1`). It only reads the log, so it is safe while the daemon runs (unlike opening the store, it never moves a crash tail aside). `verify-export FILE --pubkey HEX` needs no machine key and no access to the witness host. It recomputes the root from the leaf hashes, checks the head signature against the pinned key (a pin is required), checks every shown record against its leaf, and with `--prior HEADFILE` checks each head held from an earlier export is a prefix of this log. A record changed after export, a rewritten history, a truncation or a substituted signer all exit 1. Pulling a head off the host after each run, and passing those heads as `--prior` later, gives append-only evidence without a mirror.
- **Named event feeds (`event_feeds` in `config.json`).** Any number of NDJSON feeds, each recorded under its configured `source`, never one claimed in the line: file permissions decide who can write as which source. A line's `kind` names the event (`feed_event` if missing or malformed), and `level` may raise it to `WARN` or `CRITICAL`. Feeds resume across restarts like the farm and SBH feeds. Sources must match `^[a-z0-9][a-z0-9_.-]{0,31}$`, be unique, and not be a name the witness writes itself (`witness`, `sbh`, `farm`, `pipelock`, ...). A bad list stops `witness start`. See `docs/event-feeds.md`.
- **Time the witness was not running is recorded.** At start, the witness records `witness_downtime` with the gap since its last record and whether the stop was recorded. An unrecorded stop (crash, `kill -9`, power loss) is **CRITICAL** however short; a recorded stop longer than `downtime_alert_minutes` (default 10) is WARN; the first start after `witness init` is INFO.
- **Mirror problems are recorded, not just printed.** No `mirror_url` is **CRITICAL** `mirror_not_configured` at every start (WARN in `--dev`), a mirror that won't open is `mirror_misconfigured`, and pushes record the first failure (WARN `mirror_push_failed`), the point the mirror counts as unreachable (CRITICAL `mirror_unreachable`, after `mirror_escalate_after` failures, default 3) and the recovery (INFO `mirror_push_recovered`), without repeating every failure in between.
- **A software signer for installs without a YubiKey (`"signer": "software"` in `config.json`):** an on-disk ed25519 key at `~/.witness/signing.key` for installs without a YubiKey, with production checks on (unlike `--dev`) and an honest "pilot grade" notice. The installers set it up; when they see a YubiKey they say hardware signing needs the PIV build, which isn't in this release.
- The enforcer handles the new CRITICAL level (printed; alerting and agent containment will hook in there).
- **Import boundaries are now checked.** `tests/importboundary_test.go` runs `go list -deps` and fails if `cmd/witness` links the enforcer or the gate, or the gate links the enforcer. `docs/enforcer-arch.md` said Go module boundaries enforced the first of these; nothing did.
- `store.Last()`; `docs/hardening-test.md`, the root-only checks for the hardened install; `internal/keymaterial`, a file-based secret key provider for a future log-encryption key (not used by any command yet; see `docs/secret-key-provider.md`).

#### Gate
- **`gate` ships as source only in this release.** The release binaries are still `witness` and `enforcer`; build `gate` from source as `docs/gate-ops.md` shows (`cmd/gate` reports version `0.1.0-dev`). It uses a software signing key; a PIV-held gate key is deferred. The entries below describe it.
- **Design for `gate`, a provenance gate and circuit breaker.** A third binary beside `witness` and `enforcer` that issues signed tokens for high-consequence actions (withdrawals, key use, production deploys) only on an operator signature or a signed policy envelope, healthy pinned witness evidence and available budget, and freezes scopes automatically until a quorum of operators resets them. The witness is unchanged: it still records and does not prevent. `docs/gate-arch.md` records the design and the 15 places the original brief did not match the code (among them: the tree-head signature covers only size and root, so head age has to be measured on the gate's own clock); `THREAT_MODEL.md` gains the gate's rows, including what it does not prevent.
- **The `gate` binary (`cmd/gate`, `internal/gate/daemon`).** The gate now runs. `gate start` serves decisions on a unix socket that only listed users may call (checked by the kernel's peer credentials, not by anything the caller says), writes every decision, request, issued token, trip, reset and policy load to its own feed for the witness to record, and signs tokens and a fresh breaker epoch. For classes with commit-wait, a token is signed only after a signed witness head is shown to include the gate's record of the request, and the token carries the proof; the enforcement-point library checks it with the pinned witness key. In tests on a real witness log that took 237 ms per decision. If the feed cannot be written, nothing is issued. After a restart the breaker is rebuilt before any decision: a trip counts from the witness log or the gate's own feed, a reset only from the witness log, and a reset that was signed but never recorded is undone. Operators use the same binary to make their keys, sign the policy, approve a single request (it shows exactly what is being approved), and sign and submit resets. `examples/gate-config.json` shows the configuration. `packaging/systemd/gate.service` is the hardened unit and `docs/gate-ops.md` the operations guide; `internal/gate/sim` runs 18 end-to-end acceptance cases against the real daemon socket and a real witness store.
- **Gate policy, decision logic and circuit breaker (`internal/gate/policy`, `core`, `breaker`).** The policy is TOML signed by an operator (the soul's signature envelope and `operators.txt` format, but over a domain-separated message, so a soul signature cannot pass as a policy signature); an unsigned, tampered or invalid policy, or a misspelt key in it, leaves the gate in deny-all. Each decision checks, in order: that the gate is synced, that no breaker scope covering the request is open, the root (enough distinct operator approvals, or a request inside the class's signed envelope), witness evidence health, and tightening signals (drift on this host, SBH and pipelock verdicts, a first-seen caller → target edge), then reserves every budget that applies (class, principal, destination, asset, and a global value-per-window across all assets) in one step: either all of them or none. Advisory signals can deny or demand approvals, never allow. Withdrawal classes need **two** operator approvals in the example policy, and two is the default for any class that does not say otherwise. The gate admits each request once, so one set of approvals cannot be turned into several tokens. Breaker scopes open on weighted ticks or at once (a broken chain trips Global) and close only on a reset signed by a quorum of operators; after a restart, a trip counts from either the verified log or the gate's local records, a reset only from the verified log with its signatures re-checked. Decision logic takes 9 µs at the median and 30 µs at p99. `examples/gate-policy.toml` is the documented example; `docs/gate-arch.md` records five more corrections to the brief (C19–C23).
- **Gate evidence view (`internal/gate/evidence`): the gate's read-only, verified copy of the witness log.** The first poll verifies the whole log, and every later poll verifies only what was appended: the head must be signed by a pinned witness key, and the root over everything verified so far plus the new records must equal it, so each head must extend the last. A log rewritten (even re-signed with the real witness key), truncated, with its head rolled back, signed by another key or unsigned is refused as `CHAIN_UNVERIFIED`, and the refusal sticks. Heads kept from earlier runs are re-checked as prefixes after a restart, and a periodic full re-read through `ExportDir`/`VerifyExport` catches an old record edited behind an untouched head. Head age is measured on the gate's own clock and is refreshed only by a larger head, because the head's timestamp is not signed. Lifecycle, drift, SBH, pipelock-block and feed records are classified for the gate's later rules (a pipelock `warn` is not a block). A poll for one new record on a 50,000-record log takes 0.46 ms; the first full verify takes 455 ms.
- **Gate wire formats and the enforcement-point library (`internal/gate/proto`, `pkg/gateenforce`).** The signed formats (action request and its `action_hash`, operator approval, token, epoch, reset with partial signatures) and the check a protected service runs before acting. A token is refused if it is not signed by a pinned gate key, has expired, is for a different request (any change to amount, destination, asset or nonce changes the hash), was already used, comes from an epoch older than the newest signed one, falls in a frozen scope, or (high tier) arrives with no epoch fresher than 10 s. Each refusal can be written as one NDJSON line for a witness event feed. `pkg/gateenforce/witnessproof` checks commit-wait evidence: the gate's own `gate_request` record, an inclusion proof, and a tree head signed by a pinned witness key. Every format has exactly one accepted encoding (non-canonical input is refused), every signature is domain-separated, and a request can carry approvals from several operators so the policy can require more than one. `pkg/gateenforce` and the formats use the standard library only, which the import-boundary test now checks. Fuzz targets for every decoder and the proof check run in CI.
- **New read-only store helpers, for the gate:** `store.ReadSince(dir, key, off, have)` returns the stored head and the records it covers after a byte offset, opening the log read-only and never writing, renaming, truncating or creating anything (tested, including on a read-only directory and beside a live writer); `store.LeafHash`; `store.VerifyHeadSignature`; and the errors `ErrHeadBehind` and `ErrLogShort`. The daemon's own read and write paths are unchanged.

### Changed
- **Death records hash only appended log bytes after a guarded full anchor.** Format `witness-death/2` links the previous JSON by its exact-byte SHA-256, checks the previous region's last 1 MiB, and chains the new segment hash and captured length. Shrink/tail-change flags and explicit full-hash fallback reasons preserve anomalies; interrupted hashes remain incomplete and publication remains atomic. `witness verify-death [--log FILE] <primary-dir>` checks /1 and /2 records offline using read-only file APIs. The tail check does not verify older prefix bytes; trusted signed Merkle heads remain the whole-prefix evidence. See `docs/death-records.md`.
- **The hardened unit grants one capability, `CAP_DAC_READ_SEARCH`** (read any file, write none), so the unprivileged witness can still fingerprint root-only files such as `/etc/shadow` and `/etc/sudoers`. Without it they read as removed on every drift check. The witness clears the inherited (ambient) copy at start, so nothing it launches (Pipelock, `ps`, its watchdog) inherits it; if that fails it records WARN `ambient_caps_not_cleared`.
- **Release binaries are built static (`CGO_ENABLED=0`) on every platform**, as the cross-compiled ones already were. Required for the process-wide capability clear.
- **Drift hashes each file once per check, streamed.** On merged-`/usr` systems `/bin` and `/sbin` point into `/usr`, so most files were hashed two or more times per check, each read whole into memory. Measured on an Ubuntu box with 3,998 watched paths: 1.98 s and 1,300 MB allocated per check before, 0.58 s and 58 MB after. Every file is still re-read on every check, and results are unchanged.
- CI runs each fuzz target as its own job, so one failing target no longer hides the others.

### Fixed
- **A power cut could leave the log behind its own head, so the witness never started again.** A record and then its tree head were written with no fsync between them; after a hard power-off the filesystem could keep the new head but not the record, and the next start failed with `tree head root mismatch: log tampered`. Seen on the test box on 2026-11-19. The log is now synced before the head that covers it is written; if the sync fails the head is not updated.
- **`witness status` could report tampering on a healthy log, or cut a record from it.** It opened the log the way the daemon does, so on a busy log it read the log and head at different moments. It now uses the same read-only open as `verify` (below) and reports records written after the head instead of flagging them.
- **`witness verify`, `prove` and `audit` could cut a record out of the live log.** They opened the log the way the daemon does at start: read the log, then the head, and treat one record the head did not cover as a crash tail, moving it to `witness.log.crash-tail-<time>` and truncating `witness.log`. Run while the daemon was appending, a record written between those two reads made a healthy log fail with **`INTEGRITY FAILURE: tree head root mismatch: log tampered`** (seen on the test box, whose 1 GB log takes seconds to read), and a head written between them made the newest record look uncommitted, so it was cut out of the live log; the daemon's next record then followed a gap and every later check failed. These commands now open the log read-only: they read the signed head first, then the log, and verify the records that head covers. They never move, truncate or create files. Anything after the covered records (records written since, or an interrupted write) is reported by `verify` as not checked and left for the daemon, which still moves a true crash tail aside when it starts. A truncated log, a missing head, a forged or unpinned signer and a changed record still fail. **Affected:** the false failure, every release; the cut record, 3.3.3. **Action:** upgrade; until then run `verify` only while the daemon is stopped, or use `export` + `verify-export`, which already only read.
- **`witness init` failed at its last step on a hardened install.** It rewrote `config.json` every time, which failed with `save config: permission denied` where the file is root-owned and read-only (after genesis and the first entry were already written), and baked environment overrides into the file. It now writes `config.json` only when none exists.
- **Pipelock's final receipt could be lost at shutdown.** The evidence tailer could stop before the last scan, the one that catches a file pipelock writes just before it exits, had started following it. `Stop` now waits for that scan to finish.
- **Gate status no longer reports `synced` a moment before decisions stop returning `GATE_NOT_SYNCED`.** Each poll marks the verified evidence view synced and only then lets the decision core read it, so for that short gap `gate status` showed `synced: true` and no `deny_all` while a decision was still denied `GATE_NOT_SYNCED`. `synced` now also requires the core to have read the evidence, so it matches what a decision would do. This also fixes an intermittent macOS CI failure in `TestEachIssuingWriteGuards`.
- **Death evidence no longer copies the entire log and genesis at each stop.** Daemon and watchdog now publish small atomic `death_<time>_<unique>.json` records containing the stored signed tree head, captured log byte length, streaming SHA-256 digests, trigger and machine ID. A hash that exceeds the deadline is explicitly `incomplete`, never a partial digest. Existing `death_*` files are unchanged; operators may archive those old copies. See `docs/death-records.md` for forensic meaning and limitations.
- **Pipelock's startup banner no longer floods the log with warnings.** Every line pipelock wrote to stderr was recorded as WARN `pipelock_stderr`, so each start added about 14 warnings ("Mode: audit", "Listen: …") and buried the lines that matter. On the test box a real `Receipts: ERROR - chain could not be resumed … Receipt emission is DISABLED` sat among them as one more WARN. Lines are now graded: ERROR for lines that say ERROR/error/fatal/panic, WARN for `WARNING:` lines and anything not recognised, INFO for the known banner (`Pipelock vX starting`, `Pipelock stopped.`, `  Key: value` fields). Deeply indented continuation lines take the level of the line they continue. The event name is unchanged.
- **The first lines of a feed file created while the witness is running are no longer skipped.** A tailer with no saved position opened its file "fresh" at the end, which is right for history that predates the witness but wrong for a file that did not exist at start: split-brain-harness creates its decision log with its first verdict, and that verdict was never recorded (the record showed `tail_fresh` with `from` equal to `file_size`). A file that appears while the witness is watching now opens in mode `created` from byte 0 (`tail_created` in the log).
- **A clean stop is no longer reported as a crash.** On `systemctl stop`/`restart` the witness wrote its `DEATH signal_received` entry and then stopped pipelock, whose shutdown events (stopping, session close, receipts) were flushed into the log after it. The next start saw a non-DEATH last entry and recorded a **CRITICAL** `witness_downtime` (`clean_stop: false`, gap 0 s) for every ordinary restart. The stop entry is now written after every feed has stopped, so it is the last entry.
- **Drift no longer reports Linux kernel threads as new processes.** Kernel threads (children of `kthreadd`, PID 2) rename themselves after the work queue they serve (`kworker/0:1-events` → `kworker/0:1-mm_percpu_wq`), so the name-based process check reported 20–25 "new processes" every 30 seconds on an idle machine and buried real ones. Genesis and drift now share one process list (`genesis.ProcNames`) that skips kernel threads on Linux. Existing genesis snapshots need no change: their recorded kernel-thread names simply stop being compared.
- **The installers never produced a working service.** `install.sh` took the genesis snapshot as root *before* creating the `witness` user, so the hardened service (`HOME=/var/lib/witness`) found no config or genesis and exited; neither installer signed the soul, and production mode exits without a signed soul; the USB installer wrote its own unit that ran the witness **as root** with no hardening. Both installers now share `packaging/witness-service.sh`: create the `witness` user (or stop: never fall back to root), copy any existing witness into `/var/lib/witness` (the original is left in place), install the soul, write a config with `signer: software`, take genesis **only if none exists** (re-running `witness init` replaces the baseline), sign the soul, hand everything to `witness`, and install the hardened unit — or refuse; there is no weaker fallback. Tested without root in CI (`packaging/witness-service_test.sh`, root-only steps stubbed); the root checks are in `docs/hardening-test.md`.
- **`--sgail` removed from both installers.** It called `witness enable-sync`, removed in v2.1.

### Documentation
- `docs/pd`: each `witness-pd` feature is marked as working, or as defined but not reachable from any command (dashboard and HTTP API removed, roles not enforced, destroy and access logging and export verification without a command).
- `THREAT_MODEL.md` and `docs/threat-model.md` show the keyless `cosign verify-blob` command and the `gh attestation verify` check.

---

## [3.3.3] — 2026-10-06

### Security
- **`witness audit` could pass a rewritten history.** When the transparency mirror was behind the local log, audit compared only sizes and reported "eventual consistency lag". Someone holding the machine's keys could change a past record, re-sign the head, append one more record, and audit would exit 0. Audit now checks that the local log, cut to the mirror's size, still has exactly the root the mirror holds, and fails (exit 1) if not. **Affected:** every release with a mirror before 3.3.3. **Action:** upgrade, then run `witness audit` once against your mirror; a failure on a log you haven't changed means its history before the mirror's head was altered. Found by the Proof-of-Control C07 self-assessment (attack class described in C7.3.5).
- **An interrupted write could leave the log permanently unopenable.** A record's length and body were written separately, and a kill or power loss between them (or between a record and its signed head) left a partial or uncommitted record at the end. Later records then sat behind it unreadable, and the daemon refused to start with a root mismatch, so a crash looked like tampering and stopped all recording. Each record is now one write, and on open a true crash tail (a partial record and/or exactly one record the head doesn't yet cover) is moved to `witness.log.crash-tail-<time>` beside the log, never deleted and never signed. The daemon records **WARN `log_crash_tail_recovered`**, and `witness verify` prints a note. Anything else beyond the head still fails as tampering, and a refused log is never modified. **Affected:** all earlier releases. **Action:** upgrade. A log already stuck this way opens again on 3.3.3, with the stuck bytes kept in the quarantine file.

### Added
- `store.Recovered()` and `store.RootAt(size)`.

---

## [3.3.2] — 2026-10-05

### Security
- **A tree head re-signed with someone else's key passed verification.** The head's ed25519 signature was checked against the `signer_key` written in the head file itself, so anyone holding the machine key (for the MAC) could rewrite the log, sign the head with a key of their own and pass `store.Open`. When the store is opened with a signer (the daemon), the head must now be signed by that signer or by a key in the trust allowlist (`store.OpenTrusting`); otherwise it is rejected with `ErrUnexpectedSigner`. The allowlist keeps key rotation working: the old key is already listed, and the daemon's first entry re-signs the head with the new one.
- **Stripping the signature is recorded.** An unsigned head still opens (logs from before signing was configured must), but the daemon now records **WARN** `tree_head_unsigned` and signs the next head. Seen once when signing is first turned on; any other time, someone removed the signature.
- Unchanged limit: commands that open the log without a signer (`witness verify`, `audit`, `prove`) have no key to pin to. Someone with full control of the machine can still use its own signer; the transparency mirror (`witness audit`) catches that.

---

## [3.3.1] — 2026-10-02

### Security
- **A truncated log verified cleanly if the signed head file was deleted too.** `verifyTreeHead` treated a missing `tree-head.json` as a fresh store, so cutting the end off `witness.log` and removing the head passed both `store.Open` and `witness verify`. A log with entries and no head is now reported as tampering (`ErrMissingTreeHead`); an empty store still opens. No log in this format has ever existed without a head (heads arrived with the Merkle log itself, 2026-05-24), so there is nothing to migrate. Remaining limit, unchanged: the head is signed on the same machine, so someone with full control of it can rewrite and re-sign — the transparency mirror (`witness audit`) catches that.

### Fixed
- **The silent-source alarm flagged event-driven sources.** A door reader or the records office reports only when something happens, so after the threshold it was wrongly flagged as silent. A farm source is now watched only once it sends a `heartbeat` or a `reading` (the kinds that arrive on a schedule); any report from a watched source counts as a sign of life.

### Added
- **Poultry house demo** (`examples/poultry-demo`): a self-contained 30-second run of the witness against a simulated poultry operation — normal logging, a witness outage and catch-up, a house controller going quiet, and three tampering attempts that verification catches. It also prints its limits. Its fourth tampering attempt (cut the log and delete the signed head) is caught since the fix above.
- `farm.Bridge.SetCheckEvery` to change how often silence is checked.

---

## [3.3.0] — 2026-10-02

### Fixed
- **Events written while the witness was down were never recorded.** The NDJSON tailer seeked to the end of an existing file on every start, so a witness restart silently dropped everything a feed logged in the meantime — a gap in the record nobody could see. Tailers now save their read position under `<primary>/tail-state/` and resume from it (Pipelock audit log, and all three split-brain-harness logs). The position advances only past entries the store accepted, so a crash re-reads rather than skips: delivery is at-least-once, and a repeated entry is visible where a missing one would not be.
- **Each (re)open is now recorded:** `tail_fresh`, `tail_resumed` (with `catch_up_bytes`), `tail_rotated`, and **WARN** `tail_restarted` when a feed's file was replaced or truncated while the witness was down — whatever was unread in the old file is gone, and the record now says so.
- **Half-written lines were dropped.** A line the tailer caught mid-write was discarded and its remainder failed to parse; the tailer now rewinds and reads it once it is complete.
- **Lines at the start of a rotated file were skipped.** After rotation the tailer reopened the new file at its end; it now reads it from the start. Rotation is also detected by file identity, not only by the file shrinking.

### Added
- **Farm automation feed and a "silent house" alarm** (`internal/farm`, docs/farm-events.md). Point `farm_events_path` (or `FARM_EVENTS_PATH`) at an NDJSON feed of readings, alarms, setting changes, door access and health records, and each event is recorded in the Merkle log as source `farm`: alarms as WARN `farm_alarm:<alarm>`, setting changes with who made them, unknown kinds still recorded as `farm_event`. Every source that has reported is watched: quiet longer than `farm_silence_minutes` (default 10) gives one WARN `farm_source_silent`, and `farm_source_resumed` when it reports again. Silence is measured from each event's own timestamp, so events caught up after a restart cannot mask an outage. The feed resumes across witness restarts like the others. It detects and records; it does not control anything.
- **Every split-brain-harness verdict is now witnessed, not only forge runs.** The SBH bridge tailed only `SBH_AUDIT_PATH`, the forge (tool-generation) log, so the harness's actual decisions never reached the Merkle log. Two more SBH logs are now tailed into it as source `sbh`:
  - `SBH_DECISION_LOG` (split-brain-harness ≥ 1.6.0): one line per request `sbh serve` analysed. Event `sbh_decision:stop_and_ask` or `sbh_decision:pass`; WARN when the gate stopped, the risk was high, or the turn escalated.
  - `SBH_SESSION_LOG`: multi-turn slow-boil escalations, as WARN `sbh_escalation`.
  Configure with `sbh_decision_log_path` / `sbh_session_log_path` in config.json or the SBH env vars. No SBH log carries raw input, so neither does the witness record.

### Tests
- The SBH bridge had no tests. Fixtures for all three logs are now generated by split-brain-harness's own serializers (`tests/witness_fixture.rs` there) and driven through the real tailer and store: classification, payload integrity and post-ingestion `VerifyIntegrity`. Readiness is probed rather than slept on, since the tailer seeks to the end of an existing file.

---

## [3.2.4] — 2026-10-02

### Fixed
- **Live Pipelock decision verdicts not elevated** (#14, #15): a live Pipelock v3.1.0 proxy dual-emits every decision, and the v2 `evidence_receipt` (`event_kind: proxy_decision`, `record_type: evidence_receipt_v2`) carries its verdict at `detail.payload.verdict`, which the bridge did not read. A blocked live decision now raises the witness entry to WARN. Verdict precedence: `detail.action_record.verdict` → `detail.payload.verdict` → `detail.verdict` → `verdict`. `session_control` lifecycle classification is confirmed correct against live v3.1.0 output. Thanks to @luckyPipewrench for the signed capture.
- **Installer could source the wrong `_core.sh`** (#18): both installer entry points ran an unchecked `cd "$(dirname "$0")"` before `source ./_core.sh`. If the `cd` failed, the installer kept running in the current directory and sourced whatever `_core.sh` was there. Finder starts the `.command` launcher in the user's home directory, exactly where a stray file would be. Both now resolve the script directory once, fail loudly if it or `_core.sh` cannot be found, and source by absolute path. Checksum verification (`VERIFY.txt`, payload only) is unaffected.

### Tests
- Real signed Pipelock v3.1.0 flight-recorder capture (17 receipts: session lifecycle and proxy decisions) committed as a fixture, with a classification test over every row (#15).
- HIFAS fraud verdicts driven through the real tailer: entries classify as `hifas_verdict` with payloads intact, and the HIFAS BLAKE3 hash chain is shown to survive ingestion from genesis (#17).

### Docs
- README release/Go badges and a table of contents (#16); v3.2.3 changelog date corrected to its publish date.

---

## [3.2.3] — 2026-07-12

Fixes from @luckyPipewrench's live interoperability test (kiss-protocol v3.2.1 ↔ Pipelock v3.0.0) on issue #10.

### Fixed
- **Flight-recorder receipt classification**: `classifyReceipt` checked the generic top-level `type` before `event_kind`, so a real `type: action_receipt, event_kind: write` receipt was logged as `pipelock_receipt:action_receipt` — losing the read/write distinction. Classification now follows the Pipelock v3 recorder envelope (verified against the v3.0.0 source), most specific first: `detail.action_record.session_control.kind` for lifecycle receipts (forward-compat — not emitted by the v3.0.0 tag), then the canonical top-level `event_kind` (action verb on `action_receipt` rows, `proxy_decision` on `decision` rows, `checkpoint` on checkpoints), then legacy `detail.action_record.action_type`, then `type`. A blocking/warning verdict now elevates an INFO row to WARN, read from `detail.action_record.verdict` (action receipts) or `detail.verdict` (decision rows).
- **Clean-shutdown records lost**: the bridge stopped its log/evidence tailers *before* stopping Pipelock, so Pipelock's final `transcript_root` and shutdown checkpoint were never read into the witness log. `Bridge.Stop` now stops Pipelock first, and the tailers drain to EOF (with a bounded deadline) before exiting; the forwarder flushes any buffered events on the way out.
- **Genesis flagged tampered when agents present at init**: `AgentsAtGenesis` was assigned *after* the snapshot hash was computed, but the hash covers that field — so a genesis taken with agents present recomputed a different hash on `witness start` and was rejected as tampered. `genesis.Take` now takes the agent list and folds it in before hashing.
- **No evidence emitted without a signing key**: Pipelock's `flight_recorder` is inert without `signing_key_path` and writes nothing, so the evidence leg silently produced no receipts. Witness now provisions a Pipelock-format Ed25519 signing key by default (under `<primary>/pipelock-keys/`, generated natively — see `EnsureSigningKey` — and overridable via `PIPELOCK_SIGNING_KEY`), so evidence is always emitted and signed. Corrected the earlier "unsigned evidence is still hash-chained and ingested" wording.

### Tests
- Added a schema-faithful Pipelock v3.0.0 evidence fixture (`testdata/pipelock_v3_evidence.jsonl`, matching the real `recorder.Entry` / receipt / decision / checkpoint shapes) and drove it through `classifyReceipt`, replacing the earlier hand-authored `decision` envelopes flagged in the live test.
- Added an end-to-end clean-shutdown ingestion test: the final checkpoint written just before stop must reach the witness log via the real `EvidenceTailer → forward → store` path (regression guard for the shutdown-drain fix).
- Added drain-on-stop and final-scan tests for both tailers, genesis round-trip-with-agents, and signing-key format/idempotency/default-provisioning tests.

> **Open item for @luckyPipewrench**: the v3.0.0 *tag* source has no `session_control` field (the lifecycle `kind` path is kept as forward-compat per your guidance but is currently a no-op), and decision-row verdicts live at `detail.verdict` rather than under `action_record`. Confirmation of the canonical field mapping against a live v3 emitter would let us lock these down.

---

## [3.2.2] — 2026-07-10

### Changed
- CI workflow (`ci.yml`) modernized to Node 24-native action majors (`actions/checkout` v5, `actions/setup-go` v6), dropping the `FORCE_JAVASCRIPT_ACTIONS_TO_NODE24` workaround and clearing the Node 20 deprecation warning. The release workflow also bumps checkout/setup-go to v5/v6 but intentionally keeps `sigstore/cosign-installer` v3 and `softprops/action-gh-release` v2 — their next majors are breaking (cosign v3 changed `sign-blob` to a bundle format), so they retain the force-node24 shim. No functional change to the `witness` / `enforcer` binaries.

---

## [3.2.1] — 2026-07-10

### Added
- **Flight-recorder receipts folded into the witness log (issue #10 follow-up)**: the Pipelock bridge now tails the `flight_recorder` evidence directory and forwards every signed, hash-chained decision receipt into the witness Merkle log as `pipelock_receipt` events, alongside the raw NDJSON audit stream. New `pipelock.EvidenceTailer` discovers rotating `evidence-*.jsonl` files (following pre-existing files from the end, new files from the start). Receipt signing is configured via `PIPELOCK_SIGNING_KEY` / `Config.SigningKeyPath`. (Correction, superseded in Unreleased: a signing key is in fact **required** — Pipelock's recorder is inert without one and writes no evidence at all — so the "without a key the evidence is still hash-chained and ingested" note here is inaccurate; witness now provisions a key by default.)

### Fixed
- **Pipelock config schema (issue #10)**: the generated Pipelock config used invented top-level keys (`proxy`, `audit`, `policy`, `response_scan`, `behavioral`, `mcp`) that Pipelock rejects at startup with unknown-field errors, so the process exited immediately and the network audit leg silently no-op'd. Rewrote the template against the Pipelock v3 schema (`mode: audit`, `fetch_proxy`/`forward_proxy`, `logging`, `mcp_input_scanning`/`mcp_tool_scanning`, `behavioral_baseline`, `flight_recorder`) and added a regression test that runs `pipelock check` against the generated config when the binary is present. Thanks to @luckyPipewrench (Pipelock author) for the report and corrected config.
- **Silent Pipelock startup failure**: `Runner.Start` now health-checks the proxy port before reporting success, and captures the subprocess's stderr into the witness log (as `pipelock_stderr` events) so a config rejection or crash is recorded instead of masked by a false "proxy running" message.

---

## [3.2.0] — 2026-06-30

### Added
- `docs/prior-art.md` — curated architectural prior art for Sentinel/Witness/Bigblue: agent-governance-toolkit (policy gate), OpenFang (Merkle chain diff target), AgentSeal (MCP audit adapter), LlamaFirewall (SBIR citation baseline)

---

## [3.1.0] — 2026-06-28

### Added
- SBH forge audit integration — split-brain-harness forge events are now recorded as signed Merkle leaves in the witness log

### Fixed
- `store.Append`: sanitize invalid UTF-8 bytes before hashing to prevent Merkle hash drift between platforms

---

## [3.0.0] — 2026-06-14

### Changed (breaking)
- **Hard process boundary**: `witness` (kiss-core) and `enforcer` (kiss-enforcer) are now two separate binaries
  - `witness` — incorruptible local observer; writes the Merkle log, drift detection, soul verification, mirror push; **no network listeners**
  - `enforcer` — distributed enforcement layer; reads the core log read-only, cannot write to it; gossip mesh, cross-node death alerts, loyalty policy evaluation
  - A compromised enforcer cannot falsify the core witness record

### Why
- Conflating observation and enforcement in a single process creates a single point of compromise: an attacker who controls the enforcer could silence the witness
- The new architecture enforces this invariant at the OS process boundary

---

## [2.0.0] — 2026-05-24

### Added
- **Phase 1**: Merkle log replaces 3-tier backup — every append is a signed leaf; the tree head is published and verifiable
- **Phase 2**: Hardware signer + soul signing — machine-derived AES-256 key; soul file is BLAKE3-signed on every load
- **Phase 3**: systemd/launchd hardening — dedicated `witness` OS user; seccomp profile; `ProtectSystem=strict`
- **Phase 4**: Stdlib gossip mesh — UDP/9273 signed heartbeats, liveness tracking; SGAIL sync deprecated
- **Phase 5**: Transparency mirror + `witness audit` command — append-only JSONL push to configurable mirror endpoint; `audit` subcommand verifies the full Merkle chain
- **Phase 6**: Surface reduction — Pipelock bridge replaces direct HTTP listener; dashboard HTML generation removed from witness process
- **Phase 7**: Credibility and supply chain — `witness verify` checks cosign-signed release artifacts; supply chain attestation embedded in binary

### Changed (breaking)
- Soul file format v2 — includes BLAKE3 signature field; v1 souls rejected at load
- Config schema updated for gossip, mirror, and seccomp settings

---

## [1.0.0] — 2026-05-12

### Added
- `witness` binary — tamper-evident machine-state witness daemon
- Append-only encrypted log (`~/.witness/primary/witness.log`) with signed Merkle tree head (`tree-head.json`)
- Soul verification — identity hash derived from machine state, recomputed on every startup; mismatch triggers DEATH event
- Drift detection — filesystem and process state snapshotted before AI agent install; anomalies logged as signed events
- Network traffic logging — all requests routed through Pipelock auditing proxy; each request is a signed Merkle leaf
- `witness-pd` — Police Department Edition with chain-of-custody event types and court-ready log export
- Dashboard HTML generation (removed in v2.0.0)
- CI workflow
