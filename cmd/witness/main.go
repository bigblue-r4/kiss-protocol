// witness — kiss-core: incorruptible local machine-state observer.
//
// The core witness handles only local concerns: soul verification, genesis
// snapshot, encrypted Merkle logging, drift detection, and transparency mirror
// push. It never initiates peer-to-peer connections, runs no UDP listeners,
// and has no remote sync client. Those functions belong to cmd/enforcer.
//
// Commands:
//
//	witness init              Take genesis snapshot and initialize the witness log.
//	witness start             Start the witness daemon (blocks until signaled).
//	witness status            Print current status.
//	witness verify            Walk the Merkle log and verify integrity.
//	witness prove <index>     Emit an inclusion proof for the leaf at index.
//	witness migrate           Import a v1 log into the v2 Merkle log (one-shot).
//	witness soul sign         Sign the soul file with the configured signer.
//	witness soul verify       Verify soul file signature against allowlist.
//	witness audit             Compare local Merkle log to transparency mirror.
//	witness watchdog <args>   Internal watchdog subprocess — do not call directly.
//	witness version           Print version.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bigblue-r4/kiss-protocol/internal/accept"
	"github.com/bigblue-r4/kiss-protocol/internal/anomaly"
	"github.com/bigblue-r4/kiss-protocol/internal/config"
	"github.com/bigblue-r4/kiss-protocol/internal/death"
	"github.com/bigblue-r4/kiss-protocol/internal/drift"
	"github.com/bigblue-r4/kiss-protocol/internal/encrypt"
	"github.com/bigblue-r4/kiss-protocol/internal/farm"
	"github.com/bigblue-r4/kiss-protocol/internal/feeds"
	"github.com/bigblue-r4/kiss-protocol/internal/genesis"
	"github.com/bigblue-r4/kiss-protocol/internal/lifecycle"
	"github.com/bigblue-r4/kiss-protocol/internal/machid"
	"github.com/bigblue-r4/kiss-protocol/internal/migrate"
	"github.com/bigblue-r4/kiss-protocol/internal/mirror"
	"github.com/bigblue-r4/kiss-protocol/internal/pipelock"
	"github.com/bigblue-r4/kiss-protocol/internal/pipelock_bridge"
	"github.com/bigblue-r4/kiss-protocol/internal/sandbox"
	"github.com/bigblue-r4/kiss-protocol/internal/sbh"
	"github.com/bigblue-r4/kiss-protocol/internal/signer"
	"github.com/bigblue-r4/kiss-protocol/internal/soul"
	"github.com/bigblue-r4/kiss-protocol/internal/store"
	"github.com/bigblue-r4/kiss-protocol/pkg/logepoch"
)

const version = "3.4.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	switch os.Args[1] {
	case "init":
		if len(os.Args) > 2 && (os.Args[2] == "--help" || os.Args[2] == "-h") {
			fmt.Print(initUsage)
			return
		}
		cmdInit()
	case "start":
		cmdStart()
	case "status":
		cmdStatus()
	case "verify":
		cmdVerify()
	case "verify-death":
		cmdVerifyDeath()
	case "prove":
		cmdProve()
	case "export":
		cmdExport()
	case "verify-export":
		cmdVerifyExport()
	case "verify-leaves":
		os.Exit(cmdVerifyLeaves(os.Args[2:], os.Stdout, os.Stderr))
	case "prove-consistency":
		os.Exit(cmdProveConsistency(os.Args[2:], os.Stdout, os.Stderr))
	case "verify-consistency":
		os.Exit(cmdVerifyConsistency(os.Args[2:], os.Stdout, os.Stderr))
	case "migrate":
		cmdMigrate()
	case "soul":
		cmdSoul()
	case "audit":
		cmdAudit()
	case "accept":
		cmdAccept()
	case "epoch":
		os.Exit(cmdEpoch(os.Args[2:], os.Stdout, os.Stderr))
	case "watchdog":
		cmdWatchdog()
	case "version", "--version", "-v":
		fmt.Println("SGAIL Labs Harborlight witness v" + version)
	default:
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `SGAIL Labs Harborlight witness v%s (kiss-core)

Usage:
  witness init                    Take genesis snapshot, initialize Merkle log
                                  Run init as the same user as the witness daemon.
  witness start [--dev]           Start the continuous witness daemon
  witness status                  Show current witness status
  witness verify [--pubkey HEX]   Walk Merkle log and verify integrity
  witness verify-death [--log FILE] <primary-dir> Check death-record links and hashes
  witness prove <index> [--pubkey HEX] Emit inclusion proof for leaf at index
  witness export [--since T] [--until T] [--source S] [--out FILE] [--pubkey HEX]
                                  Write a self-verifying copy of the log (JSON)
  witness verify-export FILE --pubkey HEX [--prior HEADFILE]...
                                  Check an export offline, with only the public key
  witness verify-leaves --leaves FILE --size N --root HEX
                                  Check a mirror leaf feed against a signed head (off-host)
  witness prove-consistency --old-size N [--leaves FILE [--new-size N]]
                                  Prove the log of size N is a prefix of the current one
  witness verify-consistency --old HEADFILE --new HEADFILE --proof FILE --pubkey HEX
                                  Check off-host that a newer signed head extends an older one
  witness migrate [src-dir]       Import v1 log into v2 Merkle log (one-shot)
  witness soul sign [--dev]       Sign the soul file with the configured signer
  witness soul verify             Verify soul file signature against allowlist
  witness accept <list|request|sign|submit|revoke|keygen>
                                  Approve known drift (run 'witness accept' for help)
  witness audit [--max-lag N] [--pubkey HEX] Compare local Merkle log to transparency mirror
  witness epoch <prepare|sign|verify>
                                  Join a new log epoch (SHA-256 from Epoch 6) to the
                                  previous one with a signed transition record
  witness version                 Print version

Verifier flags (verify, prove, prove-consistency, verify-consistency, audit, export, verify-export):
  --pubkey HEX       Trusted Ed25519 public key (repeatable)
  --pubkey-file PATH Soul-format signer allowlist (repeatable)

Strict verification (verify, prove, audit):
  --require-pins     Refuse verification without a trusted signer pin

Peer mesh and enforcement: run 'enforcer --help'
`, version)
}

const initUsage = `Usage: witness init

Take a genesis snapshot and initialize the witness log.
Run init as the same user as the witness daemon, with the same /proc visibility.
Do not run init as root if the service runs as the witness user: different users
may see different executable paths and cause persistent false process drift.
Existing genesis is not rewritten by installing an updated witness binary.

A new epoch (Epoch 6 and later: log_epoch and log_hash_alg "sha-256" in the
config, and a new, empty primary_dir) needs the previous epoch's final head:

  --prev-head FILE    the previous epoch's final signed tree-head.json
  --prev-pubkey HEX   the previous epoch's witness key (repeatable)
  --no-prev-epoch     a first deployment: no previous epoch to join

With --prev-head, record 1 of the new log names that head (epoch_transition).
Then start the witness and run 'witness epoch prepare' (docs/epoch6-migration.md).
`

// ── init ─────────────────────────────────────────────────────────────────────

func cmdInit() {
	initFlags, err := parseInitFlags(os.Args[2:])
	if err != nil {
		fatal("init: %v\n\n%s", err, initUsage)
	}
	fmt.Println()
	fmt.Println("  Loading soul file…")
	if !soul.Exists() {
		fmt.Println()
		fmt.Println("  ╔══════════════════════════════════════════════════════════════╗")
		fmt.Println("  ║  NO SOUL FILE FOUND                                          ║")
		fmt.Println("  ║                                                              ║")
		fmt.Println("  ║  Expected: ~/.witness/soul.toml                              ║")
		fmt.Println("  ║                                                              ║")
		fmt.Println("  ║  If you installed from GitHub, re-run install.sh — it will  ║")
		fmt.Println("  ║  fetch the default soul file automatically.                  ║")
		fmt.Println("  ║  USB installs: re-run the installer from the USB stick.      ║")
		fmt.Println("  ╚══════════════════════════════════════════════════════════════╝")
		fmt.Println()
		os.Exit(1)
	}
	agentSoul, err := soul.Load(soul.Path())
	if err != nil {
		fmt.Println()
		fmt.Println("  ╔══════════════════════════════════════════════════════════════╗")
		fmt.Println("  ║  SOUL FILE INTEGRITY CHECK FAILED                            ║")
		fmt.Println("  ║  This agent will not run.                                    ║")
		fmt.Println("  ║  Do not proceed. Contact your administrator.                 ║")
		fmt.Println("  ╚══════════════════════════════════════════════════════════════╝")
		fmt.Printf("\n  Detail: %v\n\n", err)
		os.Exit(1)
	}
	fmt.Printf("  Soul verified. Agent: %s %s (%s)\n",
		agentSoul.Identity.AgentName,
		agentSoul.Identity.AgentVersion,
		agentSoul.Identity.Organization,
	)
	fmt.Printf("  Prime law: \"%s\"\n", agentSoul.PrimeLaw.Text)
	fmt.Println()

	mid := machid.Get()
	cfg, err := config.Load(config.Path())
	if err != nil {
		fatal("load config: %v", err)
	}
	if err := cfg.ValidateWatch(); err != nil {
		fatal("config: %v", err)
	}
	params := logParams(cfg)
	transition, err := initTransition(params, initFlags)
	if err != nil {
		fatal("init: %v", err)
	}
	fmt.Printf("[witness] Log: %s\n", params)
	hybrid := params.Epoch >= logepoch.FirstSHA256Epoch
	if hybrid {
		// An Epoch 6 log signs every head with Ed25519 and ML-DSA-87. Its
		// ML-DSA-87 key is made below, on this machine; a key left from an
		// earlier epoch is never reused.
		if _, err := os.Stat(filepath.Join(witnessDir(), signer.MLDSA87SeedFilename)); err == nil {
			fatal("init: %s already holds an ML-DSA-87 key (%s): a new epoch starts with new keys. Move the previous epoch's keys aside, with its records, and run init again",
				witnessDir(), signer.MLDSA87SeedFilename)
		}
	}
	extra := genesis.Watch{Files: cfg.WatchFiles, Dirs: cfg.WatchDirs}
	for _, p := range append(append([]string(nil), extra.Files...), extra.Dirs...) {
		// A typo here would silently leave the path unwatched for the whole log.
		if _, err := os.Stat(p); err != nil {
			fmt.Printf("[witness] WARN: watch path %s cannot be read (%v); it will not be watched\n", p, err)
		}
	}

	fmt.Println("[witness] Scanning for pre-existing AI agents…")
	agents := genesis.ScanForAgents()
	if len(agents) > 0 {
		fmt.Println()
		fmt.Println("  ╔══════════════════════════════════════════════════════════════╗")
		fmt.Println("  ║  WARNING: AI AGENTS DETECTED BEFORE GENESIS                 ║")
		fmt.Println("  ║                                                              ║")
		fmt.Println("  ║  The following agents already have access to this machine.  ║")
		fmt.Println("  ║  Genesis should be taken on a clean machine BEFORE agents   ║")
		fmt.Println("  ║  are installed. This snapshot will be marked COMPROMISED.   ║")
		fmt.Println("  ╚══════════════════════════════════════════════════════════════╝")
		fmt.Println()
		for _, a := range agents {
			fmt.Printf("  DETECTED  %-22s  %s\n", a.Name, a.Found)
		}
		fmt.Println()
		fmt.Print("  Proceed anyway? The genesis will be flagged [AGENTS_PRESENT]. [y/N]: ")
		var confirm string
		_, _ = fmt.Scanln(&confirm)
		if strings.ToLower(strings.TrimSpace(confirm)) != "y" {
			fmt.Println()
			fmt.Println("  Correct approach:")
			fmt.Println("  1. Start with a clean OS install")
			fmt.Println("  2. Run: witness init")
			fmt.Println("  3. Then install your AI agents")
			fmt.Println("  4. Run: witness start")
			fmt.Println()
			os.Exit(0)
		}
	} else {
		fmt.Println("[witness] Clean — no AI agents detected. Genesis is trustworthy.")
	}

	fmt.Println("[witness] Taking genesis snapshot…")
	// Fold the detected agents into the snapshot before it is hashed so the
	// genesis hash covers them — otherwise `witness start` later recomputes a
	// different hash and rejects a valid genesis as tampered.
	snap, err := genesis.TakeWith(mid, agents, extra)
	if err != nil {
		fatal("genesis: %v", err)
	}
	if !snap.Verify() {
		fatal("genesis: integrity check failed immediately after creation")
	}

	snapBytes, err := snap.Bytes()
	if err != nil {
		fatal("marshal genesis: %v", err)
	}

	key, err := encrypt.DeriveKey(mid)
	if err != nil {
		fatal("derive key: %v", err)
	}

	snapEnc, err := encrypt.Seal(snapBytes, key)
	if err != nil {
		fatal("encrypt genesis: %v", err)
	}

	if err := os.MkdirAll(cfg.PrimaryDir, 0700); err != nil {
		fatal("create primary dir: %v", err)
	}
	mustWrite(filepath.Join(cfg.PrimaryDir, "genesis.enc"), snapEnc)

	s, err := store.OpenEpoch(cfg.PrimaryDir, key, nil, nil, params)
	if err != nil {
		fatal("open store: %v", err)
	}
	if transition != nil {
		if s.LeafCount() != 0 {
			fatal("init: %s already has records; a new epoch starts in a new, empty primary_dir", cfg.PrimaryDir)
		}
		// Record 1 of the new epoch names the previous epoch's final head.
		if err := s.Append("SYSTEM", logepoch.TransitionEvent, logepoch.TransitionSource, transition); err != nil {
			fatal("write epoch transition record: %v", err)
		}
		fmt.Printf("[witness] Record 1: epoch_transition from epoch %d (%s, size %d, root %s)\n",
			transition.FromEpoch, transition.FromAlg, transition.FromSize, transition.FromRoot)
	}
	genesisStatus := "CLEAN"
	if !snap.Clean() {
		genesisStatus = "COMPROMISED"
	}
	soulHash, _ := soul.Hash(soul.Path())
	if err := s.Append("SYSTEM", "genesis", "witness-init", map[string]interface{}{
		"machine_id":        mid,
		"genesis_hash":      snap.Hash,
		"genesis_ts":        snap.Timestamp,
		"files_watched":     len(snap.Files),
		"genesis_status":    genesisStatus,
		"agents_at_genesis": snap.AgentsAtGenesis,
		"soul_hash":         soulHash,
		"agent_name":        agentSoul.Identity.AgentName,
		"agent_version":     agentSoul.Identity.AgentVersion,
	}); err != nil {
		fatal("write genesis log entry: %v", err)
	}
	_ = s.Close()
	if hybrid {
		pq, err := signer.CreateMLDSA87(witnessDir())
		if err != nil {
			fatal("init: %v", err)
		}
		fmt.Printf("  ML-DSA-87  : new key %s, from the OS random source → %s (pin %s)\n",
			logepoch.KeyID(pq.PQPublicKey()), filepath.Join(witnessDir(), signer.MLDSA87SeedFilename), filepath.Join(witnessDir(), signer.MLDSA87PubFilename))
	}

	plCfg := pipelock.DefaultConfig(cfg.PrimaryDir)
	if err := plCfg.WriteConfig(); err != nil {
		warn("could not write pipelock config: %v (Pipelock integration disabled)", err)
	} else {
		fmt.Printf("  Pipelock   : config written → %s\n", plCfg.ConfigFile)
	}

	if err := saveConfigIfMissing(cfg, config.Path()); err != nil {
		fatal("save config: %v", err)
	}

	fmt.Println()
	if snap.Clean() {
		fmt.Println("  ╔══════════════════════════════════════════════════════════════╗")
		fmt.Println("  ║  GENESIS: CLEAN                                              ║")
		fmt.Println("  ║  No agents present. Witness established before any agent.   ║")
		fmt.Println("  ╚══════════════════════════════════════════════════════════════╝")
	} else {
		fmt.Println("  ╔══════════════════════════════════════════════════════════════╗")
		fmt.Println("  ║  GENESIS: COMPROMISED — AGENTS WERE PRESENT                 ║")
		fmt.Println("  ║  Witness installed after agents. Trust level: LOW.          ║")
		fmt.Println("  ╚══════════════════════════════════════════════════════════════╝")
	}
	fmt.Println()
	fmt.Printf("  Machine ID : %s\n", mid)
	fmt.Printf("  Hash       : %s\n", snap.Hash)
	fmt.Printf("  Files      : %d paths watched\n", len(snap.Files))
	fmt.Printf("  Log        : %s\n", cfg.PrimaryDir)
	fmt.Printf("\nNow install your AI agents, then run: witness start\n")
}

// ── start ─────────────────────────────────────────────────────────────────────

func cmdStart() {
	devMode := false
	for _, arg := range os.Args[2:] {
		if arg == "--dev" {
			devMode = true
		}
	}

	mid := machid.Get()
	cfg, err := config.Load(config.Path())
	if err != nil {
		fatal("load config: %v", err)
	}

	key, err := encrypt.DeriveKey(mid)
	if err != nil {
		fatal("derive key: %v", err)
	}

	// First, before the witness starts any other program: keep the unit's
	// read-only capability for this process only (see packaging/systemd).
	capsErr := sandbox.DropAmbientCaps()

	signerInst := resolveSigner(devMode, cfg.Signer, witnessDir())
	if p := logParams(cfg); p.Epoch >= logepoch.FirstSHA256Epoch && signerInst != nil {
		// Epoch 6: every head is signed with Ed25519 (the configured signer)
		// and ML-DSA-87 (always a key file: no supported token holds one).
		pq, err := signer.LoadMLDSA87(witnessDir())
		if err != nil {
			fatal("%v", err)
		}
		signerInst = signer.NewHybrid(signerInst, pq)
	}
	checkSoulSignature(soul.Path(), devMode)

	snapEncBytes, err := os.ReadFile(filepath.Join(cfg.PrimaryDir, "genesis.enc"))
	if err != nil {
		fatal("read genesis: %v\n\nRun 'witness init' first.", err)
	}
	snapBytes, err := encrypt.Open(snapEncBytes, key)
	if err != nil {
		fatal("decrypt genesis: %v", err)
	}
	snap, err := genesis.Load(snapBytes)
	if err != nil {
		fatal("parse genesis: %v", err)
	}
	if !snap.Verify() {
		fatal("CRITICAL: genesis integrity check failed — possible tampering detected")
	}

	// Heads signed by a key in the trust allowlist are accepted too, so a key
	// rotation keeps opening the head the previous key signed.
	var trustedKeys []ed25519.PublicKey
	if list, err := soul.LoadAllowlist(soul.AllowlistPath()); err == nil {
		for _, e := range list {
			trustedKeys = append(trustedKeys, e.PubKey)
		}
	}
	s, err := store.OpenEpoch(cfg.PrimaryDir, key, signerInst, trustedKeys, logParams(cfg))
	if errors.Is(err, store.ErrUnexpectedSigner) {
		fatal("open store: %v\n\nIf you rotated the signing key, add the previous public key (the head key above)\n"+
			"to %s as a line '<label> <hex-key>' and start again.", err, soul.AllowlistPath())
	}
	if err != nil {
		fatal("open store: %v", err)
	}
	// Read before anything below appends: the gap is measured from the last
	// record the previous run wrote.
	lastEntry, hasLast := s.Last()
	if capsErr != nil {
		warn("could not clear inherited capabilities: %v — programs the witness starts may inherit them", capsErr)
		_ = s.Append("WARN", "ambient_caps_not_cleared", "witness", map[string]interface{}{"error": capsErr.Error()})
	}
	if r := s.Recovered(); r.Bytes > 0 {
		// A write was interrupted (crash, kill, power loss). The log is intact
		// up to its signed head; the partial or uncommitted bytes were moved
		// aside, not deleted. Recorded so the interruption is part of the record.
		warn("log ended in an interrupted write — %d byte(s) moved to %s", r.Bytes, r.QuarantineFile)
		_ = s.Append("WARN", "log_crash_tail_recovered", "witness", map[string]interface{}{
			"bytes":               r.Bytes,
			"uncommitted_records": r.UncommittedRecords,
			"quarantine_file":     filepath.Base(r.QuarantineFile),
		})
	}
	if s.OpenedWithUnsignedHead() {
		// Once when signing is first configured; any other time the head's
		// signature was stripped. Recorded either way; the next head is signed.
		warn("tree head was unsigned — recorded as tree_head_unsigned; heads are signed from now on")
		_ = s.Append("WARN", "tree_head_unsigned", "witness", map[string]interface{}{
			"signer_key": hex.EncodeToString(signerInst.PublicKey()),
		})
	}

	// Time the witness was not running is part of the record. An unrecorded
	// stop (crash, kill -9, power loss) is CRITICAL however short.
	if ev, ok := lifecycle.Downtime(lastEntry, hasLast, time.Now().UTC(), cfg.DowntimeAlert()); ok {
		if ev.Level != "INFO" {
			warn("%s: witness was not running for %ds (stop recorded: %v)",
				ev.Name, ev.Data["gap_seconds"], ev.Data["clean_stop"])
		}
		_ = s.Append(ev.Level, ev.Name, "witness", ev.Data)
	}

	broadcaster := death.New(cfg.PrimaryDir, mid)

	// ── Transparency mirror ────────────────────────────────────────────────
	// Required in production: without one, the signed heads live only on this
	// machine and a rewrite by someone who controls it cannot be detected.
	var mirrorBackend mirror.Mirror
	var mirrorErr error
	if cfg.MirrorURL != "" {
		if mb, err := mirror.Open(cfg.MirrorURL); err != nil {
			mirrorErr = err
			warn("mirror open: %v (mirror push disabled)", err)
		} else {
			mirrorBackend = mb
			fmt.Printf("[witness] Mirror push enabled → %s\n", cfg.MirrorURL)
		}
	}
	if ev, ok := lifecycle.MirrorConfig(cfg.MirrorURL, mirrorErr, devMode); ok {
		warn("%s — set mirror_url in %s", ev.Name, config.Path())
		_ = s.Append(ev.Level, ev.Name, "witness", ev.Data)
	}
	mirrorHealth := lifecycle.NewMirrorHealth(cfg.MirrorEscalation())

	// ── Pipelock bridge ────────────────────────────────────────────────────
	plCfg := pipelock.DefaultConfig(cfg.PrimaryDir)
	bridge := pipelock_bridge.New(plCfg, s)
	bridge.ResumeAuditFrom(filepath.Join(cfg.PrimaryDir, "tail-state", "pipelock_audit.json"))
	if err := bridge.Start(); err != nil {
		warn("Pipelock unavailable: %v (agent events will not be forwarded)", err)
	} else {
		fmt.Printf("[witness] Pipelock proxy running → %s\n", bridge.ProxyAddr())
		fmt.Printf("[witness] Set HTTPS_PROXY=%s HTTP_PROXY=%s in your agent environment.\n",
			bridge.ProxyAddr(), bridge.ProxyAddr())
	}

	// ── SBH bridges: forge runs, per-request verdicts, escalations ─────────
	var sbhBridges []*sbh.Bridge
	for _, b := range []struct {
		path, label string
		make        func(string, *store.Store) *sbh.Bridge
	}{
		{cfg.SBHAuditPath, "forge audit", sbh.New},
		{cfg.SBHDecisionLogPath, "decision log", sbh.NewDecisionLog},
		{cfg.SBHSessionLogPath, "session escalations", sbh.NewSessionLog},
	} {
		if b.path == "" {
			continue
		}
		br := b.make(b.path, s)
		feed := "sbh_" + strings.ReplaceAll(b.label, " ", "_")
		br.ResumeFrom(filepath.Join(cfg.PrimaryDir, "tail-state", feed+".json"), feed)
		br.Start()
		sbhBridges = append(sbhBridges, br)
		fmt.Printf("[witness] SBH %s tailing → %s\n", b.label, b.path)
	}
	// ── Farm automation feed + silent-source monitor ──────────────────────
	var farmBridge *farm.Bridge
	if cfg.FarmEventsPath != "" {
		farmBridge = farm.New(cfg.FarmEventsPath, s, cfg.FarmSilence())
		farmBridge.ResumeFrom(filepath.Join(cfg.PrimaryDir, "tail-state", "farm_events.json"))
		farmBridge.Start()
		fmt.Printf("[witness] Farm events tailing → %s (silence alarm after %s)\n",
			cfg.FarmEventsPath, cfg.FarmSilence())
	}
	// ── Named event feeds (docs/event-feeds.md) ───────────────────────────
	if err := cfg.ValidateEventFeeds(); err != nil {
		fatal("config: %v", err)
	}
	var eventFeeds []*feeds.Bridge
	for _, ef := range cfg.EventFeeds {
		br := feeds.New(ef.Path, ef.Source, s)
		br.ResumeFrom(filepath.Join(cfg.PrimaryDir, "tail-state", "feed_"+ef.Source+".json"))
		br.Start()
		eventFeeds = append(eventFeeds, br)
		fmt.Printf("[witness] Event feed %q tailing → %s\n", ef.Source, ef.Path)
	}
	stopFeeds := func() {
		for _, br := range eventFeeds {
			br.Stop()
		}
		eventFeeds = nil
		for _, br := range sbhBridges {
			br.Stop()
		}
		sbhBridges = nil
		if farmBridge != nil {
			farmBridge.Stop()
			farmBridge = nil
		}
	}

	// ── Anomaly detector ──────────────────────────────────────────────────
	anomalyCh := make(chan anomaly.Event, 8)
	adet := anomaly.New(cfg.PrimaryDir, 10*time.Second, anomalyCh)
	adet.Run()

	spawnWatchdog(mid, cfg.PrimaryDir)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)

	_ = s.Append("INFO", "daemon_start", "witness", map[string]interface{}{
		"pid":          os.Getpid(),
		"genesis_hash": snap.Hash,
		"pipelock":     plCfg.AuditLogPath(),
		"sbh_enabled":  len(sbhBridges) > 0,
		"farm_enabled": farmBridge != nil,
		"event_feeds":  len(eventFeeds),
	})

	fmt.Printf("[witness] Daemon started (PID %d)\n", os.Getpid())
	fmt.Printf("[witness] Genesis: %s\n", snap.Hash)

	tryPushMirror := func() {
		if mirrorBackend == nil {
			return
		}
		data, err := os.ReadFile(filepath.Join(cfg.PrimaryDir, "tree-head.json"))
		if err != nil {
			return
		}
		go func() {
			// The leaf feed goes first and must cover the head: the head was
			// read from disk before this snapshot, and the log only grows. A
			// head is never published without the leaves that prove it.
			var err error
			if lp, ok := mirrorBackend.(mirror.LeafPublisher); ok {
				reset, lerr := lp.PublishLeaves(s)
				if reset && lerr == nil {
					warn("mirror leaf feed disagreed with the log and was rewritten (re-initialised log or tampered mirror)")
					_ = s.Append("WARN", "mirror_leaf_feed_reset", "mirror", map[string]interface{}{
						"leaves": s.LeafCount(),
					})
				}
				err = lerr
			}
			if err == nil {
				err = mirrorBackend.Push(json.RawMessage(data))
			}
			if err != nil {
				warn("mirror push: %v", err)
			}
			// First failure, the point it counts as unreachable, and the
			// recovery are recorded; repeats in between are not.
			if ev, ok := mirrorHealth.Result(err); ok {
				_ = s.Append(ev.Level, ev.Name, "mirror", ev.Data)
			}
		}()
	}
	tryPushMirror()

	// ── Operator approvals of known drift (witness accept) ────────────────
	// Rebuilt from the log; every recorded request's signature is checked
	// again. Requests arrive as signed files in the spool and are applied on
	// the drift tick (docs/witness-accept-design.md).
	loadAcceptPolicy := func() accept.Policy {
		p := accept.Policy{MachineID: mid, AllowOwn: devMode}
		if signerInst != nil {
			p.Own = signerInst.PublicKey()
		}
		path := accept.OperatorsPath(witnessDir())
		if _, err := os.Stat(path); err == nil {
			ops, err := soul.LoadAllowlist(path)
			if err != nil {
				warn("operator allowlist: %v — no operator can approve drift", err)
			} else {
				p.Operators = ops
			}
		}
		return p
	}
	approvals := accept.NewSet()
	if entries, err := store.ReadAll(cfg.PrimaryDir, key); err != nil {
		warn("could not replay drift approvals: %v", err)
	} else {
		var skipped int
		approvals, skipped = accept.Replay(entries, loadAcceptPolicy())
		if n := len(approvals.Approvals()); n > 0 {
			fmt.Printf("[witness] Drift approvals active: %d\n", n)
		}
		if skipped > 0 {
			warn("%d recorded drift approval(s) no longer pass (signer not trusted now?) — not applied", skipped)
			_ = s.Append("WARN", "drift_accept_replay_skipped", "witness", map[string]int{"skipped": skipped})
		}
	}
	if err := os.MkdirAll(accept.SpoolDir(cfg.PrimaryDir), 0700); err != nil {
		warn("create accept spool: %v", err)
	}
	processAcceptSpool := func() {
		pending, err := accept.ReadSpool(cfg.PrimaryDir)
		if err != nil {
			warn("%v", err)
			return
		}
		if len(pending) == 0 {
			return
		}
		p := loadAcceptPolicy()
		for _, pr := range pending {
			file := filepath.Base(pr.File)
			err := pr.Err
			label := ""
			if err == nil {
				label, err = approvals.Apply(pr.Request, p)
			}
			if err != nil {
				_ = s.Append("WARN", accept.EventRejected, accept.Source, accept.RejectedData(file, pr.Request, err))
				warn("drift approval %s rejected: %v", file, err)
			} else {
				event, data := accept.EntryFor(pr.Request, label)
				_ = s.Append("INFO", event, accept.Source, data)
				fmt.Printf("[witness] %s %s by %s: %s\n", event, pr.Request.ID, label, pr.Request.Reason)
			}
			_ = os.Remove(pr.File)
		}
	}

	driftTick := time.NewTicker(time.Duration(cfg.DriftIntervalSec) * time.Second)
	var driftRec drift.Recorder
	defer driftTick.Stop()

	fireDeath := func(reason, detail string) {
		fmt.Printf("[witness] Death trigger: %s — writing death record…\n", reason)
		// Stop everything that writes to the log first, and record the stop
		// last. bridge.Stop flushes pipelock's own shutdown events into the
		// log; written before them, the DEATH entry was no longer the last
		// entry, so the next start read a clean systemctl restart as an
		// unrecorded stop and raised a CRITICAL witness_downtime.
		// lifecycle.Downtime depends on this order.
		stopFeeds()
		bridge.Stop()
		adet.Stop()
		_ = s.Append("DEATH", reason, "witness", map[string]string{"detail": detail})
		_ = s.Close()
		if err := broadcaster.Fire(reason); err != nil {
			warn("death record: %v", err)
		} else {
			fmt.Printf("[witness] Death record written.\n")
		}
	}

	// Unused context to satisfy consistent goroutine API.
	_, cancel := context.WithCancel(context.Background())
	defer cancel()

	for {
		select {
		case a := <-anomalyCh:
			_ = s.Append("WARN", string(a.Kind), "anomaly", a)
			warn("Anomaly detected: %s — %s", a.Kind, a.Detail)
			if a.Kind == anomaly.KindStorage {
				fireDeath(string(a.Kind), a.Detail)
				return
			}

		case <-driftTick.C:
			processAcceptSpool()
			changes, err := drift.Measure(snap)
			if err != nil {
				_ = s.Append("ERROR", "drift_check_error", "drift", map[string]string{"err": err.Error()})
				continue
			}
			// Drift records list only changes no approval covers; the
			// approved ones are counted on drift_clean. The full list is
			// written when needed and the ticks between say only what moved
			// (internal/drift/record.go).
			unapproved, approved := approvals.Filter(changes)
			unapproved = drift.DedupeLinked(unapproved)
			if len(unapproved) > 0 {
				event, data := driftRec.Next(unapproved, time.Now())
				_ = s.Append("DRIFT", event, "drift", data)
				if event != drift.EventUnchanged {
					fmt.Printf("[witness] Drift: %d change(s) detected (%d approved), %s\n", len(unapproved), approved, event)
				}
			} else {
				driftRec.Reset()
				if approved > 0 {
					_ = s.Append("INFO", "drift_clean", "drift", map[string]int{"approved": approved})
				} else {
					_ = s.Append("INFO", "drift_clean", "drift", nil)
				}
			}
			tryPushMirror()

		case sig := <-sigCh:
			fireDeath("signal_received", sig.String())
			return
		}
	}
}

// ── status ────────────────────────────────────────────────────────────────────

func cmdStatus() {
	mid := machid.Get()
	cfg, err := config.Load(config.Path())
	if err != nil {
		fmt.Fprintln(os.Stderr, "No witness config found. Run 'witness init' first.")
		os.Exit(1)
	}

	key, err := encrypt.DeriveKey(mid)
	if err != nil {
		fatal("derive key: %v", err)
	}

	entries, err := store.ReadAll(cfg.PrimaryDir, key)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Cannot read log: %v\n", err)
		os.Exit(1)
	}

	driftCount := 0
	for _, e := range entries {
		if e.Level == "DRIFT" {
			driftCount++
		}
	}

	snapEncBytes, _ := os.ReadFile(filepath.Join(cfg.PrimaryDir, "genesis.enc"))
	genesisStatus := "unknown"
	if len(snapEncBytes) > 0 {
		if snapBytes, err := encrypt.Open(snapEncBytes, key); err == nil {
			if snap, err := genesis.Load(snapBytes); err == nil {
				if snap.Clean() {
					genesisStatus = "CLEAN"
				} else {
					genesisStatus = fmt.Sprintf("COMPROMISED (%d agents present at genesis)", len(snap.AgentsAtGenesis))
				}
			}
		}
	}

	head, uncovered, err := statusIntegrity(cfg.PrimaryDir, key)
	integrityStatus := "OK"
	if err != nil {
		integrityStatus = "FAIL: " + err.Error()
	} else if uncovered.Bytes > 0 {
		integrityStatus = fmt.Sprintf("OK (%d record(s), %d byte(s) written after the signed head, not checked)",
			uncovered.Records, uncovered.Bytes)
	}
	treeSize, treeRoot, prevRoot := head.Size, head.Root, head.PrevRoot

	fmt.Println("─────────────────────────────────────────")
	fmt.Printf("Machine ID    : %s\n", mid)
	fmt.Printf("Genesis       : %s\n", genesisStatus)
	fmt.Printf("Log entries   : %d\n", len(entries))
	fmt.Printf("Drift events  : %d\n", driftCount)
	fmt.Printf("Tree size     : %d\n", treeSize)
	fmt.Printf("Tree root     : %s\n", treeRoot)
	fmt.Printf("Prev root     : %s\n", prevRoot)
	fmt.Printf("Integrity     : %s\n", integrityStatus)
	fmt.Printf("Log dir       : %s\n", cfg.PrimaryDir)
	if len(entries) > 0 {
		last := entries[len(entries)-1]
		fmt.Printf("Last event    : [%s] %s / %s (%s)\n",
			last.Level, last.Source, last.Event,
			last.Timestamp.Format(time.RFC3339))
	}
	fmt.Println("─────────────────────────────────────────")
}

// statusIntegrity checks the stored tree head against the records it covers.
// It opens the log read-only (store.OpenPinned), like verify: status is run
// while the daemon is appending, and the daemon's store.Open would read the
// log and the head at different moments (a false "root mismatch" on a busy
// log) and could move a just-written record aside as a crash tail.
func statusIntegrity(dir string, key []byte) (store.TreeHead, store.Uncovered, error) {
	s, err := store.OpenPinned(dir, key, nil)
	if err != nil {
		return store.TreeHead{}, store.Uncovered{}, err
	}
	defer s.Close()
	return s.Head(), s.Uncovered(), nil
}

// ── watchdog ─────────────────────────────────────────────────────────────────

func cmdWatchdog() {
	// Args: witness watchdog <parent-pid> <primary-dir> <machine-id>
	if len(os.Args) < 5 {
		os.Exit(1)
	}
	ppid, err := strconv.Atoi(os.Args[2])
	if err != nil {
		os.Exit(1)
	}
	primaryDir := os.Args[3]
	mid := os.Args[4]

	broadcaster := death.New(primaryDir, mid)

	for {
		time.Sleep(2 * time.Second)
		parent, err := os.FindProcess(ppid)
		if err != nil {
			break
		}
		if err := parent.Signal(syscall.Signal(0)); err != nil {
			break
		}
	}

	if err := broadcaster.Fire("watchdog_parent_exit"); err != nil {
		warn("watchdog death record: %v", err)
	}
}

// ── soul ──────────────────────────────────────────────────────────────────────

func cmdSoul() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: witness soul <sign|verify> [--dev]")
		os.Exit(1)
	}
	devMode := false
	for _, arg := range os.Args[3:] {
		if arg == "--dev" {
			devMode = true
		}
	}
	soulCfg, err := config.Load(config.Path())
	if err != nil {
		fatal("load config: %v", err)
	}
	switch os.Args[2] {
	case "sign":
		s := resolveSigner(devMode, soulCfg.Signer, witnessDir())
		if s == nil {
			fatal("no signer available; use --dev or build with -tags piv")
		}
		if err := soul.SignSoul(soul.Path(), s); err != nil {
			fatal("soul sign: %v", err)
		}
		if err := soul.AppendAllowlist(soul.AllowlistPath(), "operator", s.PublicKey()); err != nil {
			warn("could not update allowlist: %v", err)
		}
		fmt.Printf("[witness] Soul file signed: %s\n", soul.SigPath(soul.Path()))
		fmt.Printf("[witness] Signer public key added to allowlist: %s\n", soul.AllowlistPath())
	case "verify":
		allowlist, err := soul.LoadAllowlist(soul.AllowlistPath())
		if err != nil {
			fatal("load allowlist: %v", err)
		}
		if err := soul.VerifySoulSignature(soul.Path(), allowlist); err != nil {
			fmt.Fprintf(os.Stderr, "[witness] SOUL SIGNATURE INVALID: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("[witness] Soul signature OK: %s\n", soul.Path())
	default:
		fmt.Fprintf(os.Stderr, "unknown soul subcommand: %s\n", os.Args[2])
		os.Exit(1)
	}
}

// ── migrate ───────────────────────────────────────────────────────────────────

func cmdMigrate() {
	mid := machid.Get()
	cfg, err := config.Load(config.Path())
	if err != nil {
		fatal("load config: %v\n\nRun 'witness init' first.", err)
	}
	key, err := encrypt.DeriveKey(mid)
	if err != nil {
		fatal("derive key: %v", err)
	}

	srcDir := cfg.PrimaryDir
	if len(os.Args) >= 3 {
		srcDir = os.Args[2]
	}

	s, err := store.OpenEpoch(cfg.PrimaryDir, key, nil, nil, logParams(cfg))
	if err != nil {
		fatal("open store: %v", err)
	}
	defer s.Close()

	result, err := migrate.FromV1Log(srcDir, key, s)
	if err != nil {
		fatal("migrate: %v", err)
	}

	fmt.Printf("[witness] Migration complete.\n")
	fmt.Printf("  Source      : %s\n", result.LogPath)
	fmt.Printf("  Imported    : %d entries\n", result.Imported)
	if result.Skipped > 0 {
		fmt.Printf("  Skipped     : %d (could not decode)\n", result.Skipped)
	}
	fmt.Printf("  Boundary    : v1_import_boundary leaf appended\n")
}

// ── helpers ───────────────────────────────────────────────────────────────────

func witnessDir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".witness")
}

func resolveSigner(devMode bool, mode, keyDir string) signer.Signer {
	if devMode {
		s, err := signer.NewDev(keyDir)
		if err != nil {
			fatal("dev signer: %v", err)
		}
		return s
	}
	switch mode {
	case "software":
		s, err := signer.NewSoftware(keyDir)
		if err != nil {
			fatal("software signer: %v", err)
		}
		return s
	case "", "piv":
	default:
		fatal("unknown signer %q in config (use \"software\", or leave it out for a YubiKey)", mode)
	}
	s, err := signer.NewPIV()
	if err != nil {
		warn("hardware signer unavailable: %v — tree heads will use BLAKE3-MAC only; use --dev for software signing", err)
		return nil
	}
	return s
}

func checkSoulSignature(soulPath string, devMode bool) {
	allowlist, err := soul.LoadAllowlist(soul.AllowlistPath())
	if err != nil {
		if devMode {
			warn("soul allowlist unavailable: %v (continuing in dev mode)", err)
			return
		}
		fmt.Fprintf(os.Stderr, "\n  ╔══════════════════════════════════════════════════════════════╗\n")
		fmt.Fprintf(os.Stderr, "  ║  SOUL SIGNATURE VERIFICATION FAILED                          ║\n")
		fmt.Fprintf(os.Stderr, "  ║  %s\n", padRight("  "+err.Error(), 61)+"║")
		fmt.Fprintf(os.Stderr, "  ║  Run: witness soul sign --dev   (to sign with dev key)       ║\n")
		fmt.Fprintf(os.Stderr, "  ╚══════════════════════════════════════════════════════════════╝\n\n")
		os.Exit(1)
	}
	if err := soul.VerifySoulSignature(soulPath, allowlist); err != nil {
		if devMode {
			warn("soul signature invalid: %v (continuing in dev mode)", err)
			return
		}
		fmt.Fprintf(os.Stderr, "\n  ╔══════════════════════════════════════════════════════════════╗\n")
		fmt.Fprintf(os.Stderr, "  ║  SOUL SIGNATURE VERIFICATION FAILED — DAEMON WILL NOT START  ║\n")
		fmt.Fprintf(os.Stderr, "  ║  %s\n", padRight("  "+err.Error(), 61)+"║")
		fmt.Fprintf(os.Stderr, "  ║  Run: witness soul sign   to sign the soul file.             ║\n")
		fmt.Fprintf(os.Stderr, "  ╚══════════════════════════════════════════════════════════════╝\n\n")
		os.Exit(1)
	}
	fmt.Println("[witness] Soul signature verified.")
}

func spawnWatchdog(mid, primaryDir string) {
	self, err := os.Executable()
	if err != nil {
		warn("could not resolve own path for watchdog: %v", err)
		return
	}
	args := []string{
		self, "watchdog",
		strconv.Itoa(os.Getpid()),
		primaryDir,
		mid,
	}
	proc, err := os.StartProcess(self, args, &os.ProcAttr{
		Files: []*os.File{nil, nil, nil},
		Sys:   &syscall.SysProcAttr{Setsid: true},
	})
	if err != nil {
		warn("could not start watchdog: %v", err)
		return
	}
	_ = proc.Release()
}

func padRight(s string, n int) string {
	for len(s) < n {
		s += " "
	}
	if len(s) > n {
		return s[:n]
	}
	return s
}

func mustWrite(path string, data []byte) {
	if err := os.WriteFile(path, data, 0600); err != nil {
		fatal("write %s: %v", path, err)
	}
}

func fatal(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, "[witness] FATAL: "+format+"\n", args...)
	os.Exit(1)
}

func warn(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, "[witness] WARN: "+format+"\n", args...)
}
