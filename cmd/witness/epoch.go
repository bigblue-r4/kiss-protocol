package main

import (
	"crypto/ed25519"

	"filippo.io/mldsa"

	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/bigblue-r4/kiss-protocol/internal/accept"
	"github.com/bigblue-r4/kiss-protocol/internal/config"
	"github.com/bigblue-r4/kiss-protocol/internal/encrypt"
	"github.com/bigblue-r4/kiss-protocol/internal/fsutil"
	"github.com/bigblue-r4/kiss-protocol/internal/machid"
	"github.com/bigblue-r4/kiss-protocol/internal/merkle"
	"github.com/bigblue-r4/kiss-protocol/internal/signer"
	"github.com/bigblue-r4/kiss-protocol/internal/store"
	"github.com/bigblue-r4/kiss-protocol/pkg/logepoch"
)

const epochUsage = `Usage: witness epoch <keygen|prepare|sign|verify>

A new log epoch from Epoch 4 hashes with SHA-256 (or SHA-384, the CNSA 2.0
profile) instead of BLAKE3, and signs every head with Ed25519 and ML-DSA-87.
The last signed head of the old epoch is joined to record 1 of the new log
by a signed transition record, and at Epoch 4 the operator rotates to a new
Ed25519 + ML-DSA-87 key set (docs/epoch4-migration.md,
docs/crypto/KEY-ROTATION-RUNBOOK.md).

  keygen --out DIR
        On the operator's own device, never in CI: generate the new operator
        key set from the OS random source (operator.ed25519.seed,
        operator.mldsa87.seed, and their .pub files).
  prepare --prev-head HEADFILE --prev-pubkey HEX --out BUNDLE
          [--pubkey HEX --pq-pubkey-file FILE]
        On the witness host, after 'witness init' for the new epoch and its
        first 'witness start': write the unsigned transition bundle.
  sign --key OLD_OPERATOR_KEY [--pq-key OLD_OPERATOR_MLDSA87]
       [--new-key NEW_ED25519_SEED --new-pq-key NEW_MLDSA87_SEED] BUNDLE
        On the machine that holds the operator keys: sign the record in place.
        The old operator key signs; at Epoch 4 the new key set signs too.
  verify --bundle BUNDLE --prev-head HEADFILE --operator-pubkey HEX
         --prev-pubkey HEX --pubkey HEX --pq-pubkey-file FILE
         [--new-operator-pubkey HEX --new-operator-pq-pubkey-file FILE]
        Anywhere: check the bundle (the same check as poc-verify --transition).
        Take HEADFILE from your own copy of the old epoch's heads.
`

// logParams returns the log parameters the config declares. Both fields
// absent: a legacy log. Anything else is validated; an invalid pair is fatal.
func logParams(cfg *config.Config) store.Params {
	p, err := configParams(cfg)
	if err != nil {
		fatal("config: %v", err)
	}
	return p
}

func configParams(cfg *config.Config) (store.Params, error) {
	if cfg.LogEpoch == 0 && cfg.LogHashAlg == "" {
		return store.Legacy, nil
	}
	if cfg.LogEpoch == 0 || cfg.LogHashAlg == "" {
		return store.Params{}, errors.New("log_epoch and log_hash_alg are set together, or neither (legacy log)")
	}
	return store.NewParams(cfg.LogEpoch, cfg.LogHashAlg)
}

// initEpochFlags are witness init's flags for a numbered epoch.
type initEpochFlags struct {
	prevHead string
	prevKeys logepoch.Pins
	noPrev   bool
}

func parseInitFlags(args []string) (initEpochFlags, error) {
	var f initEpochFlags
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&f.prevHead, "prev-head", "", "")
	var keys hexKeys
	fs.Var(&keys, "prev-pubkey", "")
	var pq pqKeyFiles
	fs.Var(&pq, "prev-pq-pubkey-file", "")
	fs.BoolVar(&f.noPrev, "no-prev-epoch", false, "")
	if err := fs.Parse(args); err != nil {
		return f, err
	}
	if fs.NArg() != 0 {
		return f, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	f.prevKeys = logepoch.Pins{Ed25519: keys, MLDSA87: pq}
	return f, nil
}

// initTransition checks init's epoch flags against p and, for a numbered
// epoch that follows another, returns the data of the new log's record 1.
// nil data: no transition record is written (legacy log, or --no-prev-epoch).
func initTransition(p store.Params, f initEpochFlags) (*logepoch.FirstEntryData, error) {
	if p.Epoch < logepoch.FirstSHA256Epoch {
		if f.prevHead != "" || f.noPrev || len(f.prevKeys.Ed25519) > 0 {
			return nil, errors.New("--prev-head and --no-prev-epoch are for a log of epoch 4 or later (log_epoch in the config)")
		}
		return nil, nil
	}
	if f.noPrev {
		if f.prevHead != "" {
			return nil, errors.New("give --prev-head or --no-prev-epoch, not both")
		}
		return nil, nil
	}
	if f.prevHead == "" || len(f.prevKeys.Ed25519) == 0 {
		return nil, fmt.Errorf("epoch %d follows epoch %d: give --prev-head (its final signed tree-head.json) and --prev-pubkey (its witness key), or --no-prev-epoch for a first deployment", p.Epoch, p.Epoch-1)
	}
	b, err := os.ReadFile(f.prevHead)
	if err != nil {
		return nil, err
	}
	h, err := logepoch.ParseHead(b)
	if err != nil {
		return nil, err
	}
	if _, err := h.VerifySignature(f.prevKeys); err != nil {
		return nil, fmt.Errorf("--prev-head: %w", err)
	}
	from, err := logepoch.FromHead(p.Epoch-1, h)
	if err != nil {
		return nil, fmt.Errorf("--prev-head: %w", err)
	}
	t := logepoch.Transition{From: from, To: logepoch.To{Epoch: p.Epoch, Alg: p.Alg.String()}}
	d := t.EntryData()
	return &d, nil
}

// pqKeyFiles is a repeatable flag of ML-DSA-87 public key files (hex).
type pqKeyFiles []*mldsa.PublicKey

func (k *pqKeyFiles) String() string { return fmt.Sprint(len(*k), " keys") }
func (k *pqKeyFiles) Set(path string) error {
	pk, err := logepoch.LoadMLDSA87PublicKeyFile(path)
	if err != nil {
		return err
	}
	*k = append(*k, pk)
	return nil
}

type hexKeys []ed25519.PublicKey

func (k *hexKeys) String() string { return fmt.Sprint(len(*k), " keys") }
func (k *hexKeys) Set(s string) error {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return errors.New("want a 32-byte Ed25519 public key in hex")
	}
	*k = append(*k, b)
	return nil
}

func cmdEpoch(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, epochUsage)
		return 2
	}
	switch args[0] {
	case "keygen":
		return epochKeygen(args[1:], os.Getenv, stdout, stderr)
	case "prepare":
		return epochPrepare(args[1:], stdout, stderr)
	case "sign":
		return epochSign(args[1:], stdout, stderr)
	case "verify":
		return epochVerify(args[1:], stdout, stderr)
	case "--help", "-h", "help":
		fmt.Fprint(stdout, epochUsage)
		return 0
	}
	fmt.Fprint(stderr, epochUsage)
	return 2
}

func epochPrepare(args []string, stdout, stderr io.Writer) int {
	pins, rest, err := parseVerifierPins(args)
	if err != nil {
		fmt.Fprintf(stderr, "epoch prepare: %v\n", err)
		return 2
	}
	fs := flag.NewFlagSet("epoch prepare", flag.ContinueOnError)
	fs.SetOutput(stderr)
	prevHead := fs.String("prev-head", "", "the old epoch's final signed tree-head.json")
	var prevKeys hexKeys
	fs.Var(&prevKeys, "prev-pubkey", "the old epoch's witness key, hex (repeatable)")
	var prevPQ pqKeyFiles
	fs.Var(&prevPQ, "prev-pq-pubkey-file", "the old epoch's ML-DSA-87 witness key file, for an old epoch ≥4 (repeatable)")
	out := fs.String("out", "", "where to write the unsigned bundle")
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if *prevHead == "" || len(prevKeys) == 0 || *out == "" || fs.NArg() != 0 {
		fmt.Fprint(stderr, epochUsage)
		return 2
	}
	cfg, err := config.Load(config.Path())
	if err != nil {
		fmt.Fprintf(stderr, "epoch prepare: load config: %v\n", err)
		return 2
	}
	p, err := configParams(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "epoch prepare: config: %v\n", err)
		return 2
	}
	key, err := encrypt.DeriveKey(machid.Get())
	if err != nil {
		fmt.Fprintf(stderr, "epoch prepare: derive key: %v\n", err)
		return 2
	}
	b, err := prepareBundle(cfg.PrimaryDir, key, p, pins, *prevHead, logepoch.Pins{Ed25519: prevKeys, MLDSA87: prevPQ}, time.Now())
	if err != nil {
		fmt.Fprintf(stderr, "epoch prepare: %v\n", err)
		return 1
	}
	if err := fsutil.WriteFileAtomic(*out, b, 0o644); err != nil {
		fmt.Fprintf(stderr, "epoch prepare: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "Unsigned transition bundle written to %s.\nSign it where the operator key is: witness epoch sign --key KEYFILE %s\n", *out, *out)
	return 0
}

// prepareBundle builds the unsigned transition bundle for the log in dir.
func prepareBundle(dir string, key []byte, p store.Params, pins logepoch.Pins, prevHeadPath string, prevKeys logepoch.Pins, now time.Time) ([]byte, error) {
	if p.Epoch < logepoch.FirstSHA256Epoch {
		return nil, fmt.Errorf("the configured log is %s: a transition is prepared on the new epoch's log", p)
	}
	hb, err := os.ReadFile(prevHeadPath)
	if err != nil {
		return nil, err
	}
	prev, err := logepoch.ParseHead(hb)
	if err != nil {
		return nil, err
	}
	if _, err := prev.VerifySignature(prevKeys); err != nil {
		return nil, fmt.Errorf("--prev-head: %w", err)
	}
	from, err := logepoch.FromHead(p.Epoch-1, prev)
	if err != nil {
		return nil, fmt.Errorf("--prev-head: %w", err)
	}
	s, err := store.OpenPinnedKeys(dir, key, pins)
	if err != nil {
		return nil, fmt.Errorf("open log: %w", err)
	}
	defer s.Close()
	if s.Params() != p {
		return nil, fmt.Errorf("%w: the log is %s, the config says %s", store.ErrEpochMismatch, s.Params(), p)
	}
	x, err := store.ExportDir(dir, key, store.Filter{Sources: []string{logepoch.TransitionSource}})
	if err != nil {
		return nil, err
	}
	if x.Head.Signature == "" || x.Head.PQSignature == "" {
		return nil, errors.New("the newest head is not signed (Ed25519 and ML-DSA-87) yet: start the witness once so it signs a head, then prepare")
	}
	if len(x.Entries) == 0 || x.Entries[0].Seq != 1 || x.Entries[0].Event != logepoch.TransitionEvent {
		return nil, errors.New("record 1 of this log is not an epoch_transition record: it was not initialized with --prev-head")
	}
	first, err := json.Marshal(x.Entries[0])
	if err != nil {
		return nil, err
	}
	leaves := make([]merkle.Hash, len(x.LeafHashes))
	for i, h := range x.LeafHashes {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != p.Alg.Size() {
			return nil, fmt.Errorf("leaf %d malformed", i)
		}
		leaves[i] = b
	}
	proof, err := p.Alg.Prove(leaves, 0)
	if err != nil {
		return nil, err
	}
	leaf0 := p.Alg.HashLeaf(first)
	if !merkle.Equal(leaf0, leaves[0]) {
		return nil, errors.New("record 1 does not hash to leaf 0")
	}
	t := logepoch.Transition{
		Type: logepoch.TransitionType, From: from,
		To: logepoch.To{Epoch: p.Epoch, Alg: p.Alg.String(), FirstLeaf: hex.EncodeToString(leaf0),
			SignerKey: x.Head.SignerKey, PQSignerKey: x.Head.PQSignerKey},
		Timestamp: now.UTC().Format(time.RFC3339),
	}
	var d logepoch.FirstEntryData
	if err := json.Unmarshal(x.Entries[0].Data, &d); err != nil || d != t.EntryData() {
		return nil, errors.New("record 1 names a different old head than --prev-head: was the new log initialized from another head?")
	}
	bundle := logepoch.Bundle{Format: logepoch.BundleFormat, Record: t, FirstEntry: string(first), NewHead: x.Head, FirstProof: hexPath(proof)}
	return json.MarshalIndent(bundle, "", "  ")
}

func hexPath(p merkle.Proof) []string {
	out := make([]string, len(p.Path))
	for i, h := range p.Path {
		out[i] = hex.EncodeToString(h)
	}
	return out
}

func epochSign(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("epoch sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyFile := fs.String("key", "", "the operator key in force: Ed25519 seed file (witness accept keygen, or a previous epoch keygen)")
	pqKeyFile := fs.String("pq-key", "", "its ML-DSA-87 seed file, if the operator key in force is hybrid (after Epoch 4)")
	newKey := fs.String("new-key", "", "the new operator Ed25519 seed file (witness epoch keygen); required at Epoch 4")
	newPQKey := fs.String("new-pq-key", "", "the new operator ML-DSA-87 seed file (witness epoch keygen); required at Epoch 4")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *keyFile == "" || fs.NArg() != 1 || (*newKey == "") != (*newPQKey == "") {
		fmt.Fprint(stderr, epochUsage)
		return 2
	}
	path := fs.Arg(0)
	b, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(stderr, "epoch sign: %v\n", err)
		return 2
	}
	x, err := logepoch.ParseBundle(b)
	if err != nil {
		fmt.Fprintf(stderr, "epoch sign: %v\n", err)
		return 2
	}
	op, err := loadHybridKey(*keyFile, *pqKeyFile)
	if err != nil {
		fmt.Fprintf(stderr, "epoch sign: operator key: %v\n", err)
		return 2
	}
	var next *logepoch.HybridKey
	if *newKey != "" {
		k, err := loadHybridKey(*newKey, *newPQKey)
		if err != nil {
			fmt.Fprintf(stderr, "epoch sign: new operator key: %v\n", err)
			return 2
		}
		next = &k
	}
	r := x.Record
	if r.To.Epoch == logepoch.FirstSHA256Epoch && next == nil {
		fmt.Fprintln(stderr, "epoch sign: the Epoch 4 transition rotates the operator key: give --new-key and --new-pq-key (witness epoch keygen)")
		return 2
	}
	fmt.Fprintf(stdout, "Signing the transition from epoch %d (%s, %d records, root %s, key %s)\n  to epoch %d (%s, first leaf %s, key %s).\n",
		r.From.Epoch, r.From.Alg, r.From.Size, r.From.Root, r.From.SignerKey, r.To.Epoch, r.To.Alg, r.To.FirstLeaf, r.To.SignerKey)
	if err := x.Record.Sign(op, next); err != nil {
		fmt.Fprintf(stderr, "epoch sign: %v\n", err)
		return 2
	}
	nb, err := json.MarshalIndent(x, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "epoch sign: %v\n", err)
		return 2
	}
	if err := fsutil.WriteFileAtomic(path, nb, 0o644); err != nil {
		fmt.Fprintf(stderr, "epoch sign: %v\n", err)
		return 2
	}
	fmt.Fprintf(stdout, "Signed by operator key %s: %s\n", x.Record.Operator.Key, path)
	if n := x.Record.NewOperator; n != nil {
		fmt.Fprintf(stdout, "and by the new operator keys: Ed25519 %s, ML-DSA-87 %s\n", n.Key, keyIDHex(n.PQKey))
	}
	return 0
}

// loadHybridKey reads an operator key set: an Ed25519 seed file and, if
// pqPath is set, an ML-DSA-87 seed file.
func loadHybridKey(edPath, pqPath string) (logepoch.HybridKey, error) {
	ed, err := accept.LoadKey(edPath)
	if err != nil {
		return logepoch.HybridKey{}, err
	}
	k := logepoch.HybridKey{Ed25519: ed}
	if pqPath != "" {
		if k.MLDSA87, err = signer.LoadMLDSA87Seed(pqPath); err != nil {
			return logepoch.HybridKey{}, err
		}
	}
	return k, nil
}

func keyIDHex(h string) string {
	k, err := logepoch.ParseMLDSA87PublicKeyHex(h)
	if err != nil {
		return "(malformed)"
	}
	return logepoch.KeyID(k)
}

// ciEnvVars are set by CI systems. Operator keys are never generated there:
// a CI runner is someone else's machine, and its logs and caches outlive the
// job (docs/crypto/KEY-ROTATION-RUNBOOK.md).
var ciEnvVars = []string{"CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "CIRCLECI", "TRAVIS", "JENKINS_URL", "TF_BUILD", "TEAMCITY_VERSION", "DRONE", "WOODPECKER_CI"}

// epochKeygen generates the new operator key set on this device.
func epochKeygen(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("epoch keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "directory for the new key files (created 0700; existing key files are never replaced)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *out == "" || fs.NArg() != 0 {
		fmt.Fprint(stderr, epochUsage)
		return 2
	}
	for _, v := range ciEnvVars {
		if getenv(v) != "" {
			fmt.Fprintf(stderr, "epoch keygen: refusing to generate operator keys in CI (%s is set). Generate them on the operator's own device.\n", v)
			return 2
		}
	}
	k, err := signer.GenerateOperatorKeys(*out)
	if err != nil {
		fmt.Fprintf(stderr, "epoch keygen: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "New operator key set in %s (from the OS random source, getrandom(2)):\n", *out)
	fmt.Fprintf(stdout, "  Ed25519   %s  (%s, public %s)\n", hex.EncodeToString(k.Ed25519), signer.OperatorEd25519Seed, signer.OperatorEd25519Pub)
	fmt.Fprintf(stdout, "  ML-DSA-87 %s  (%s, public %s)\n", logepoch.KeyID(k.MLDSA87), signer.OperatorMLDSA87Seed, signer.OperatorMLDSA87Pub)
	fmt.Fprintln(stdout, "Keep the .seed files where the operator key lives (the USB stick). Publish the .pub files.")
	return 0
}

func epochVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("epoch verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bundlePath := fs.String("bundle", "", "transition bundle")
	prevHead := fs.String("prev-head", "", "the old epoch's final signed head, from your own copy")
	var op, prev, next, newOp hexKeys
	var opPQ, prevPQ, nextPQ, newOpPQ pqKeyFiles
	fs.Var(&op, "operator-pubkey", "trusted operator key (repeatable)")
	fs.Var(&opPQ, "operator-pq-pubkey-file", "trusted operator ML-DSA-87 key file, for a hybrid operator (repeatable)")
	fs.Var(&prev, "prev-pubkey", "old epoch witness key (repeatable)")
	fs.Var(&prevPQ, "prev-pq-pubkey-file", "old epoch witness ML-DSA-87 key file, for an old epoch ≥4 (repeatable)")
	fs.Var(&next, "pubkey", "new epoch witness key (repeatable)")
	fs.Var(&nextPQ, "pq-pubkey-file", "new epoch witness ML-DSA-87 key file (repeatable)")
	fs.Var(&newOp, "new-operator-pubkey", "pin the rotated operator Ed25519 key (optional)")
	fs.Var(&newOpPQ, "new-operator-pq-pubkey-file", "pin the rotated operator ML-DSA-87 key file (optional)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *bundlePath == "" || *prevHead == "" || len(op) == 0 || len(prev) == 0 || len(next) == 0 || len(nextPQ) == 0 || fs.NArg() != 0 ||
		(len(newOp) == 0) != (len(newOpPQ) == 0) {
		fmt.Fprint(stderr, epochUsage)
		return 2
	}
	b, err := os.ReadFile(*bundlePath)
	if err != nil {
		fmt.Fprintf(stderr, "epoch verify: %v\n", err)
		return 2
	}
	hb, err := os.ReadFile(*prevHead)
	if err != nil {
		fmt.Fprintf(stderr, "epoch verify: %v\n", err)
		return 2
	}
	x, err := logepoch.ParseBundle(b)
	if err != nil {
		fmt.Fprintf(stderr, "epoch verify: %v\n", err)
		return 1
	}
	h, err := logepoch.ParseHead(hb)
	if err != nil {
		fmt.Fprintf(stderr, "epoch verify: %v\n", err)
		return 1
	}
	k := logepoch.Keys{Operator: op, OperatorPQ: opPQ,
		Prev: logepoch.Pins{Ed25519: prev, MLDSA87: prevPQ}, New: logepoch.Pins{Ed25519: next, MLDSA87: nextPQ}}
	if len(newOp) > 0 {
		k.NewOperator = &logepoch.Pins{Ed25519: newOp, MLDSA87: newOpPQ}
	}
	if err := logepoch.VerifyBundle(x, h, k); err != nil {
		fmt.Fprintf(stdout, "epoch verify: FAIL: %v\n", err)
		return 1
	}
	r := x.Record
	fmt.Fprintf(stdout, "epoch verify: OK epoch %d (%s, size %d) -> epoch %d (%s), operator %s\n",
		r.From.Epoch, r.From.Alg, r.From.Size, r.To.Epoch, r.To.Alg, r.Operator.Key)
	if n := r.NewOperator; n != nil {
		fmt.Fprintf(stdout, "  operator rotated to Ed25519 %s + ML-DSA-87 %s (hybrid signatures checked)\n", n.Key, keyIDHex(n.PQKey))
	}
	return 0
}
