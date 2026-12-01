package main

import (
	"crypto/ed25519"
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
	"github.com/bigblue-r4/kiss-protocol/internal/store"
	"github.com/bigblue-r4/kiss-protocol/pkg/logepoch"
)

const epochUsage = `Usage: witness epoch <prepare|sign|verify>

A new log epoch from Epoch 4 hashes with SHA-256 instead of BLAKE3. The last
signed head of the old epoch is joined to record 1 of the new log by a signed
transition record (docs/epoch4-migration.md).

  prepare --prev-head HEADFILE --prev-pubkey HEX --out BUNDLE [--pubkey HEX]
        On the witness host, after 'witness init' for the new epoch and its
        first 'witness start': write the unsigned transition bundle.
  sign --key KEYFILE BUNDLE
        On the machine that holds the operator key: sign the record in place.
  verify --bundle BUNDLE --prev-head HEADFILE --operator-pubkey HEX
         --prev-pubkey HEX --pubkey HEX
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
	prevKeys []ed25519.PublicKey
	noPrev   bool
}

func parseInitFlags(args []string) (initEpochFlags, error) {
	var f initEpochFlags
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&f.prevHead, "prev-head", "", "")
	var keys hexKeys
	fs.Var(&keys, "prev-pubkey", "")
	fs.BoolVar(&f.noPrev, "no-prev-epoch", false, "")
	if err := fs.Parse(args); err != nil {
		return f, err
	}
	if fs.NArg() != 0 {
		return f, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	f.prevKeys = keys
	return f, nil
}

// initTransition checks init's epoch flags against p and, for a numbered
// epoch that follows another, returns the data of the new log's record 1.
// nil data: no transition record is written (legacy log, or --no-prev-epoch).
func initTransition(p store.Params, f initEpochFlags) (*logepoch.FirstEntryData, error) {
	if p.Epoch < logepoch.FirstSHA256Epoch {
		if f.prevHead != "" || f.noPrev || len(f.prevKeys) > 0 {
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
	if f.prevHead == "" || len(f.prevKeys) == 0 {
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
	b, err := prepareBundle(cfg.PrimaryDir, key, p, pins, *prevHead, prevKeys, time.Now())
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
func prepareBundle(dir string, key []byte, p store.Params, pins []ed25519.PublicKey, prevHeadPath string, prevKeys []ed25519.PublicKey, now time.Time) ([]byte, error) {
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
	s, err := store.OpenPinned(dir, key, pins)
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
	if x.Head.Signature == "" {
		return nil, errors.New("the newest head is not signed yet: start the witness once so it signs a head, then prepare")
	}
	if len(x.Entries) == 0 || x.Entries[0].Seq != 1 || x.Entries[0].Event != logepoch.TransitionEvent {
		return nil, errors.New("record 1 of this log is not an epoch_transition record: it was not initialized with --prev-head")
	}
	first, err := json.Marshal(x.Entries[0])
	if err != nil {
		return nil, err
	}
	leaves := make([][32]byte, len(x.LeafHashes))
	for i, h := range x.LeafHashes {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != 32 {
			return nil, fmt.Errorf("leaf %d malformed", i)
		}
		copy(leaves[i][:], b)
	}
	proof, err := p.Alg.Prove(leaves, 0)
	if err != nil {
		return nil, err
	}
	leaf0 := p.Alg.HashLeaf(first)
	if leaf0 != leaves[0] {
		return nil, errors.New("record 1 does not hash to leaf 0")
	}
	t := logepoch.Transition{
		Type: logepoch.TransitionType, From: from,
		To:        logepoch.To{Epoch: p.Epoch, Alg: p.Alg.String(), FirstLeaf: hex.EncodeToString(leaf0[:]), SignerKey: x.Head.SignerKey},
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
		out[i] = hex.EncodeToString(h[:])
	}
	return out
}

func epochSign(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("epoch sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyFile := fs.String("key", "", "operator key file (witness accept keygen)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *keyFile == "" || fs.NArg() != 1 {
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
	priv, err := accept.LoadKey(*keyFile)
	if err != nil {
		fmt.Fprintf(stderr, "epoch sign: operator key: %v\n", err)
		return 2
	}
	r := x.Record
	fmt.Fprintf(stdout, "Signing the transition from epoch %d (%s, %d records, root %s, key %s)\n  to epoch %d (%s, first leaf %s, key %s).\n",
		r.From.Epoch, r.From.Alg, r.From.Size, r.From.Root, r.From.SignerKey, r.To.Epoch, r.To.Alg, r.To.FirstLeaf, r.To.SignerKey)
	if err := x.Record.Sign(priv); err != nil {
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
	fmt.Fprintf(stdout, "Signed by operator key %s: %s\n", x.Record.OperatorKey, path)
	return 0
}

func epochVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("epoch verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bundlePath := fs.String("bundle", "", "transition bundle")
	prevHead := fs.String("prev-head", "", "the old epoch's final signed head, from your own copy")
	var op, prev, next hexKeys
	fs.Var(&op, "operator-pubkey", "trusted operator key (repeatable)")
	fs.Var(&prev, "prev-pubkey", "old epoch witness key (repeatable)")
	fs.Var(&next, "pubkey", "new epoch witness key (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *bundlePath == "" || *prevHead == "" || len(op) == 0 || len(prev) == 0 || len(next) == 0 || fs.NArg() != 0 {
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
	if err := logepoch.VerifyBundle(x, h, logepoch.Keys{Operator: op, Prev: prev, New: next}); err != nil {
		fmt.Fprintf(stdout, "epoch verify: FAIL: %v\n", err)
		return 1
	}
	r := x.Record
	fmt.Fprintf(stdout, "epoch verify: OK epoch %d (%s, size %d) -> epoch %d (%s), operator %s\n",
		r.From.Epoch, r.From.Alg, r.From.Size, r.To.Epoch, r.To.Alg, r.OperatorKey)
	return 0
}
