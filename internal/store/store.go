// Package store implements the primary encrypted, append-only Merkle log.
//
// Each entry is encrypted with AES-256-GCM and stored as a framed record
// (4-byte big-endian length prefix). Separately, a tree head file holds the
// current Merkle root and a MAC over (size || root), which catches any
// tampering with the tree head itself, and an ed25519 signature when a signer
// is configured.
//
// A log has fixed epoch parameters (Params): legacy logs (epochs 1–5) hash
// with BLAKE3 and keep the original head format; from Epoch 6 the tree is
// SHA-256, and the head records its epoch and algorithm and is signed and
// MAC'd over them (HMAC-SHA-256). See pkg/logepoch.
//
// The Merkle tree is rebuilt from the decrypted leaf data on Open, so an
// attacker who rewrites encrypted records without also rewriting the tree
// head is detected on startup. An attacker who rewrites the tree head is
// detected by the MAC.
package store

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"lukechampine.com/blake3"

	"github.com/bigblue-r4/kiss-protocol/internal/encrypt"
	"github.com/bigblue-r4/kiss-protocol/internal/fsutil"
	"github.com/bigblue-r4/kiss-protocol/internal/merkle"
	"github.com/bigblue-r4/kiss-protocol/internal/signer"

	"filippo.io/mldsa"
	"github.com/bigblue-r4/kiss-protocol/pkg/logepoch"
)

const (
	logFilename      = "witness.log"
	treeHeadFilename = "tree-head.json"
)

// Entry is one log record. PrevHash is accepted on decode for v1 backward
// compatibility but is not written by v2.
type Entry struct {
	Seq       uint64          `json:"seq"`
	Timestamp time.Time       `json:"ts"`
	Level     string          `json:"level"`
	Event     string          `json:"event"`
	Source    string          `json:"source"`
	Data      json.RawMessage `json:"data,omitempty"`
}

// ErrMissingTreeHead reports a log that has entries but no tree-head.json. The
// head is what makes a truncated or edited log detectable, so its absence is
// treated as tampering, not as a fresh store.
// syncLog forces appended log bytes to disk. A variable so tests can check
// that it runs before the head is written.
var syncLog = (*os.File).Sync

var ErrMissingTreeHead = errors.New("tree head missing for a non-empty log: the head file was removed (log may have been truncated)")

// ErrUnexpectedSigner reports a tree head signed by a key other than the
// witness's own signer or a key the operator trusts. The signer_key the head
// file names is attacker-writable, so when the store is opened with a signer
// the signature must come from that signer or from the trust allowlist passed
// to OpenTrusting (which is how a key rotation keeps opening the old head).
var ErrUnexpectedSigner = errors.New("tree head signed by a key that is neither this witness's signer nor in the trust allowlist: the head may have been forged")

// ErrHeadNotSigned reports a missing signature when verification pins are required.
var ErrHeadNotSigned = errors.New("tree head is not signed")

// TreeHead is the Merkle log head stored at tree-head.json. Legacy heads
// (epochs 1–5) have no v, epoch or alg and are byte-for-byte the original
// format: root is BLAKE3, mac is BLAKE3-keyed(machineKey, size_be8 || root),
// sig is Ed25519 over size_be8 || root. From Epoch 6 (v 2) root is SHA-256,
// and mac and sig cover logepoch.SigInputV2 (epoch, alg, size, root); mac is
// HMAC-SHA-256 with the machine key.
type TreeHead = logepoch.Head

// Store is an encrypted, append-only Merkle log.
type Store struct {
	mu  sync.Mutex
	dir string
	key []byte
	s   signer.Signer // nil → MAC-only heads (Phase 1)
	p   Params        // fixed for the log's life
	// trusted: other keys whose heads are accepted when s is set (see OpenTrusting).
	trusted logepoch.Pins
	pinned  logepoch.Pins
	// unsignedHead: opened with a signer, but the stored head carried no
	// signature (see OpenedWithUnsignedHead).
	unsignedHead bool
	recovered    Recovery
	readOnly     bool      // opened by OpenPinned: never writes
	uncovered    Uncovered // OpenPinned: what follows the covered records
	last         Entry     // the newest record, for Last
	hasLast      bool
	seq          uint64
	leaves       []merkle.Hash
	f            *os.File
}

// Open opens or creates the log at dir/witness.log.
// s is the signer used to authenticate tree heads. Pass nil to use the
// Phase 1 BLAKE3-keyed MAC only (acceptable for read-only opens or testing).
// If existing entries are present it rebuilds the Merkle tree and verifies
// the stored tree head. Returns an error if integrity fails.
//
// Open is for legacy logs (Params Legacy): it refuses a log whose head
// records an epoch (ErrEpochMismatch). Use OpenEpoch for Epoch 6 and later.
func Open(dir string, key []byte, s signer.Signer) (*Store, error) {
	return OpenTrusting(dir, key, s, nil)
}

// OpenTrusting is Open for a store whose head may be signed by a key other
// than s: the keys in trusted (the operator's trust allowlist). After a key
// rotation the existing head is signed by the old key; with the old key
// trusted it opens, and the next Append signs with s. Ignored when s is nil.
func OpenTrusting(dir string, key []byte, s signer.Signer, trusted []ed25519.PublicKey) (*Store, error) {
	return openStore(dir, key, s, logepoch.EdPins(trusted), logepoch.Pins{}, Legacy)
}

// OpenEpoch is OpenTrusting for a log with declared parameters p. A new
// (empty) log is created with p; an existing log must already have p
// (ErrEpochMismatch otherwise). p is checked first: BLAKE3 only for
// epochs ≤3, SHA-256 from Epoch 6.
func OpenEpoch(dir string, key []byte, s signer.Signer, trusted []ed25519.PublicKey, p Params) (*Store, error) {
	return OpenEpochKeys(dir, key, s, logepoch.EdPins(trusted), p)
}

// ErrNeedHybridSigner: an Epoch 6 log signs every head with Ed25519 and
// ML-DSA-87, so a signer for it must also be a signer.PQ (signer.Hybrid).
var ErrNeedHybridSigner = errors.New("store: an Epoch 6 log is signed with Ed25519 and ML-DSA-87: the signer has no ML-DSA-87 key")

// OpenEpochKeys is OpenEpoch with trusted keys that may include ML-DSA-87
// keys (for an Epoch 6 head signed by a key other than s). For an Epoch 6
// log a non-nil s must be hybrid (ErrNeedHybridSigner).
func OpenEpochKeys(dir string, key []byte, s signer.Signer, trusted logepoch.Pins, p Params) (*Store, error) {
	if err := p.Check(); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	if s != nil && !p.legacy() {
		if _, ok := s.(signer.PQ); !ok {
			return nil, ErrNeedHybridSigner
		}
	}
	return openStore(dir, key, s, trusted, logepoch.Pins{}, p)
}

// OpenPinned opens the log read-only for verification (verify, prove, audit).
// Non-empty pins require a signed head from one of those keys; empty pins
// check the MAC and any signature as Open(dir, key, nil) does.
//
// It never changes the files, so it is safe while the witness daemon is
// appending. It reads the head first and then the log, and verifies the
// records the head covers. Records after them (appended since the head was
// read, or an interrupted write) are not verified and not moved: they are
// reported by Uncovered. Only the daemon's Open moves a crash tail aside. The
// returned store cannot Append.
func OpenPinned(dir string, key []byte, pinned []ed25519.PublicKey) (*Store, error) {
	return OpenPinnedKeys(dir, key, logepoch.EdPins(pinned))
}

// OpenPinnedKeys is OpenPinned with pins that may include ML-DSA-87 keys. An
// Epoch 6 log opened with Ed25519 pins only does not verify: its heads need
// both keys pinned.
func OpenPinnedKeys(dir string, key []byte, pinned logepoch.Pins) (*Store, error) {
	v, err := readCommitted(dir, key, pinned)
	if err != nil {
		return nil, fmt.Errorf("store: tree head integrity: %w", err)
	}
	st := &Store{dir: dir, key: key, p: v.params, pinned: pinned, readOnly: true, uncovered: v.uncovered, leaves: v.leaves}
	if n := len(v.entries); n > 0 {
		st.last, st.hasLast, st.seq = v.entries[n-1], true, v.entries[n-1].Seq
	}
	return st, nil
}

// readOnlyAttempts bounds the retries when the head covers more records than
// the log read after it holds (the daemon replacing a crash tail at start).
const readOnlyAttempts = 5

// committedLog is the log as covered by its stored head.
type committedLog struct {
	params    Params // from the stored head; zero for a log with no head
	entries   []Entry
	leaves    []merkle.Hash
	uncovered Uncovered
}

// readCommitted reads the stored head, then the log, and verifies the head
// against the records it covers. Reading the head first is what makes this
// safe beside a running writer: records reach the log before the head that
// covers them, so the log read afterwards holds at least head.Size records,
// and those can no longer change.
func readCommitted(dir string, key []byte, pinned logepoch.Pins) (committedLog, error) {
	path := filepath.Join(dir, logFilename)
	var lastErr error
	for i := 0; i < readOnlyAttempts; i++ {
		if i > 0 {
			time.Sleep(50 * time.Millisecond)
		}
		head, headErr := readStoredHead(dir)
		if headErr != nil && !os.IsNotExist(headErr) {
			return committedLog{}, headErr
		}
		entries, ends, _, size, err := readLog(path, key)
		if err != nil {
			return committedLog{}, err
		}
		if os.IsNotExist(headErr) {
			// No head: fine for an empty log only (verifyTreeHead says why).
			if len(entries) > 0 {
				lastErr = ErrMissingTreeHead
				continue
			}
			if err := verifyTreeHead(dir, key, nil, logepoch.Pins{}, pinned, nil); err != nil {
				return committedLog{}, err
			}
			return committedLog{uncovered: Uncovered{Bytes: size}}, nil
		}
		p, err := HeadParams(head)
		if err != nil {
			return committedLog{}, fmt.Errorf("tree head: %w", err)
		}
		if uint64(len(entries)) < head.Size {
			lastErr = fmt.Errorf("tree head size mismatch: stored %d, log has %d", head.Size, len(entries))
			continue
		}
		entries = entries[:head.Size]
		leaves := make([]merkle.Hash, len(entries))
		for j, e := range entries {
			leaves[j] = leafHash(p.Alg, e)
		}
		if err := checkTreeHead(head, key, nil, logepoch.Pins{}, pinned, leaves); err != nil {
			return committedLog{}, err
		}
		var cut int64
		if len(entries) > 0 {
			cut = ends[len(entries)-1]
		}
		u := Uncovered{Records: len(ends) - len(entries), Bytes: size - cut}
		return committedLog{params: p, entries: entries, leaves: leaves, uncovered: u}, nil
	}
	return committedLog{}, lastErr
}

// Uncovered describes what a read-only open found after the records the
// stored head covers: records the daemon appended after the head was read, or
// the tail of an interrupted write. Nothing there is verified.
type Uncovered struct {
	Records int   // complete, readable records
	Bytes   int64 // all bytes after the covered records, those included
}

func openStore(dir string, key []byte, s signer.Signer, trusted, pinned logepoch.Pins, p Params) (*Store, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	// The stored head records the log's parameters (a v1 head: legacy). They
	// must be the declared ones before any leaf is hashed: hashing an Epoch 6
	// log with BLAKE3, or the reverse, would only show up as a root mismatch.
	if h, err := readStoredHead(dir); err == nil {
		got, err := HeadParams(h)
		if err != nil {
			return nil, fmt.Errorf("store: tree head: %w", err)
		}
		if !p.matches(got) {
			return nil, fmt.Errorf("%w: the log is %s, opened as %s", ErrEpochMismatch, got, p)
		}
	}

	path := filepath.Join(dir, logFilename)
	entries, ends, frames, size, err := readLog(path, key)
	if err != nil {
		return nil, fmt.Errorf("store: read existing log: %w", err)
	}

	// Rebuild Merkle tree from decrypted entry data.
	leaves := make([]merkle.Hash, len(entries))
	for i, e := range entries {
		leaves[i] = leafHash(p.Alg, e)
	}

	// A crash between writing a record and writing its head leaves exactly one
	// complete record the head does not cover yet. Verify the head against
	// the records it does cover; the extra one is moved aside below, never
	// signed (signing it would let anyone with the machine key get a forged
	// record signed by restarting the witness).
	committed := len(leaves)
	if len(leaves) > 0 || pinsSet(pinned) {
		if h, err := readStoredHead(dir); err == nil && h.Size >= 1 && h.Size+1 == uint64(len(leaves)) {
			committed = int(h.Size)
		}
		if err := verifyTreeHead(dir, key, s, trusted, pinned, leaves[:committed]); err != nil {
			return nil, fmt.Errorf("store: tree head integrity: %w", err)
		}
	}

	// Anything after the last committed record is a crash tail: a half-written
	// record, or the one uncommitted record above. Left in place it would sit
	// in front of every later write and make the log unreadable, so it is
	// moved to a quarantine file (kept for inspection) and reported.
	var cut int64
	if committed > 0 {
		cut = ends[committed-1]
	}
	// Only a true crash tail is moved: after the cut there may be the one
	// uncommitted record and/or a partial frame, nothing else. Complete records
	// that fail to decrypt (a wrong key, corruption) are never moved here.
	lastGood := cut
	if len(ends) > 0 {
		lastGood = ends[len(ends)-1]
	}
	var rec Recovery
	if size > cut && frames == lastGood {
		q, err := quarantineTail(path, cut, size)
		if err != nil {
			return nil, fmt.Errorf("store: recover crash tail: %w", err)
		}
		rec = Recovery{Bytes: size - cut, UncommittedRecords: len(leaves) - committed, QuarantineFile: q}
		entries, leaves = entries[:committed], leaves[:committed]
	}
	if committed < len(leaves) {
		// Not a clean crash tail: the head must cover every record.
		if err := verifyTreeHead(dir, key, s, trusted, pinned, leaves); err != nil {
			return nil, fmt.Errorf("store: tree head integrity: %w", err)
		}
	}

	var seq uint64
	var last Entry
	if len(entries) > 0 {
		last = entries[len(entries)-1]
		seq = last.Seq
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}

	unsigned := false
	if s != nil && len(leaves) > 0 {
		if head, err := readStoredHead(dir); err == nil && head.Signature == "" {
			unsigned = true
		}
	}

	return &Store{dir: dir, key: key, s: s, p: p, trusted: trusted, pinned: pinned, unsignedHead: unsigned, recovered: rec, last: last, hasLast: len(entries) > 0, seq: seq, leaves: leaves, f: f}, nil
}

// Params returns the log's epoch parameters (for OpenPinned, those its head
// records; zero for a read-only open of a log with no head).
func (s *Store) Params() Params { return s.p }

// Recovery describes a crash tail removed from the log when it was opened.
type Recovery struct {
	Bytes              int64  // bytes moved out of witness.log
	UncommittedRecords int    // complete records the head did not yet cover (0 or 1)
	QuarantineFile     string // where the bytes were moved; never deleted
}

// Last returns the newest record in the log (false when the log is empty).
func (s *Store) Last() (Entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last, s.hasLast
}

// Uncovered reports what OpenPinned found after the records the head covers
// (zero for Open, which moves a crash tail aside instead; see Recovered).
func (s *Store) Uncovered() Uncovered { return s.uncovered }

// Recovered reports a crash tail found and moved aside by Open (zero if none).
// The caller should record it: the log is intact up to its signed head, and
// the quarantined bytes are evidence of the interrupted write.
func (s *Store) Recovered() Recovery { return s.recovered }

// RootAt returns the hex Merkle root of the first size records: the root the
// log had when it was that long. An append-only log's root at an earlier
// published size must equal the root published then.
func (s *Store) RootAt(size uint64) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if size > uint64(len(s.leaves)) {
		return "", fmt.Errorf("store: size %d exceeds log size %d", size, len(s.leaves))
	}
	root := s.p.Alg.Root(s.leaves[:size])
	return hex.EncodeToString(root[:]), nil
}

// LeafCount returns the number of records (Merkle leaves) in the log.
func (s *Store) LeafCount() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return uint64(len(s.leaves))
}

// LeafAt returns the Merkle leaf hash of record i (false if i is out of range).
func (s *Store) LeafAt(i uint64) (merkle.Hash, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i >= uint64(len(s.leaves)) {
		return nil, false
	}
	return append(merkle.Hash(nil), s.leaves[i]...), true
}

// LeafSize is the length of one of the log's leaf hashes (0 when a
// read-only open found no head yet).
func (s *Store) LeafSize() int {
	if !s.p.Alg.Valid() {
		return 0
	}
	return s.p.Alg.Size()
}

// LeavesFrom returns a copy of the leaf hashes from index from to the end.
// Leaf hashes are computable from plaintext records only; they reveal no
// record content, so they can be published for off-host continuity checks.
func (s *Store) LeavesFrom(from uint64) []merkle.Hash {
	s.mu.Lock()
	defer s.mu.Unlock()
	if from >= uint64(len(s.leaves)) {
		return nil
	}
	out := make([]merkle.Hash, len(s.leaves)-int(from))
	for i, l := range s.leaves[from:] {
		out[i] = append(merkle.Hash(nil), l...) // deep: callers may write to it
	}
	return out
}

// OpenedWithUnsignedHead reports that the store was opened with a signer but
// the stored head had no signature. That is expected once, when signing is
// first configured for an existing log; otherwise someone stripped the
// signature to get around the signer check. Either way the caller should
// record it. The next Append signs the head again.
func (s *Store) OpenedWithUnsignedHead() bool {
	return s.unsignedHead
}

// Append encrypts and appends a new entry to the log, then updates the tree head.
func (s *Store) Append(level, event, source string, data interface{}) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readOnly {
		return errors.New("store: opened read-only for verification")
	}

	s.seq++
	// Sanitize string fields to valid UTF-8 so json.Marshal produces a stable
	// byte sequence. Without this, invalid bytes (e.g. \xbd) are replaced with
	// the � JSON escape on the first marshal but output as literal UTF-8
	// after an unmarshal→remarshal cycle, causing a leaf-hash mismatch.
	e := Entry{
		Seq:       s.seq,
		Timestamp: time.Now().UTC(),
		Level:     strings.ToValidUTF8(level, "\xef\xbf\xbd"),
		Event:     strings.ToValidUTF8(event, "\xef\xbf\xbd"),
		Source:    strings.ToValidUTF8(source, "\xef\xbf\xbd"),
	}
	if data != nil {
		b, err := json.Marshal(data)
		if err != nil {
			return err
		}
		e.Data = json.RawMessage(b)
	}

	plain, err := json.Marshal(e)
	if err != nil {
		return err
	}
	sealed, err := encrypt.Seal(plain, s.key)
	if err != nil {
		return err
	}

	// One write per record: length prefix and record together, so an
	// interrupted write leaves at most one partial frame at the end (which
	// Open recovers), never a length without its record.
	frame := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(sealed)), uint32(len(sealed)))
	frame = append(frame, sealed...)
	if _, err := s.f.Write(frame); err != nil {
		return err
	}
	// The record must be on disk before a head that covers it. Without this
	// sync a power cut can persist the new head but not the appended bytes
	// (ext4 flushes a rename-replaced file early; a plain append can still
	// sit in the page cache). The log is then behind its own head, Open
	// reports "log tampered", and the witness never starts again. Seen on
	// a real power cut 2026-11-19: 83639 records on disk, head said 83641.
	if err := syncLog(s.f); err != nil {
		return fmt.Errorf("store: sync log: %w", err)
	}

	s.leaves = append(s.leaves, leafHash(s.p.Alg, e))
	s.last, s.hasLast = e, true
	return writeTreeHead(s.dir, s.key, s.s, s.p, s.leaves)
}

// Close flushes and closes the log.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return nil
	}
	_ = s.f.Sync()
	return s.f.Close()
}

// Path returns the log file path.
func (s *Store) Path() string {
	return filepath.Join(s.dir, logFilename)
}

// Head returns the current tree head (unsigned; with the log's epoch and
// algorithm when it is not a legacy log).
func (s *Store) Head() TreeHead {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.p.Alg.Valid() {
		return TreeHead{} // read-only open of a log with no head
	}
	root := s.p.Alg.Root(s.leaves)
	h := TreeHead{
		Size:      uint64(len(s.leaves)),
		Root:      hex.EncodeToString(root[:]),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}
	setParams(&h, s.p)
	return h
}

// setParams records non-legacy parameters in a head (v2).
func setParams(h *TreeHead, p Params) {
	if !p.legacy() {
		h.V, h.Epoch, h.Alg = logepoch.HeadV2, p.Epoch, p.Alg.String()
	}
}

// VerifyIntegrity decrypts all entries, rebuilds the Merkle tree, and checks
// the stored tree head. Returns the number of verified leaves and any error.
//
// On a read-only store (OpenPinned) it reads the head and log again the same
// safe way and checks the records the head now covers.
func (s *Store) VerifyIntegrity() (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.readOnly {
		v, err := readCommitted(s.dir, s.key, s.pinned)
		if err != nil {
			return 0, err
		}
		return uint64(len(v.leaves)), nil
	}

	entries, err := ReadAll(s.dir, s.key)
	if err != nil {
		return 0, err
	}
	leaves := make([]merkle.Hash, len(entries))
	for i, e := range entries {
		leaves[i] = leafHash(s.p.Alg, e)
	}
	if len(leaves) == 0 && !pinsSet(s.pinned) {
		return 0, nil
	}
	if err := verifyTreeHead(s.dir, s.key, s.s, s.trusted, s.pinned, leaves); err != nil {
		return 0, err
	}
	if h, err := readStoredHead(s.dir); err == nil {
		if got, err := HeadParams(h); err != nil || !s.p.matches(got) {
			return 0, fmt.Errorf("%w: head changed to %s while open as %s", ErrEpochMismatch, got, s.p)
		}
	}
	return uint64(len(leaves)), nil
}

// InclusionProof returns an inclusion proof for the entry at the given
// 0-based leaf index, along with the entry itself. The proof is under the
// log's own algorithm (Params().Alg).
func (s *Store) InclusionProof(index uint64) (merkle.Proof, Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries, err := ReadAll(s.dir, s.key)
	if err != nil {
		return merkle.Proof{}, Entry{}, err
	}
	// Prove against the records this store holds (for OpenPinned, those the
	// head covered), not any appended since, so the proof matches Head.
	if len(entries) > len(s.leaves) {
		entries = entries[:len(s.leaves)]
	}
	if index >= uint64(len(entries)) {
		return merkle.Proof{}, Entry{}, fmt.Errorf("index %d out of range (log has %d entries)", index, len(entries))
	}
	leaves := make([]merkle.Hash, len(entries))
	for i, e := range entries {
		leaves[i] = leafHash(s.p.Alg, e)
	}
	proof, err := s.p.Alg.Prove(leaves, index)
	if err != nil {
		return merkle.Proof{}, Entry{}, err
	}
	return proof, entries[index], nil
}

// ReadAll decrypts and returns all entries from dir/witness.log.
// Entries with an unrecognised prev_hash field (v1 format) are decoded
// normally — the field is simply ignored by the v2 struct.
func ReadAll(dir string, key []byte) ([]Entry, error) {
	entries, _, _, _, err := readLog(filepath.Join(dir, logFilename), key)
	return entries, err
}

// readLog is ReadAll that also reports, for each returned entry, the byte
// offset just past its frame; frames, the offset just past the last complete
// frame (decryptable or not); and the file size. Bytes past frames are a
// partial (torn) write.
func readLog(path string, key []byte) (entries []Entry, ends []int64, frames, size int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, 0, 0, nil
		}
		return nil, nil, 0, 0, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil {
		size = fi.Size()
	}

	var off int64
	for {
		var lenBuf [4]byte
		if _, err := io.ReadFull(f, lenBuf[:]); err != nil {
			break
		}
		length := binary.BigEndian.Uint32(lenBuf[:])
		if length == 0 || length > 64<<20 {
			break
		}
		sealed := make([]byte, length)
		if _, err := io.ReadFull(f, sealed); err != nil {
			break
		}
		off += 4 + int64(length)
		plain, err := encrypt.Open(sealed, key)
		if err != nil {
			continue
		}
		var e Entry
		if err := json.Unmarshal(plain, &e); err != nil {
			continue
		}
		entries = append(entries, e)
		ends = append(ends, off)
	}
	return entries, ends, off, size, nil
}

// quarantineTail copies bytes [from, to) of the log to a new file beside it,
// then truncates the log to from. Returns the quarantine file's path.
func quarantineTail(path string, from, to int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	tail := make([]byte, to-from)
	_, err = f.ReadAt(tail, from)
	_ = f.Close()
	if err != nil {
		return "", err
	}
	q := fmt.Sprintf("%s.crash-tail-%d", path, time.Now().UnixNano())
	if err := os.WriteFile(q, tail, 0600); err != nil {
		return "", err
	}
	return q, os.Truncate(path, from)
}

// leafHash returns the Merkle leaf hash for an entry under the log's
// algorithm. It hashes the canonical JSON encoding of the entry so that the
// hash is computable from plaintext — no encryption key required to verify
// the tree.
func leafHash(a merkle.Alg, e Entry) merkle.Hash {
	b, _ := json.Marshal(e)
	return a.HashLeaf(b)
}

// writeTreeHead atomically writes the tree head file for a log of params p.
// If s is non-nil, an ed25519 signature is included alongside the MAC.
// prevRoot is the root of the previous tree head, enabling the enforcer and
// the audit command to verify head chain continuity without re-reading the log.
func writeTreeHead(dir string, key []byte, s signer.Signer, p Params, leaves []merkle.Hash) error {
	root := p.Alg.Root(leaves)

	// Read the previous tree head's root for chain linkage.
	prevRoot := ""
	if existing, err := readStoredHead(dir); err == nil && existing.Root != "" {
		prevRoot = existing.Root
	}

	head := TreeHead{
		Size:      uint64(len(leaves)),
		Root:      hex.EncodeToString(root[:]),
		PrevRoot:  prevRoot,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}
	setParams(&head, p)
	mac := computeMAC(key, head, root)
	head.MAC = hex.EncodeToString(mac)
	if !p.legacy() {
		head.MACAlg = logepoch.MACAlgFor(head.Alg)
	}

	if s != nil {
		msg := head.SigInput(root)
		sig, err := s.Sign(msg)
		if err != nil {
			return fmt.Errorf("sign tree head: %w", err)
		}
		head.Signature = hex.EncodeToString(sig)
		head.SignerKey = hex.EncodeToString(s.PublicKey())
		if !p.legacy() {
			// Epoch 6: both signatures, over the same message, or none.
			pq, ok := s.(signer.PQ)
			if !ok {
				return ErrNeedHybridSigner
			}
			pqSig, err := pq.SignPQ(msg, logepoch.MLDSAContextHead)
			if err != nil {
				return fmt.Errorf("sign tree head (ML-DSA-87): %w", err)
			}
			head.SigAlg = logepoch.SigAlgEd25519
			head.PQSigAlg = logepoch.PQSigAlgMLDSA87
			head.PQSignature = hex.EncodeToString(pqSig)
			head.PQSignerKey = hex.EncodeToString(pq.PQPublicKey().Bytes())
		}
	}

	data, err := json.MarshalIndent(head, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(filepath.Join(dir, treeHeadFilename), data, 0600)
}

// verifyTreeHead reads tree-head.json and checks it against the given leaf set
// (hashed under the head's own parameters by the caller). Always verifies the MAC. If a Signature field is present, also verifies
// the ed25519 signature. If s is non-nil the signature must be s's own or from
// a key in trusted: the signer_key in the file is attacker-writable, so it is
// only taken at its word when no signer is available to pin to. If s is
// non-nil and no sig is present, it does not fail (allows Phase 1 → Phase 2
// transition without a re-init); Open reports it through OpenedWithUnsignedHead.
// Non-empty pinned keys instead require a signature from that set, even without s.
func verifyTreeHead(dir string, key []byte, s signer.Signer, trusted, pinned logepoch.Pins, leaves []merkle.Hash) (verifyErr error) {
	data, err := os.ReadFile(filepath.Join(dir, treeHeadFilename))
	if err != nil {
		if os.IsNotExist(err) {
			if pinsSet(pinned) && len(leaves) == 0 {
				return fmt.Errorf("%w (head key <missing>, pinned keys %x)", ErrHeadNotSigned, pinned.Ed25519)
			}
			if len(leaves) == 0 {
				return nil // a new, empty store: the head is created on first Append
			}
			// Every log in this format has had a head since the Merkle log was
			// introduced, and Append writes it with every entry. A log with entries
			// and no head means the head was removed — which, without this check,
			// also let a truncated log verify cleanly.
			return ErrMissingTreeHead
		}
		return err
	}
	var head TreeHead
	if err := json.Unmarshal(data, &head); err != nil {
		return fmt.Errorf("parse tree head: %w", err)
	}
	return checkTreeHead(head, key, s, trusted, pinned, leaves)
}

// checkTreeHead checks head against leaves: root, size, MAC, and signature
// (with the signer rules of verifyTreeHead). An Epoch 6 head's signature is
// two signatures, Ed25519 and ML-DSA-87; each signer key passes the same
// rule (pinned, or this witness's own or trusted), and both must verify.
func checkTreeHead(head TreeHead, key []byte, s signer.Signer, trusted, pinned logepoch.Pins, leaves []merkle.Hash) (verifyErr error) {
	if pinsSet(pinned) {
		defer func() {
			if verifyErr != nil {
				verifyErr = fmt.Errorf("%w (head key %q, pinned keys %x)", verifyErr, head.SignerKey, pinned.Ed25519)
			}
		}()
	}

	p, err := HeadParams(head)
	if err != nil {
		return fmt.Errorf("tree head: %w", err)
	}
	root := p.Alg.Root(leaves)
	storedRoot, err := hex.DecodeString(head.Root)
	if err != nil || len(storedRoot) != p.Alg.Size() {
		return errors.New("tree head: malformed root")
	}
	if !bytes.Equal(root, storedRoot) {
		return fmt.Errorf("tree head root mismatch: log tampered (stored %s, computed %s)",
			head.Root, hex.EncodeToString(root))
	}
	if head.Size != uint64(len(leaves)) {
		return fmt.Errorf("tree head size mismatch: stored %d, log has %d", head.Size, len(leaves))
	}

	expected := computeMAC(key, head, root)
	storedMAC, err := hex.DecodeString(head.MAC)
	if err != nil || len(storedMAC) != len(expected) {
		return errors.New("tree head: malformed MAC")
	}
	if !macEqual(expected, storedMAC) {
		return errors.New("tree head MAC failed — tree head may have been tampered")
	}

	if pinsSet(pinned) && !head.Signed() {
		return ErrHeadNotSigned
	}
	if !head.Signed() {
		return nil
	}

	edOK := func(pub ed25519.PublicKey) bool {
		if pinsSet(pinned) && !keyAccepted(pub, nil, pinned.Ed25519) {
			return false
		}
		return s == nil || keyAccepted(pub, s.PublicKey(), trusted.Ed25519)
	}
	pqOK := func(pub *mldsa.PublicKey) bool {
		if pinsSet(pinned) && !pqKeyAccepted(pub, nil, pinned.MLDSA87) {
			return false
		}
		if s == nil {
			return true
		}
		var own *mldsa.PublicKey
		if pq, ok := s.(signer.PQ); ok {
			own = pq.PQPublicKey()
		}
		return pqKeyAccepted(pub, own, trusted.MLDSA87)
	}
	if head.Legacy() {
		// Legacy heads: Ed25519 only, the rules unchanged.
		rawSig, err := hex.DecodeString(head.Signature)
		if err != nil || len(rawSig) != ed25519.SignatureSize {
			return errors.New("tree head: malformed signature")
		}
		pubBytes, err := hex.DecodeString(head.SignerKey)
		if err != nil || len(pubBytes) != ed25519.PublicKeySize {
			return errors.New("tree head: malformed signer_key")
		}
		if pinsSet(pinned) && !keyAccepted(pubBytes, nil, pinned.Ed25519) {
			return ErrUnexpectedSigner
		}
		if s != nil && !keyAccepted(pubBytes, s.PublicKey(), trusted.Ed25519) {
			return fmt.Errorf("%w (head key %s, this witness's key %s)",
				ErrUnexpectedSigner, head.SignerKey, hex.EncodeToString(s.PublicKey()))
		}
		if !ed25519.Verify(ed25519.PublicKey(pubBytes), head.SigInput(root), rawSig) {
			return errors.New("tree head signature verification failed")
		}
		return nil
	}
	pub, _ := hex.DecodeString(head.SignerKey)
	if len(pub) == ed25519.PublicKeySize && !edOK(pub) {
		if s != nil {
			return fmt.Errorf("%w (head key %s, this witness's key %s)", ErrUnexpectedSigner, head.SignerKey, hex.EncodeToString(s.PublicKey()))
		}
		return ErrUnexpectedSigner
	}
	if _, err := head.VerifyWith(edOK, pqOK); err != nil {
		if errors.Is(err, logepoch.ErrKeyNotPinned) {
			return fmt.Errorf("%w: %w", ErrUnexpectedSigner, err)
		}
		return fmt.Errorf("tree head signature verification failed: %w", err)
	}
	return nil
}

// pinsSet reports whether a verifier pinned any key.
func pinsSet(p logepoch.Pins) bool { return len(p.Ed25519) > 0 || len(p.MLDSA87) > 0 }

// pqKeyAccepted is keyAccepted for ML-DSA-87 keys.
func pqKeyAccepted(pub, own *mldsa.PublicKey, trusted []*mldsa.PublicKey) bool {
	if pub == nil {
		return false
	}
	if own != nil && own.Equal(pub) {
		return true
	}
	for _, k := range trusted {
		if k != nil && k.Equal(pub) {
			return true
		}
	}
	return false
}

// keyAccepted reports whether a head signed by pub may be trusted: it is the
// witness's own key or one the operator listed.
func keyAccepted(pub, own []byte, trusted []ed25519.PublicKey) bool {
	if bytes.Equal(pub, own) {
		return true
	}
	for _, k := range trusted {
		if bytes.Equal(pub, k) {
			return true
		}
	}
	return false
}

// computeMAC returns the head MAC under the machine key: for a legacy head
// BLAKE3-keyed(key, size_be8 || root), unchanged; for a v2 head HMAC over
// logepoch.SigInputV2(...) with the profile's SHA-2 function (HMAC-SHA-256
// for sha-256, HMAC-SHA-384 for sha-384: logepoch.MACAlgFor), so the MAC also
// binds the epoch and algorithm. h's size and parameter fields select the
// input.
func computeMAC(key []byte, h TreeHead, root []byte) []byte {
	if h.Legacy() {
		m := blake3.New(32, key)
		// blake3's Write never returns an error; discard explicitly.
		_, _ = m.Write(logepoch.SigInputV1(h.Size, root))
		return m.Sum(nil)
	}
	nh := sha256.New
	if h.Alg == logepoch.AlgSHA384 {
		nh = sha512.New384
	}
	m := hmac.New(nh, key)
	_, _ = m.Write(h.SigInput(root))
	return m.Sum(nil)
}

// readStoredHead reads the on-disk tree-head.json without verifying it.
// Used only to extract PrevRoot for linkage before overwriting.
func readStoredHead(dir string) (TreeHead, error) {
	data, err := os.ReadFile(filepath.Join(dir, treeHeadFilename))
	if err != nil {
		return TreeHead{}, err
	}
	var h TreeHead
	return h, json.Unmarshal(data, &h)
}

// macEqual is a constant-time comparison.
func macEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}
