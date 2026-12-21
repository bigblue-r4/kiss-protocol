package drift

// What the daemon writes for drift, tick by tick.
//
// Until v3.4.0 every tick with unapproved drift appended the whole list
// (DRIFT drift_detected), even when nothing had changed since the last tick.
// A host with a few hundred unapproved file changes (a package update not yet
// approved) wrote ~80 KB every 30 s: ~225 MB a day, nearly all repeats.
//
// Now the full list is written when it is needed to read the state on its
// own, and the ticks in between say only what moved:
//
//	drift_detected  the full list (a plain []Change, unchanged format): at the
//	                daemon's first drift tick, after a clean tick, and when
//	                the last full list is older than FullEvery.
//	drift_changed   {"added": [...], "gone": [...], "count", "set_sha256",
//	                "full_at"}: the set moved (a process came or went, a file
//	                changed, an approval took items out).
//	drift_unchanged {"count", "set_sha256", "full_at"}: same set as the last
//	                record.
//
// All three are DRIFT records from source "drift", one per tick, so anything
// that keys on "drift is present" (the gate, alerting) sees drift exactly as
// often as before. The current set = the last drift_detected with every later
// drift_changed applied in order (CurrentSet); set_sha256 lets a reader check
// the result.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"sort"
	"time"
)

// Event names.
const (
	EventDetected  = "drift_detected"
	EventChanged   = "drift_changed"
	EventUnchanged = "drift_unchanged"
)

// FullEvery is the longest a full list goes without being re-stated, so a
// reader of one day of log can see the whole state without earlier records.
const FullEvery = 24 * time.Hour

// Delta is the data of a drift_changed record.
type Delta struct {
	Added     []Change `json:"added,omitempty"`
	Gone      []Change `json:"gone,omitempty"`
	Count     int      `json:"count"`
	SetSHA256 string   `json:"set_sha256"`
	FullAt    string   `json:"full_at"`
}

// Same is the data of a drift_unchanged record.
type Same struct {
	Count     int    `json:"count"`
	SetSHA256 string `json:"set_sha256"`
	FullAt    string `json:"full_at"`
}

// Recorder decides, tick by tick, which drift record to write. The zero
// value is ready; it keeps state in memory only, so a daemon restart begins
// with a full list.
type Recorder struct {
	last   map[string]Change
	hash   string
	fullAt time.Time
	have   bool
}

func key(c Change) string {
	b, _ := json.Marshal(c) // field order is fixed by the struct
	return string(b)
}

// SetHash is the SHA-256 of the set, independent of order.
func SetHash(cs []Change) string {
	ks := make([]string, len(cs))
	for i, c := range cs {
		ks[i] = key(c)
	}
	sort.Strings(ks)
	h := sha256.New()
	for _, k := range ks {
		h.Write([]byte(k))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Next returns the event and data for this tick's unapproved changes, which
// must be non-empty (a clean tick is written by the caller as drift_clean;
// call Reset then).
func (r *Recorder) Next(unapproved []Change, now time.Time) (string, interface{}) {
	cur := make(map[string]Change, len(unapproved))
	for _, c := range unapproved {
		cur[key(c)] = c
	}
	h := SetHash(unapproved)
	full := func() (string, interface{}) {
		r.last, r.hash, r.fullAt, r.have = cur, h, now, true
		return EventDetected, unapproved
	}
	if !r.have || now.Sub(r.fullAt) >= FullEvery {
		return full()
	}
	fullAt := r.fullAt.UTC().Format(time.RFC3339Nano)
	if h == r.hash {
		return EventUnchanged, Same{Count: len(cur), SetSHA256: h, FullAt: fullAt}
	}
	d := Delta{Count: len(cur), SetSHA256: h, FullAt: fullAt}
	for k, c := range cur {
		if _, ok := r.last[k]; !ok {
			d.Added = append(d.Added, c)
		}
	}
	for k, c := range r.last {
		if _, ok := cur[k]; !ok {
			d.Gone = append(d.Gone, c)
		}
	}
	sortChanges(d.Added)
	sortChanges(d.Gone)
	// A delta as big as the set says nothing a full list would not: write the list.
	if len(d.Added)+len(d.Gone) >= len(cur) {
		return full()
	}
	r.last, r.hash = cur, h
	return EventChanged, d
}

// Reset forgets the last set: the next drift tick writes a full list. Call it
// on a clean tick.
func (r *Recorder) Reset() { *r = Recorder{} }

func sortChanges(cs []Change) {
	sort.Slice(cs, func(i, j int) bool { return key(cs[i]) < key(cs[j]) })
}

// Logged is one drift record as read back from the log.
type Logged struct {
	Event string
	Data  json.RawMessage
}

// CurrentSet rebuilds the drift set at the end of recs (oldest first): the
// last drift_detected with every later drift_changed applied. ok is false
// when there is no full list to start from, or a delta does not lead to the
// set_sha256 it states (records missing or edited between them). A
// drift_clean after the list (passed with Event "drift_clean") empties it.
func CurrentSet(recs []Logged) (set []Change, ok bool) {
	start := -1
	for i := len(recs) - 1; i >= 0; i-- {
		if recs[i].Event == EventDetected {
			start = i
			break
		}
	}
	if start < 0 {
		return nil, false
	}
	var base []Change
	if err := json.Unmarshal(recs[start].Data, &base); err != nil {
		return nil, false
	}
	cur := make(map[string]Change, len(base))
	for _, c := range base {
		cur[key(c)] = c
	}
	for _, r := range recs[start+1:] {
		switch r.Event {
		case EventChanged:
			var d Delta
			if json.Unmarshal(r.Data, &d) != nil {
				return nil, false
			}
			for _, c := range d.Gone {
				delete(cur, key(c))
			}
			for _, c := range d.Added {
				cur[key(c)] = c
			}
			if d.SetSHA256 != "" && SetHash(values(cur)) != d.SetSHA256 {
				return nil, false
			}
		case "drift_clean":
			cur = map[string]Change{}
		}
	}
	out := values(cur)
	sortChanges(out)
	return out, true
}

func values(m map[string]Change) []Change {
	out := make([]Change, 0, len(m))
	for _, c := range m {
		out = append(out, c)
	}
	return out
}

// DedupeLinked drops a file change already reported under another path of
// the same file: on merged-/usr systems /bin, /sbin and /lib are links to
// /usr/bin, /usr/sbin and /usr/lib, so genesis records each such file twice
// and every change to it was listed twice. The first path is kept (genesis
// order); new_process changes are never merged.
func DedupeLinked(cs []Change) []Change {
	seen := map[string]bool{}
	dirs := map[string]string{}
	out := cs[:0:0]
	for _, c := range cs {
		if c.Type == "new_process" || c.Path == "" {
			out = append(out, c)
			continue
		}
		dir, base := filepath.Split(c.Path)
		real, ok := dirs[dir]
		if !ok {
			if r, err := filepath.EvalSymlinks(dir); err == nil {
				real = r
			} else {
				real = filepath.Clean(dir)
			}
			dirs[dir] = real
		}
		k := c.Type + "\x00" + filepath.Join(real, base) + "\x00" + c.New
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, c)
	}
	return out
}
