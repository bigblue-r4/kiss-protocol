package drift

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func files(n int) []Change {
	cs := make([]Change, n)
	for i := range cs {
		cs[i] = Change{Type: "file_changed", Path: fmt.Sprintf("/usr/bin/tool%03d", i),
			Old: fmt.Sprintf("%064x", i), New: fmt.Sprintf("%064x", i+1000)}
	}
	return cs
}

func proc(name string) Change {
	return Change{Type: "new_process", Path: "/usr/bin/" + name, Process: name}
}

func TestRecorderSequence(t *testing.T) {
	var r Recorder
	t0 := time.Date(2026, 12, 20, 6, 0, 0, 0, time.UTC)
	base := files(5)
	tick := func(i int, set []Change, want string) interface{} {
		t.Helper()
		ev, data := r.Next(set, t0.Add(time.Duration(i)*30*time.Second))
		if ev != want {
			t.Fatalf("tick %d: event %s, want %s", i, ev, want)
		}
		return data
	}
	tick(0, base, EventDetected)
	if d := tick(1, base, EventUnchanged).(Same); d.Count != 5 || d.SetSHA256 != SetHash(base) {
		t.Errorf("unchanged data %+v", d)
	}
	// same set, other order: still unchanged
	rev := append([]Change(nil), base...)
	rev[0], rev[4] = rev[4], rev[0]
	tick(2, rev, EventUnchanged)
	withTar := append(append([]Change(nil), base...), proc("tar"))
	d := tick(3, withTar, EventChanged).(Delta)
	if len(d.Added) != 1 || d.Added[0].Process != "tar" || len(d.Gone) != 0 || d.Count != 6 {
		t.Errorf("delta %+v", d)
	}
	d = tick(4, base, EventChanged).(Delta)
	if len(d.Gone) != 1 || len(d.Added) != 0 {
		t.Errorf("delta back %+v", d)
	}
	// a delta as big as the set: the full list instead
	tick(5, []Change{proc("a")}, EventDetected)
	tick(6, []Change{proc("a")}, EventUnchanged)
	// clean tick, then drift again: full list
	r.Reset()
	tick(7, base, EventDetected)
	// the full list is re-stated once a day
	if ev, _ := r.Next(base, t0.Add(7*30*time.Second+FullEvery)); ev != EventDetected {
		t.Errorf("after FullEvery: %s, want %s", ev, EventDetected)
	}
}

// TestCurrentSetReplays runs random ticks through the recorder, reads the
// written records back as the log would hold them, and checks the rebuilt set
// equals the live set after every tick.
func TestCurrentSetReplays(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	var r Recorder
	var logged []Logged
	pool := []Change{proc("tar"), proc("sort"), proc("restic"), proc("firefox"), proc("sed")}
	stable := files(40)
	t0 := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 600; i++ {
		set := append([]Change(nil), stable...)
		for _, p := range pool {
			if rng.Intn(4) == 0 {
				set = append(set, p)
			}
		}
		if i == 300 { // an approval took 10 files out
			stable = stable[10:]
			set = set[10:]
		}
		now := t0.Add(time.Duration(i) * 30 * time.Second)
		if i == 450 { // a clean tick
			r.Reset()
			logged = append(logged, Logged{Event: "drift_clean"})
			if got, ok := CurrentSet(logged); !ok || len(got) != 0 {
				t.Fatalf("after drift_clean: %d items, ok %v", len(got), ok)
			}
			continue
		}
		ev, data := r.Next(set, now)
		b, _ := json.Marshal(data)
		logged = append(logged, Logged{Event: ev, Data: b})
		got, ok := CurrentSet(logged)
		if !ok || SetHash(got) != SetHash(set) || len(got) != len(set) {
			t.Fatalf("tick %d (%s): rebuilt %d items ok=%v, live %d", i, ev, len(got), ok, len(set))
		}
	}
}

func TestCurrentSetRefusesBrokenChain(t *testing.T) {
	var r Recorder
	t0 := time.Now()
	base := files(5)
	var logged []Logged
	add := func(set []Change, i int) {
		ev, data := r.Next(set, t0.Add(time.Duration(i)*time.Second))
		b, _ := json.Marshal(data)
		logged = append(logged, Logged{Event: ev, Data: b})
	}
	add(base, 0)
	add(append(append([]Change(nil), base...), proc("tar")), 1)
	add(append(append([]Change(nil), base...), proc("tar"), proc("sed")), 2)
	if _, ok := CurrentSet(logged); !ok {
		t.Fatal("intact chain refused")
	}
	// a delta in the middle is missing: the next one's set_sha256 no longer adds up
	broken := append([]Logged{logged[0]}, logged[2])
	if _, ok := CurrentSet(broken); ok {
		t.Error("chain with a missing delta accepted")
	}
	if _, ok := CurrentSet(logged[1:]); ok {
		t.Error("deltas without a full list accepted")
	}
}

func TestDedupeLinked(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "usr", "bin")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "bin")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	in := []Change{
		{Type: "file_changed", Path: link + "/ls", New: "aa"},
		{Type: "file_changed", Path: real + "/ls", New: "aa"},     // same file: dropped
		{Type: "file_changed", Path: real + "/cat", New: "bb"},    // other file: kept
		{Type: "file_mode_changed", Path: real + "/ls", New: "1"}, // other change type: kept
		proc("tar"), proc("tar"), // processes never merged
	}
	out := DedupeLinked(in)
	if len(out) != 5 || out[0].Path != link+"/ls" {
		t.Fatalf("got %d: %+v", len(out), out)
	}
}

// TestVolume replays an hour like the one that prompted this change (a box
// witness, 2026-12-20): 380 unapproved changes (186 files listed twice through
// /bin and /usr/bin, plus 8 processes), 120 ticks, about 11 of which saw a
// short-lived process come or go. Before: ~9.4 MB an hour.
func TestVolume(t *testing.T) {
	dir := t.TempDir()
	usr := filepath.Join(dir, "usr", "bin")
	_ = os.MkdirAll(usr, 0o755)
	bin := filepath.Join(dir, "bin")
	_ = os.Symlink(usr, bin)
	var stable []Change
	for i := 0; i < 186; i++ {
		for _, d := range []string{bin, usr} {
			stable = append(stable, Change{Type: "file_changed", Path: fmt.Sprintf("%s/tool%03d", d, i),
				Old: fmt.Sprintf("%064x", i), New: fmt.Sprintf("%064x", i+1)})
		}
	}
	for i := 0; i < 8; i++ {
		stable = append(stable, proc(fmt.Sprintf("daemon%d", i)))
	}
	var r Recorder
	before, after := 0, 0
	t0 := time.Now()
	for i := 0; i < 120; i++ {
		set := append([]Change(nil), stable...)
		if i%11 == 0 && i > 0 {
			set = append(set, proc("tar"))
		}
		old, _ := json.Marshal(set)
		before += len(old)
		ev, data := r.Next(DedupeLinked(set), t0.Add(time.Duration(i)*30*time.Second))
		b, _ := json.Marshal(data)
		after += len(b)
		_ = ev
	}
	t.Logf("one hour: before %.2f MB, after %.3f MB (%.1f%%)", float64(before)/1e6, float64(after)/1e6, 100*float64(after)/float64(before))
	if after*50 > before {
		t.Errorf("after %d bytes is more than 2%% of before %d", after, before)
	}
}
