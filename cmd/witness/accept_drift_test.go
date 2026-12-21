package main

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/bigblue-r4/kiss-protocol/internal/drift"
	"github.com/bigblue-r4/kiss-protocol/internal/store"
)

// witness accept lists the drift set as of the last drift record, rebuilt
// from the last full list and the deltas after it.
func TestLatestDriftFollowsDeltas(t *testing.T) {
	var r drift.Recorder
	var entries []store.Entry
	t0 := time.Date(2026, 12, 20, 6, 0, 0, 0, time.UTC)
	files := []drift.Change{
		{Type: "file_changed", Path: "/usr/bin/a", Old: "1", New: "2"},
		{Type: "file_changed", Path: "/usr/bin/b", Old: "1", New: "2"},
		{Type: "file_changed", Path: "/usr/bin/c", Old: "1", New: "2"},
	}
	tar := drift.Change{Type: "new_process", Path: "/usr/bin/tar", Process: "tar"}
	add := func(event string, data any) {
		b, _ := json.Marshal(data)
		entries = append(entries, store.Entry{Seq: uint64(len(entries) + 1), Timestamp: t0.Add(time.Duration(len(entries)) * 30 * time.Second),
			Level: "DRIFT", Event: event, Source: "drift", Data: b})
	}
	tick := func(set []drift.Change) {
		ev, data := r.Next(set, t0.Add(time.Duration(len(entries))*30*time.Second))
		add(ev, data)
	}
	tick(files)
	tick(files)
	tick(append(append([]drift.Change(nil), files...), tar))
	tick(append(append([]drift.Change(nil), files...), tar))
	if got := entries[len(entries)-1].Event; got != drift.EventUnchanged {
		t.Fatalf("last record %s, want %s", got, drift.EventUnchanged)
	}
	e, set, ok := latestDrift(entries)
	if !ok || len(set) != 4 || e.Seq != 4 {
		t.Fatalf("latestDrift: ok %v, %d items, seq %d", ok, len(set), e.Seq)
	}
	// a clean tick: nothing outstanding
	entries = append(entries, store.Entry{Seq: 5, Event: "drift_clean", Source: "drift", Level: "INFO"})
	if _, _, ok := latestDrift(entries); ok {
		t.Fatal("drift listed after drift_clean")
	}
	// a log written before this change (full lists only) still reads
	old := []store.Entry{{Seq: 1, Event: "drift_detected", Source: "drift", Level: "DRIFT", Data: mustJSON(files)}}
	if _, set, ok := latestDrift(old); !ok || len(set) != 3 {
		t.Fatalf("old-format log: ok %v, %d items", ok, len(set))
	}
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}
