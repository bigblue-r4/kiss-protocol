package cfadapter_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bigblue-r4/kiss-protocol/internal/pilot/cfadapter"
)

// fakeGateway serves Cloudflare's "List Gateway Logs" shape from an in-memory log.
type fakeGateway struct {
	mu     sync.Mutex
	logs   []map[string]any
	status int // non-200 = every request fails with it
	token  string
	last   time.Time
}

func (f *fakeGateway) add(n int, model, provider, device string, ok bool, cost float64, gap time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.last.IsZero() {
		f.last = time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC)
	}
	for i := 0; i < n; i++ {
		f.last = f.last.Add(gap)
		code := 200
		if !ok {
			code = 429
		}
		md, _ := json.Marshal(map[string]string{"device": device})
		f.logs = append(f.logs, map[string]any{
			"id": fmt.Sprintf("log%05d", len(f.logs)), "created_at": f.last.Format(time.RFC3339),
			"provider": provider, "model": model, "path": "chat/completions", "status_code": code,
			"success": ok, "cached": false, "tokens_in": 40, "tokens_out": 120, "cost": cost,
			"duration": 900, "metadata": string(md)})
	}
}

func (f *fakeGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.status != 0 {
		w.WriteHeader(f.status)
		_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"unavailable"}]}`))
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+f.token {
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"Authentication error"}]}`))
		return
	}
	if r.URL.Path != "/client/v4/accounts/acct1/ai-gateway/gateways/house/logs" {
		http.NotFound(w, r)
		return
	}
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	per, _ := strconv.Atoi(q.Get("per_page"))
	if q.Get("direction") != "desc" || q.Get("order_by") != "created_at" || per < 1 || per > 50 {
		w.WriteHeader(400)
		return
	}
	desc := append([]map[string]any(nil), f.logs...)
	sort.SliceStable(desc, func(i, j int) bool {
		return desc[i]["created_at"].(string) > desc[j]["created_at"].(string)
	})
	lo, hi := (page-1)*per, page*per
	if lo > len(desc) {
		lo = len(desc)
	}
	if hi > len(desc) {
		hi = len(desc)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": desc[lo:hi],
		"result_info": map[string]any{"page": page, "per_page": per, "total_count": len(desc)}})
}

func readFeed(t *testing.T, path string) []map[string]any {
	t.Helper()
	b, _ := os.ReadFile(path)
	var out []map[string]any
	for _, l := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		if len(l) == 0 {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal(l, &m); err != nil {
			t.Fatalf("feed line not JSON: %s", l)
		}
		out = append(out, m)
	}
	return out
}

func TestPollGateway(t *testing.T) {
	fg := &fakeGateway{token: "test-token-1234567890"}
	srv := httptest.NewServer(fg)
	defer srv.Close()
	dir := t.TempDir()
	clock := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	p := &cfadapter.Poller{API: srv.URL + "/client/v4", AccountID: "acct1", Gateway: "house", Token: fg.token,
		Feed: filepath.Join(dir, "ai-gateway.jsonl"), State: filepath.Join(dir, "state.json"),
		BurstPer10m: 60, ErrorsPer10m: 5, CostPerDay: 1.00, HTTP: srv.Client(), Now: func() time.Time { return clock }}
	ctx := context.Background()

	// step runs one read (with state saved and reloaded, as the service does) and checks
	// how many requests were recorded and which alert kinds were raised.
	step := func(name string, wantNew int, wantAlerts ...string) []map[string]any {
		t.Helper()
		before := len(readFeed(t, p.Feed))
		s, err := p.LoadState()
		if err != nil {
			t.Fatal(err)
		}
		n, err := p.Poll(ctx, s)
		if err != nil {
			if ferr := p.Failed(s, err); ferr != nil {
				t.Fatal(ferr)
			}
		}
		if err := p.SaveState(s); err != nil {
			t.Fatal(err)
		}
		got := readFeed(t, p.Feed)[before:]
		reqs, alerts := 0, map[string]bool{}
		for _, l := range got {
			if l["kind"] == "aigw_request" {
				reqs++
			}
			if l["level"] != "INFO" {
				alerts[l["kind"].(string)+"/"+l["level"].(string)] = true
			}
		}
		var have []string
		for k := range alerts {
			have = append(have, k)
		}
		sort.Strings(have)
		sort.Strings(wantAlerts)
		if n != wantNew || reqs != wantNew || strings.Join(have, ",") != strings.Join(wantAlerts, ",") {
			t.Errorf("%s: recorded %d (returned %d), alerts %v; want %d, %v", name, reqs, n, have, wantNew, wantAlerts)
		}
		return got
	}

	fg.add(130, "gpt-4o-mini", "openai", "kitchen-tablet", true, 0.0001, 30*time.Second)
	total, newest, err := p.Check(ctx)
	if err != nil || total != 130 || newest == "" {
		t.Fatalf("check: %d %q %v", total, newest, err)
	}
	got := step("first start: latest 100, learned without alerts", 100)
	if got[0]["kind"] != "aigw_start" {
		t.Errorf("first line %v, want aigw_start", got[0]["kind"])
	}
	step("nothing new", 0)
	fg.add(2, "gpt-4o-mini", "openai", "kitchen-tablet", true, 0.0001, 30*time.Second)
	step("2 new, all known", 2)
	fg.add(1, "claude-haiku-5-5", "anthropic", "kitchen-tablet", true, 0.0001, 30*time.Second)
	got = step("new provider and model", 1, "aigw_request/WARN")
	if w := got[0]["why"]; w != `new provider "anthropic"; new model "claude-haiku-5-5"` {
		t.Errorf("why = %v", w)
	}
	fg.add(1, "gpt-4o-mini", "openai", "garage-cam", true, 0.0001, 30*time.Second)
	step("new device", 1, "aigw_request/WARN")
	fg.add(6, "gpt-4o-mini", "openai", "kitchen-tablet", false, 0, 30*time.Second)
	step("6 failed in 10 min", 6, "aigw_errors/WARN")
	fg.add(70, "gpt-4o-mini", "openai", "kitchen-tablet", true, 0.0001, 2*time.Second)
	step("70 in about 2 min", 70, "aigw_burst/WARN")
	fg.add(1200, "gpt-4o-mini", "openai", "kitchen-tablet", true, 0.0001, time.Minute)
	step("1200 new, 1000 per read: gap", 1000, "aigw_gap/WARN")
	step("older backlog not re-read", 0)
	fg.add(3, "gpt-4o-mini", "openai", "kitchen-tablet", true, 0.5, 30*time.Second)
	step("over $1 in a day", 3, "aigw_cost/WARN")
	fg.add(2, "gpt-4o-mini", "openai", "kitchen-tablet", true, 0.5, 30*time.Second)
	step("cost alert once a day", 2)

	p.Token = "wrong-token-1234567890"
	step("token refused", 0, "aigw_cannot_read/CRITICAL")
	step("token refused again: not repeated within the hour", 0)
	p.Token = fg.token
	fg.status = 503
	step("down, under 30 min: quiet", 0)
	clock = clock.Add(45 * time.Minute)
	step("down for 45 min", 0, "aigw_cannot_read/WARN")
	fg.status = 0
	fg.add(4, "gpt-4o-mini", "openai", "kitchen-tablet", true, 0.0001, 30*time.Second)
	step("back up: requests made meanwhile recorded", 4)

	// a log Cloudflare writes late: 2 minutes older than the newest already recorded
	fg.mu.Lock()
	late := map[string]any{}
	for k, v := range fg.logs[len(fg.logs)-1] {
		late[k] = v
	}
	late["id"] = "late-1"
	late["created_at"] = fg.last.Add(-2 * time.Minute).Format(time.RFC3339)
	fg.logs = append(fg.logs, late)
	fg.mu.Unlock()
	step("late log caught", 1)
	step("late log only once", 0)

	all := readFeed(t, p.Feed)
	ids, kindRE := map[string]bool{}, regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
	for _, l := range all {
		if !kindRE.MatchString(fmt.Sprint(l["kind"])) {
			t.Errorf("kind %v does not match the witness feed rule", l["kind"])
		}
		if l["kind"] != "aigw_request" {
			continue
		}
		id := l["log_id"].(string)
		if ids[id] {
			t.Errorf("request %s recorded twice", id)
		}
		ids[id] = true
		if _, ok := l["metadata"]; ok {
			t.Errorf("raw metadata copied into the feed: %v", l)
		}
	}
	for _, f := range []string{p.Feed, p.State} {
		b, _ := os.ReadFile(f)
		if bytes.Contains(b, []byte(fg.token)) {
			t.Errorf("token written to %s", f)
		}
	}
	if fi, _ := os.Stat(p.State); fi.Mode().Perm() != 0o600 {
		t.Errorf("state mode %v, want 0600", fi.Mode().Perm())
	}
}

func TestPollDeviceFromMetadata(t *testing.T) {
	fg := &fakeGateway{token: "test-token-1234567890"}
	srv := httptest.NewServer(fg)
	defer srv.Close()
	fg.logs = []map[string]any{
		{"id": "a", "created_at": "2026-12-15T08:00:00Z", "metadata": map[string]any{"device": "porch"}},
		{"id": "b", "created_at": "2026-12-15T08:00:01Z", "metadata": `{"app":"notes"}`},
		{"id": "c", "created_at": "2026-12-15T08:00:02Z"},
	}
	dir := t.TempDir()
	p := &cfadapter.Poller{API: srv.URL + "/client/v4", AccountID: "acct1", Gateway: "house", Token: fg.token,
		Feed: filepath.Join(dir, "f.jsonl"), State: filepath.Join(dir, "s.json"), HTTP: srv.Client()}
	s, _ := p.LoadState()
	if _, err := p.Poll(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	var devs []string
	for _, l := range readFeed(t, p.Feed) {
		if l["kind"] == "aigw_request" {
			devs = append(devs, l["device"].(string))
		}
	}
	if strings.Join(devs, ",") != "porch,notes,-" {
		t.Errorf("devices %v, want porch,notes,-", devs)
	}
}
