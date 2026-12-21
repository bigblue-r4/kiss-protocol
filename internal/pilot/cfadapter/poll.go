package cfadapter

// Poll mode: read Cloudflare AI Gateway's request log through Cloudflare's
// API and append one line per AI request to a witness event feed.
//
// The other way in (serve) needs an Internet-facing HTTPS endpoint for
// Logpush to push to. Poll needs nothing open: it makes outbound reads only,
// so it fits a home or small office on Cloudflare's free plan. The trade:
// the log-list API returns each request's facts (time, provider, model,
// status, tokens, cost, the metadata a client attaches), not the prompt or
// the response text.
//
// Built from Cloudflare's public documentation only (AI Gateway "List
// Gateway Logs" API, pricing and limits pages, read 2026-12-15):
//   GET {api}/accounts/{account}/ai-gateway/gateways/{gateway}/logs
//   ?page=N&per_page<=50&order_by=created_at&direction=desc
// Token permission: AI Gateway Read.
//
// Lines follow docs/event-feeds.md: "kind" names the event, "level" WARN or
// CRITICAL raises it. Alert rules are deliberately few and generic: a device,
// provider or model not seen before, a burst of requests, a run of errors,
// spend over a daily limit, more new requests than one read covers (a gap),
// and the gateway being unreadable.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Poll defaults.
const (
	DefaultAPI       = "https://api.cloudflare.com/client/v4"
	PollPerPage      = 50 // the API's maximum
	DefaultMaxPages  = 20
	DefaultLate      = 10 * time.Minute
	DefaultSilent    = 30 * time.Minute
	FirstRunPages    = 2 // on the first start take only the latest 100, then follow
	seenKeep         = 20000
	maxResponseBytes = 8 << 20
)

// Poller reads one gateway's logs into one feed.
type Poller struct {
	API       string // default DefaultAPI
	AccountID string
	Gateway   string
	Token     string // API token with AI Gateway Read
	Feed      string // NDJSON event feed the witness tails
	State     string // JSON state file (ids already recorded, learned names)

	MaxPages     int           // pages (of 50) per read; more new than this = gap alert
	Late         time.Duration // logs written up to this late are still caught
	Silent       time.Duration // unreadable this long = WARN
	BurstPer10m  int           // 0 = off
	ErrorsPer10m int           // 0 = off
	CostPerDay   float64       // USD, 0 = off

	HTTP *http.Client
	Now  func() time.Time
}

// PollState is what the poller remembers between reads.
type PollState struct {
	Seen      []string            `json:"seen"`
	HighWater float64             `json:"high_water"` // newest created_at recorded, unix seconds
	Known     map[string][]string `json:"known"`
	Recent    [][2]float64        `json:"recent"` // [created_at, ok(1/0)] for burst/error windows
	Day       string              `json:"day"`
	DayCost   float64             `json:"day_cost"`
	DayCount  int                 `json:"day_count"`
	CostSent  bool                `json:"cost_alerted"`
	Muted     map[string]float64  `json:"muted"`
	LastOK    float64             `json:"last_ok"`
	Started   bool                `json:"started"`
}

// APIError is a failed read.
type APIError struct {
	Status int // HTTP status, 0 = no answer
	Msg    string
}

func (e *APIError) Error() string { return fmt.Sprintf("%d: %s", e.Status, e.Msg) }

// gatewayLog is the subset of a log entry the poller records.
type gatewayLog struct {
	ID          string          `json:"id"`
	CreatedAt   string          `json:"created_at"`
	Provider    string          `json:"provider,omitempty"`
	Model       string          `json:"model,omitempty"`
	ModelType   string          `json:"model_type,omitempty"`
	Path        string          `json:"path,omitempty"`
	StatusCode  *int            `json:"status_code,omitempty"`
	Success     *bool           `json:"success,omitempty"`
	Cached      *bool           `json:"cached,omitempty"`
	TokensIn    *int64          `json:"tokens_in,omitempty"`
	TokensOut   *int64          `json:"tokens_out,omitempty"`
	Cost        *float64        `json:"cost,omitempty"`
	Duration    *int64          `json:"duration,omitempty"`
	RequestType string          `json:"request_type,omitempty"`
	Metadata    json.RawMessage `json:"metadata,omitempty"`
}

func (p *Poller) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p *Poller) client() *http.Client {
	if p.HTTP != nil {
		return p.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (p *Poller) page(ctx context.Context, n int) ([]gatewayLog, int, error) {
	api := p.API
	if api == "" {
		api = DefaultAPI
	}
	q := url.Values{"page": {strconv.Itoa(n)}, "per_page": {strconv.Itoa(PollPerPage)},
		"order_by": {"created_at"}, "direction": {"desc"}}
	u := fmt.Sprintf("%s/accounts/%s/ai-gateway/gateways/%s/logs?%s", strings.TrimRight(api, "/"),
		url.PathEscape(p.AccountID), url.PathEscape(p.Gateway), q.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, &APIError{0, err.Error()}
	}
	req.Header.Set("Authorization", "Bearer "+p.Token)
	resp, err := p.client().Do(req)
	if err != nil {
		return nil, 0, &APIError{0, "cannot reach Cloudflare: " + err.Error()}
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, 0, &APIError{resp.StatusCode, "read: " + err.Error()}
	}
	var body struct {
		Success bool `json:"success"`
		Errors  []struct {
			Message string `json:"message"`
		} `json:"errors"`
		Result     []gatewayLog `json:"result"`
		ResultInfo struct {
			TotalCount int `json:"total_count"`
		} `json:"result_info"`
	}
	jerr := json.Unmarshal(b, &body)
	if resp.StatusCode != http.StatusOK || jerr != nil || !body.Success {
		msg := resp.Status
		if len(body.Errors) > 0 {
			var m []string
			for _, e := range body.Errors {
				m = append(m, e.Message)
			}
			msg = strings.Join(m, "; ")
		} else if jerr != nil {
			msg = "bad JSON from Cloudflare"
		}
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return nil, 0, &APIError{resp.StatusCode, msg}
	}
	return body.Result, body.ResultInfo.TotalCount, nil
}

// Check reads the first page: it proves the token and names are right.
func (p *Poller) Check(ctx context.Context) (total int, newest string, err error) {
	logs, total, err := p.page(ctx, 1)
	if err != nil {
		return 0, "", err
	}
	if len(logs) > 0 {
		newest = logs[0].CreatedAt
	}
	return total, newest, nil
}

// LoadState reads the state file (empty state if missing).
func (p *Poller) LoadState() (*PollState, error) {
	s := &PollState{}
	b, err := os.ReadFile(p.State)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if len(b) > 0 {
		if err := json.Unmarshal(b, s); err != nil {
			return nil, fmt.Errorf("state %s: %w", p.State, err)
		}
	}
	if s.Known == nil {
		s.Known = map[string][]string{}
	}
	if s.Muted == nil {
		s.Muted = map[string]float64{}
	}
	return s, nil
}

// SaveState writes the state file atomically (0600).
func (p *Poller) SaveState(s *PollState) error {
	if len(s.Seen) > seenKeep {
		s.Seen = s.Seen[len(s.Seen)-seenKeep:]
	}
	cut := float64(p.now().Add(-time.Hour).Unix())
	keep := s.Recent[:0]
	for _, r := range s.Recent {
		if r[0] > cut {
			keep = append(keep, r)
		}
	}
	s.Recent = keep
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := p.State + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p.State)
}

func unix(ts string) float64 {
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return 0
	}
	return float64(t.UnixNano()) / 1e9
}

// Poll reads what is new since the last read and appends it to the feed,
// oldest first. It returns how many requests were recorded.
func (p *Poller) Poll(ctx context.Context, s *PollState) (int, error) {
	maxPages, late := p.MaxPages, p.Late
	if maxPages <= 0 {
		maxPages = DefaultMaxPages
	}
	if late <= 0 {
		late = DefaultLate
	}
	first := !s.Started
	if first && maxPages > FirstRunPages {
		maxPages = FirstRunPages
	}
	seen := make(map[string]bool, len(s.Seen))
	for _, id := range s.Seen {
		seen[id] = true
	}
	var cutoff float64
	hasCutoff := s.HighWater > 0
	if hasCutoff {
		cutoff = s.HighWater - late.Seconds()
	}
	var fresh []gatewayLog
	pages, reachedOld, total := 0, false, 0
	for pages < maxPages && !reachedOld {
		pages++
		logs, t, err := p.page(ctx, pages)
		if err != nil {
			return 0, err
		}
		total = t
		for _, l := range logs {
			if hasCutoff && unix(l.CreatedAt) < cutoff {
				reachedOld = true
				break
			}
			if l.ID != "" && !seen[l.ID] {
				seen[l.ID] = true
				fresh = append(fresh, l)
			}
		}
		if len(logs) < PollPerPage {
			break
		}
	}
	var lines []map[string]any
	if !reachedOld && pages >= maxPages && !first && len(fresh) > 0 {
		lines = append(lines, p.line("aigw_gap", "WARN", map[string]any{"count": len(fresh), "gateway_total": total,
			"why": fmt.Sprintf("more than %d new AI requests since the last read; older ones in between were not recorded (read more often or raise --max-pages)", len(fresh))}))
	}
	if first {
		lines = append(lines, p.line("aigw_start", "INFO", map[string]any{
			"why": fmt.Sprintf("started following gateway %s; took in the latest %d requests", p.Gateway, len(fresh))}))
	}
	for i := len(fresh) - 1; i >= 0; i-- {
		lines = append(lines, p.take(s, fresh[i], first)...)
		s.Seen = append(s.Seen, fresh[i].ID)
		if u := unix(fresh[i].CreatedAt); u > s.HighWater {
			s.HighWater = u
		}
	}
	if err := p.append(lines); err != nil {
		return 0, err
	}
	s.Started = true
	s.LastOK = float64(p.now().Unix())
	return len(fresh), nil
}

// Failed records a failed read: CRITICAL once an hour if the token is
// refused, WARN once an hour after Silent without a good read.
func (p *Poller) Failed(s *PollState, err error) error {
	var ae *APIError
	errors.As(err, &ae)
	silent := p.Silent
	if silent <= 0 {
		silent = DefaultSilent
	}
	switch {
	case ae != nil && (ae.Status == 401 || ae.Status == 403):
		if p.oncePer(s, "auth", time.Hour) {
			return p.append([]map[string]any{p.line("aigw_cannot_read", "CRITICAL", map[string]any{
				"why": "Cloudflare refused the token (" + err.Error() + "); AI requests are not being recorded"})})
		}
	default:
		if s.LastOK == 0 {
			s.LastOK = float64(p.now().Unix())
		}
		down := p.now().Sub(time.Unix(int64(s.LastOK), 0))
		if down > silent && p.oncePer(s, "silent", time.Hour) {
			return p.append([]map[string]any{p.line("aigw_cannot_read", "WARN", map[string]any{
				"why": fmt.Sprintf("could not read the gateway for %d min (%v); requests made meanwhile are recorded when it works again", int(down.Minutes()), err)})})
		}
	}
	return nil
}

func (p *Poller) oncePer(s *PollState, key string, d time.Duration) bool {
	t := float64(p.now().Unix())
	if s.Muted[key] > t {
		return false
	}
	for k, v := range s.Muted {
		if v <= t {
			delete(s.Muted, k)
		}
	}
	s.Muted[key] = t + d.Seconds()
	return true
}

func device(md json.RawMessage) string {
	if len(md) == 0 {
		return "-"
	}
	var m map[string]any
	if json.Unmarshal(md, &m) != nil {
		var s string // some clients send the metadata as a JSON string
		if json.Unmarshal(md, &s) != nil || json.Unmarshal([]byte(s), &m) != nil {
			return "-"
		}
	}
	for _, k := range []string{"device", "Device", "app", "user"} {
		if v, ok := m[k]; ok && v != nil && fmt.Sprint(v) != "" {
			d := fmt.Sprint(v)
			if len(d) > 64 {
				d = d[:64]
			}
			return d
		}
	}
	return "-"
}

func (p *Poller) take(s *PollState, l gatewayLog, learning bool) []map[string]any {
	dev := device(l.Metadata)
	ok := (l.Success == nil || *l.Success) && (l.StatusCode == nil || *l.StatusCode < 400)
	level, why := "INFO", []string{}
	for _, kv := range [][2]string{{"device", dev}, {"provider", l.Provider}, {"model", l.Model}} {
		k, v := kv[0], kv[1]
		if v == "" || v == "-" || contains(s.Known[k], v) {
			continue
		}
		s.Known[k] = append(s.Known[k], v)
		if !learning {
			level, why = "WARN", append(why, fmt.Sprintf("new %s %q", k, v))
		}
	}
	f := map[string]any{"device": dev, "log_id": l.ID, "created_at": l.CreatedAt}
	raw, _ := json.Marshal(l)
	var all map[string]any
	_ = json.Unmarshal(raw, &all)
	for k, v := range all {
		if k != "id" && k != "metadata" {
			f[k] = v
		}
	}
	if len(why) > 0 {
		f["why"] = strings.Join(why, "; ")
	}
	out := []map[string]any{p.line("aigw_request", level, f)}
	if learning {
		return out
	}
	t := unix(l.CreatedAt)
	if t == 0 {
		t = float64(p.now().Unix())
	}
	okv := 0.0
	if ok {
		okv = 1
	}
	s.Recent = append(s.Recent, [2]float64{t, okv})
	n, errs := 0, 0
	for _, r := range s.Recent {
		if r[0] > t-600 {
			n++
			if r[1] == 0 {
				errs++
			}
		}
	}
	if p.BurstPer10m > 0 && n > p.BurstPer10m && p.oncePer(s, "burst", time.Hour) {
		out = append(out, p.line("aigw_burst", "WARN", map[string]any{"device": dev,
			"why": fmt.Sprintf("%d AI requests in 10 minutes (limit %d)", n, p.BurstPer10m)}))
	}
	if p.ErrorsPer10m > 0 && errs >= p.ErrorsPer10m && p.oncePer(s, "errors", time.Hour) {
		out = append(out, p.line("aigw_errors", "WARN", map[string]any{"device": dev,
			"why": fmt.Sprintf("%d failed AI requests in 10 minutes (last: %s/%s)", errs, l.Provider, l.Model)}))
	}
	day := time.Unix(int64(t), 0).UTC().Format("2006-01-02")
	if s.Day != day {
		s.Day, s.DayCost, s.DayCount, s.CostSent = day, 0, 0, false
	}
	s.DayCount++
	if l.Cost != nil {
		s.DayCost += *l.Cost
	}
	if p.CostPerDay > 0 && s.DayCost > p.CostPerDay && !s.CostSent {
		s.CostSent = true
		out = append(out, p.line("aigw_cost", "WARN", map[string]any{"device": dev,
			"why": fmt.Sprintf("AI cost on %s is $%.2f, over the limit $%.2f", day, s.DayCost, p.CostPerDay)}))
	}
	return out
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func (p *Poller) line(kind, level string, f map[string]any) map[string]any {
	m := map[string]any{"kind": kind, "level": level, "ts": p.now().UTC().Format(time.RFC3339Nano),
		"via": "cf-ai-gateway", "gateway": p.Gateway}
	for k, v := range f {
		if _, taken := m[k]; !taken {
			m[k] = v
		}
	}
	return m
}

func (p *Poller) append(lines []map[string]any) error {
	if len(lines) == 0 {
		return nil
	}
	var b strings.Builder
	for _, l := range lines {
		j, err := json.Marshal(l)
		if err != nil {
			return err
		}
		b.Write(j)
		b.WriteByte('\n')
	}
	if err := os.MkdirAll(filepath.Dir(p.Feed), 0o750); err != nil {
		return err
	}
	f, err := os.OpenFile(p.Feed, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(b.String()); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Run reads every interval until ctx ends. A failed read is recorded (see
// Failed) and retried at the next interval; state is saved after every read.
func (p *Poller) Run(ctx context.Context, every time.Duration, logf func(string, ...any)) error {
	if every < 30*time.Second {
		every = 30 * time.Second
	}
	s, err := p.LoadState()
	if err != nil {
		return err
	}
	for {
		n, err := p.Poll(ctx, s)
		switch {
		case err != nil && ctx.Err() != nil:
			return nil
		case err != nil:
			logf("read failed: %v", err)
			var ae *APIError
			if !errors.As(err, &ae) {
				return err // the feed or state cannot be written: stop, let the service manager restart
			}
			if ferr := p.Failed(s, err); ferr != nil {
				return ferr
			}
		case n > 0:
			logf("recorded %d new", n)
		}
		if err := p.SaveState(s); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(every):
		}
	}
}
