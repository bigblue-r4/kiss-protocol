package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPollCommand(t *testing.T) {
	const tok = "cmd-test-token-1234567890"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"Authentication error"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"x1","created_at":"2026-12-15T08:00:00Z","provider":"openai","model":"gpt-4o-mini","status_code":200,"success":true}],"result_info":{"total_count":1}}`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	tf := filepath.Join(dir, "token")
	if err := os.WriteFile(tf, []byte(tok+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	feed, state := filepath.Join(dir, "feed.jsonl"), filepath.Join(dir, "state.json")
	args := func(extra ...string) []string {
		return append([]string{"poll", "--api", srv.URL, "--account", "acct1", "--gateway", "house",
			"--token-file", tf, "--feed", feed, "--state", state}, extra...)
	}
	var out, errb bytes.Buffer
	if code := run(args("--check"), &out, &errb); code != 2 || !strings.Contains(errb.String(), "chmod 600") {
		t.Fatalf("token file readable by others: code %d, %q", code, errb.String())
	}
	_ = os.Chmod(tf, 0o600)
	out.Reset()
	if code := run(args("--check"), &out, &errb); code != 0 || !strings.Contains(out.String(), `OK gateway "house": 1 logs`) {
		t.Fatalf("check: code %d, %q", code, out.String())
	}
	out.Reset()
	if code := run(args("--once"), &out, &errb); code != 0 || !strings.Contains(out.String(), "recorded 1 new") {
		t.Fatalf("once: code %d, %q %q", code, out.String(), errb.String())
	}
	b, _ := os.ReadFile(feed)
	if !strings.Contains(string(b), `"kind":"aigw_request"`) || strings.Contains(string(b), tok) {
		t.Fatalf("feed: %s", b)
	}
	if code := run([]string{"poll", "--account", "a"}, &out, &errb); code != 2 {
		t.Fatalf("missing flags: code %d", code)
	}
	_ = os.WriteFile(tf, []byte("wrong-token-1234567890"), 0o600)
	out.Reset()
	if code := run(args("--check"), &out, &errb); code != 1 || !strings.Contains(out.String(), "FAIL 401") {
		t.Fatalf("wrong token: code %d, %q", code, out.String())
	}
}
