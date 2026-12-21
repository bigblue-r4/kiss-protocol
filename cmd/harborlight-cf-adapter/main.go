// Command harborlight-cf-adapter receives Cloudflare Logpush HTTP-destination
// uploads into the pilot's NDJSON feed (serve), and generates synthetic
// ai_gateway_events uploads for demonstrations and tests (synth).
//
// The adapter is a sink: it needs no Cloudflare credential and makes no
// request to Cloudflare.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/bigblue-r4/kiss-protocol/internal/pilot/cfadapter"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

const usageText = `usage:
  harborlight-cf-adapter serve --feed FILE --token-file FILE [--listen :8443]
                               [--tls-cert FILE --tls-key FILE] [--dataset NAME]
      Accept Logpush uploads (POST, Authorization: Bearer TOKEN; in the
      Logpush destination use header_Authorization=Bearer%20TOKEN).
  harborlight-cf-adapter synth --url URL --token-file FILE [--events 1000]
                               [--batch 500] [--interval 0s] [--seed 1]
                               [--redeliver-batch N]
      Post synthetic ai_gateway_events uploads to an adapter.
  harborlight-cf-adapter poll --account ID --gateway NAME --token-file FILE
                              --feed FILE --state FILE [--every 2m] [--once]
                              [--check] [--max-pages 20] [--burst 60]
                              [--errors 5] [--cost-per-day 1.00] [--api URL]
      Read an AI Gateway's request log through Cloudflare's API (outbound
      only, nothing to expose; free plan) into a witness event feed. Token
      permission: AI Gateway Read. --check tests the token and exits.
`

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	switch args[0] {
	case "serve":
		return serve(args[1:], stderr)
	case "synth":
		return synth(args[1:], stdout, stderr)
	case "poll":
		return poll(args[1:], stdout, stderr)
	}
	fmt.Fprint(stderr, usageText)
	return 2
}

func readToken(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	t := strings.TrimSpace(string(b))
	if len(t) < 16 {
		return "", errors.New("token must be at least 16 characters")
	}
	return t, nil
}

func serve(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", ":8443", "listen address")
	feed := fs.String("feed", "", "NDJSON feed file to append to")
	tokenFile := fs.String("token-file", "", "file holding the bearer token")
	cert := fs.String("tls-cert", "", "TLS certificate (Logpush requires HTTPS with a trusted certificate)")
	key := fs.String("tls-key", "", "TLS key")
	dataset := fs.String("dataset", "ai_gateway_events", "dataset name when the request has no ?dataset=")
	if fs.Parse(args) != nil || *feed == "" || *tokenFile == "" {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	lg := log.New(stderr, "harborlight-cf-adapter: ", log.LstdFlags|log.LUTC)
	tok, err := readToken(*tokenFile)
	if err != nil {
		lg.Print("token: ", err)
		return 2
	}
	h := &cfadapter.Handler{Feed: *feed, Token: tok, Dataset: *dataset}
	srv := &http.Server{Addr: *listen, Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 5 * time.Minute}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	if *cert != "" {
		err = srv.ListenAndServeTLS(*cert, *key)
	} else {
		lg.Print("serving plain HTTP: fine inside the demo network; Cloudflare Logpush itself needs HTTPS with a trusted certificate in front")
		err = srv.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		lg.Print(err)
		return 1
	}
	return 0
}

func synth(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("synth", flag.ContinueOnError)
	fs.SetOutput(stderr)
	o := cfadapter.SynthOptions{}
	fs.StringVar(&o.URL, "url", "", "adapter URL")
	tokenFile := fs.String("token-file", "", "file holding the bearer token")
	fs.IntVar(&o.Events, "events", 1000, "records to send")
	fs.IntVar(&o.BatchSize, "batch", 500, "records per upload")
	fs.DurationVar(&o.Interval, "interval", 0, "pause between uploads")
	fs.Uint64Var(&o.Seed, "seed", 1, "random seed (same seed, same records)")
	fs.IntVar(&o.RedeliverBatch, "redeliver-batch", 0, "send this batch twice (fault injection)")
	if fs.Parse(args) != nil || o.URL == "" || *tokenFile == "" {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	tok, err := readToken(*tokenFile)
	if err != nil {
		fmt.Fprintln(stderr, "token:", err)
		return 2
	}
	o.Token = tok
	if err := cfadapter.Synth(context.Background(), o, stdout); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func poll(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("poll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	p := &cfadapter.Poller{}
	fs.StringVar(&p.AccountID, "account", "", "Cloudflare account ID")
	fs.StringVar(&p.Gateway, "gateway", "", "AI Gateway name (ID)")
	tokenFile := fs.String("token-file", "", "file holding an API token with AI Gateway Read")
	fs.StringVar(&p.Feed, "feed", "", "witness event feed (NDJSON) to append to")
	fs.StringVar(&p.State, "state", "", "state file (what was already recorded)")
	fs.StringVar(&p.API, "api", cfadapter.DefaultAPI, "Cloudflare API base URL")
	every := fs.Duration("every", 2*time.Minute, "time between reads (at least 30s)")
	once := fs.Bool("once", false, "read once and exit")
	check := fs.Bool("check", false, "test the token and gateway, print the log count, exit")
	fs.IntVar(&p.MaxPages, "max-pages", cfadapter.DefaultMaxPages, "pages of 50 per read; more new than this raises a gap alert")
	fs.IntVar(&p.BurstPer10m, "burst", 60, "alert above this many requests in 10 minutes (0 = off)")
	fs.IntVar(&p.ErrorsPer10m, "errors", 5, "alert at this many failed requests in 10 minutes (0 = off)")
	fs.Float64Var(&p.CostPerDay, "cost-per-day", 1.00, "alert when a day's cost passes this many USD (0 = off)")
	fs.DurationVar(&p.Late, "late", cfadapter.DefaultLate, "logs written up to this late are still caught")
	fs.DurationVar(&p.Silent, "silent", cfadapter.DefaultSilent, "alert when the gateway has been unreadable this long")
	if fs.Parse(args) != nil || p.AccountID == "" || p.Gateway == "" || *tokenFile == "" ||
		(!*check && (p.Feed == "" || p.State == "")) {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	lg := log.New(stderr, "harborlight-cf-adapter: ", log.LstdFlags|log.LUTC)
	if fi, err := os.Stat(*tokenFile); err == nil && fi.Mode().Perm()&0o077 != 0 {
		lg.Printf("token file %s is readable by others: chmod 600 it", *tokenFile)
		return 2
	}
	tok, err := readToken(*tokenFile)
	if err != nil {
		lg.Print("token: ", err)
		return 2
	}
	p.Token = tok
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *check {
		total, newest, err := p.Check(ctx)
		if err != nil {
			fmt.Fprintln(stdout, "FAIL", err)
			return 1
		}
		if newest == "" {
			newest = "(none yet)"
		}
		fmt.Fprintf(stdout, "OK gateway %q: %d logs stored, newest %s\n", p.Gateway, total, newest)
		return 0
	}
	if *once {
		s, err := p.LoadState()
		if err != nil {
			lg.Print(err)
			return 1
		}
		n, err := p.Poll(ctx, s)
		if err != nil {
			lg.Print("read failed: ", err)
			var ae *cfadapter.APIError
			if !errors.As(err, &ae) {
				return 1
			}
			if ferr := p.Failed(s, err); ferr != nil {
				lg.Print(ferr)
				return 1
			}
		}
		if err := p.SaveState(s); err != nil {
			lg.Print(err)
			return 1
		}
		fmt.Fprintf(stdout, "recorded %d new\n", n)
		return 0
	}
	lg.Printf("polling gateway %s every %s into %s", p.Gateway, *every, p.Feed)
	if err := p.Run(ctx, *every, lg.Printf); err != nil {
		lg.Print(err)
		return 1
	}
	return 0
}
