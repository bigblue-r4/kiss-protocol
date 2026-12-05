// Package config manages kiss-core configuration.
//
// v3 split: the core config covers only local witness concerns. All peer mesh
// and enforcement settings live in the enforcer's own config (~/.enforcer/).
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/bigblue-r4/kiss-protocol/internal/anchorpolicy"
)

// Config is the kiss-core witness configuration.
// It intentionally has no network-facing fields — the core is network-silent
// except for transparency mirror pushes (operator opt-in).
type Config struct {
	PrimaryDir       string `json:"primary_dir"`
	DriftIntervalSec int    `json:"drift_interval_sec"`
	MirrorURL        string `json:"mirror_url,omitempty"` // transparency mirror endpoint
	// SBHAuditPath is the path to the split-brain-harness forge audit JSONL log.
	// When set (or overridden by SBH_AUDIT_PATH env var), witness tails the log
	// and records every forge run in the encrypted Merkle witness store.
	SBHAuditPath string `json:"sbh_audit_path,omitempty"`
	// SBHDecisionLogPath is split-brain-harness's per-decision log (SBH_DECISION_LOG):
	// one line per request `sbh serve` analysed. Witness records every verdict.
	SBHDecisionLogPath string `json:"sbh_decision_log_path,omitempty"`
	// SBHSessionLogPath is split-brain-harness's session escalation log (SBH_SESSION_LOG).
	SBHSessionLogPath string `json:"sbh_session_log_path,omitempty"`
	// FarmEventsPath is a farm-automation NDJSON feed (docs/farm-events.md):
	// readings, alarms, setting changes, access and health records.
	FarmEventsPath string `json:"farm_events_path,omitempty"`
	// EventFeeds are named NDJSON feeds (docs/event-feeds.md), each recorded
	// under its own source name. File permissions decide who can write as
	// which source, so give each producing program its own file.
	EventFeeds []EventFeed `json:"event_feeds,omitempty"`
	// FarmSilenceMinutes flags a farm source that stops reporting for this long
	// (0 = default of 10).
	FarmSilenceMinutes int `json:"farm_silence_minutes,omitempty"`
	// DowntimeAlertMinutes: a recorded (clean) stop longer than this is logged
	// as WARN at the next start (0 = default of 10). An unrecorded stop is
	// always CRITICAL, however short.
	DowntimeAlertMinutes int `json:"downtime_alert_minutes,omitempty"`
	// MirrorEscalateAfter: consecutive failed mirror pushes before the mirror is
	// recorded as unreachable (CRITICAL) (0 = default of 3).
	MirrorEscalateAfter int `json:"mirror_escalate_after,omitempty"`
	// Signer chooses the signing key outside --dev: "" (default) uses a
	// YubiKey PIV token (needs the piv build); "software" uses an on-disk key
	// in the witness's own folder (pilot grade; see signer.NewSoftware).
	Signer string `json:"signer,omitempty"`
	// WatchFiles and WatchDirs add paths to the genesis snapshot beyond the
	// built-in system lists (e.g. a toolchain under /opt). Dirs are hashed one
	// level deep. Absolute paths only. They are read by `witness init` and
	// take effect from the next genesis; a running log keeps the list its
	// genesis recorded.
	WatchFiles []string `json:"watch_files,omitempty"`
	WatchDirs  []string `json:"watch_dirs,omitempty"`
	// LogEpoch and LogHashAlg declare the log's epoch and Merkle hash
	// algorithm. Both absent: a legacy log (epochs 1–5, BLAKE3), as every log
	// before Epoch 6 is. From Epoch 6 both are required, and the algorithm is
	// the log's hash profile: "sha-256" (the default profile, the spec's
	// evidence tree) or "sha-384" (the CNSA 2.0 profile). Nothing is assumed
	// when it is missing (docs/poc/WP1-HASH-DECISION.md, docs/crypto/CNSA2.md,
	// docs/epoch6-migration.md).
	// A log's head records them; the witness refuses a log whose head says
	// otherwise. Changing them means a new epoch: a new primary_dir and
	// `witness init`, never an edit of a running log.
	LogEpoch   uint64 `json:"log_epoch,omitempty"`
	LogHashAlg string `json:"log_hash_alg,omitempty"`
	// AnchorPublicSHA384 allows anchoring sha-384 profile heads to a public
	// Rekor (as a SHA-384 hashedrekord). Default false: they are anchored
	// to the second witness (D13) only. sha-256 heads may always be anchored
	// publicly; a sha-384 head is never anchored by a SHA-256 digest
	// (internal/anchorpolicy).
	AnchorPublicSHA384 bool `json:"anchor_public_sha384,omitempty"`
}

// AnchorPolicy is the anchoring part of the config.
func (c *Config) AnchorPolicy() anchorpolicy.Config {
	return anchorpolicy.Config{PublicSHA384: c.AnchorPublicSHA384}
}

// ValidateWatch rejects watch paths that are relative, empty or not clean.
// A relative path would be resolved against wherever `witness init` ran.
func (c *Config) ValidateWatch() error {
	for _, l := range []struct {
		name  string
		paths []string
	}{{"watch_files", c.WatchFiles}, {"watch_dirs", c.WatchDirs}} {
		for i, p := range l.paths {
			if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) != p {
				return fmt.Errorf("%s[%d]: %q must be a clean absolute path", l.name, i, p)
			}
		}
	}
	return nil
}

// EventFeed is one named feed: lines in Path are recorded as Source.
type EventFeed struct {
	Path   string `json:"path"`
	Source string `json:"source"`
}

var feedSourceRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,31}$`)

// reservedSources are written by the witness itself or its built-in bridges; a
// feed using one could pass its lines off as theirs.
var reservedSources = map[string]bool{"witness": true, "witness-init": true, "sbh": true, "farm": true, "pipelock": true, "drift": true, "migrate": true, "pd": true, "pd-system": true, "mirror": true, "enforcer": true, "anomaly": true, "operator": true}

// ValidateEventFeeds rejects a feed list a reader of the log could be misled
// by: an empty path, a malformed, reserved or repeated source, or one file
// configured twice.
func (c *Config) ValidateEventFeeds() error {
	sources, paths := map[string]bool{}, map[string]bool{}
	for i, f := range c.EventFeeds {
		switch {
		case f.Path == "":
			return fmt.Errorf("event_feeds[%d]: path is empty", i)
		case !feedSourceRE.MatchString(f.Source):
			return fmt.Errorf("event_feeds[%d]: source %q must match %s", i, f.Source, feedSourceRE)
		case reservedSources[f.Source]:
			return fmt.Errorf("event_feeds[%d]: source %q is reserved for the witness's own records", i, f.Source)
		case sources[f.Source]:
			return fmt.Errorf("event_feeds[%d]: source %q used twice", i, f.Source)
		case paths[filepath.Clean(f.Path)]:
			return fmt.Errorf("event_feeds[%d]: path %s used twice", i, f.Path)
		}
		sources[f.Source], paths[filepath.Clean(f.Path)] = true, true
	}
	return nil
}

// DowntimeAlert is the configured clean-stop threshold, defaulting to 10 minutes.
func (c *Config) DowntimeAlert() time.Duration {
	if c.DowntimeAlertMinutes > 0 {
		return time.Duration(c.DowntimeAlertMinutes) * time.Minute
	}
	return 10 * time.Minute
}

// MirrorEscalation is the configured failure count, defaulting to 3.
func (c *Config) MirrorEscalation() int {
	if c.MirrorEscalateAfter > 0 {
		return c.MirrorEscalateAfter
	}
	return 3
}

// FarmSilence is the configured silence threshold, defaulting to 10 minutes.
func (c *Config) FarmSilence() time.Duration {
	if c.FarmSilenceMinutes > 0 {
		return time.Duration(c.FarmSilenceMinutes) * time.Minute
	}
	return 10 * time.Minute
}

// DefaultConfig returns a config with sensible defaults.
func DefaultConfig() *Config {
	home, _ := os.UserHomeDir()
	return &Config{
		PrimaryDir:       filepath.Join(home, ".witness", "primary"),
		DriftIntervalSec: 30,
	}
}

// Load reads the config file at path. If the file does not exist, returns DefaultConfig.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return DefaultConfig(), nil
		}
		return nil, err
	}
	cfg := DefaultConfig()
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, err
	}
	// Allow SBH audit path override via environment
	if p := os.Getenv("SBH_AUDIT_PATH"); p != "" {
		cfg.SBHAuditPath = p
	}
	if p := os.Getenv("SBH_DECISION_LOG"); p != "" {
		cfg.SBHDecisionLogPath = p
	}
	if p := os.Getenv("SBH_SESSION_LOG"); p != "" {
		cfg.SBHSessionLogPath = p
	}
	if p := os.Getenv("FARM_EVENTS_PATH"); p != "" {
		cfg.FarmEventsPath = p
	}
	return cfg, nil
}

// Save writes the config to path, creating parent directories as needed.
func (c *Config) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}

// Path returns the default config file location.
func Path() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".witness", "config.json")
}
