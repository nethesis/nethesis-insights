// Copyright (C) 2026 Nethesis S.r.l.
// SPDX-License-Identifier: GPL-3.0-or-later

// Command threatd runs Threat Shield as its own service: CrowdSec ban
// decisions in, the fleet-consensus blocklist out, and the allowlist review
// queue -- see internal/api/threat and internal/ui/threat. Authentication
// happens at the proxy (Traefik's forwardAuth calls authd); this process
// trusts a request only when it arrives from a configured trusted proxy
// (TRUSTED_PROXY_CIDRS), which is also what makes X-Forwarded-For safe to
// read for the reporter-own-address check.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	threatapi "github.com/nethesis/nethesis-insights/internal/api/threat"
	"github.com/nethesis/nethesis-insights/internal/blocklist"
	"github.com/nethesis/nethesis-insights/internal/model"
	"github.com/nethesis/nethesis-insights/internal/platform/httpx"
	"github.com/nethesis/nethesis-insights/internal/platform/ingestq"
	"github.com/nethesis/nethesis-insights/internal/platform/metrics"
	"github.com/nethesis/nethesis-insights/internal/platform/svc"
	threatstore "github.com/nethesis/nethesis-insights/internal/store/threat"
	"github.com/nethesis/nethesis-insights/internal/threat"
	"github.com/nethesis/nethesis-insights/internal/ui/chrome"
	threatui "github.com/nethesis/nethesis-insights/internal/ui/threat"
)

// newUIServer builds threatd's operator UI listener, or nil when
// UI_LISTEN_ADDR is empty -- the UI is off unless an operator explicitly
// turns it on. retention is THREAT_EVENT_RETENTION: /stats needs it to know
// which of the days it shows is the oldest one, cut mid-day by the rolling
// prune rather than complete.
func newUIServer(addr, basePath string, r threatui.Reader, feed, basic threatui.Feed, w threatui.Writer, rt threatui.Runtime, adminKey string, info chrome.Info, retention time.Duration) *http.Server {
	if addr == "" {
		return nil
	}
	handler, err := threatui.NewServer(r, feed, basic, w, rt, chrome.Config{
		BasePath: basePath,
		AdminKey: adminKey,
		Info:     info,
	}, retention, func() int64 { return time.Now().UnixMilli() })
	if err != nil {
		slog.Error("failed to build the operator UI", "error", err)
		os.Exit(1)
	}
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
}

// ingestLimits is every threatd setting outside blocklist.Config that must
// also be positive to start safely: the ingest queue's bounds and the two
// per-request caps. Grouped only so validateConfig takes one extra parameter
// instead of five.
type ingestLimits struct {
	QueueSize             int
	QueueWorkers          int
	QueueTimeout          time.Duration
	MaxDecisions          int
	MaxAllowlistPerSystem int
}

// validateConfig refuses a Threat Shield configuration threatd must not run
// with. Every problem is reported at once, each naming its variable, so the
// line in systemctl status says what to fix. It no longer covers only the
// consensus pass: the ingest queue and the two per-request caps have no
// floor of their own, and a zero or negative value there loses data as
// silently as a bad consensus setting does.
func validateConfig(cfg blocklist.Config, interval time.Duration, limits ingestLimits) error {
	var errs []error
	if interval <= 0 {
		// time.NewTicker panics on it: a crash loop under Restart=always.
		errs = append(errs, fmt.Errorf("BLOCKLIST_CONSENSUS_INTERVAL must be positive, got %s", interval))
	}
	if cfg.MinSystems < blocklist.MinSystemsFloor {
		errs = append(errs, fmt.Errorf("BLOCKLIST_MIN_SYSTEMS must be at least %d, got %d", blocklist.MinSystemsFloor, cfg.MinSystems))
	}
	if cfg.Window <= 0 {
		errs = append(errs, fmt.Errorf("BLOCKLIST_WINDOW must be positive, got %s", cfg.Window))
	}
	if interval > 0 && cfg.Window > 0 && interval > cfg.Window {
		// A pass counts ConsensusCandidates(now - Window); a sighting that
		// both lands and ages out of the window between two passes is never
		// seen by any of them. Equal is fine -- every sighting is still
		// inside the window for at least one pass.
		errs = append(errs, fmt.Errorf("BLOCKLIST_CONSENSUS_INTERVAL (%s) must not exceed BLOCKLIST_WINDOW (%s)", interval, cfg.Window))
	}
	if cfg.TTL < cfg.Window {
		// A listing expires TTL after its last sighting, which is inside the
		// window: a shorter TTL writes an entry already expired.
		errs = append(errs, fmt.Errorf("BLOCKLIST_TTL (%s) must be at least BLOCKLIST_WINDOW (%s)", cfg.TTL, cfg.Window))
	}
	if cfg.MaxEntries <= 0 {
		errs = append(errs, fmt.Errorf("BLOCKLIST_MAX_ENTRIES must be positive, got %d", cfg.MaxEntries))
	}
	if cfg.Retention < cfg.Window {
		// Events pruned before the window closes are never counted.
		errs = append(errs, fmt.Errorf("THREAT_EVENT_RETENTION (%s) must be at least BLOCKLIST_WINDOW (%s)", cfg.Retention, cfg.Window))
	}
	if cfg.AllowlistRequestRetention <= 0 {
		errs = append(errs, fmt.Errorf("THREAT_ALLOWLIST_REQUEST_RETENTION must be positive, got %s", cfg.AllowlistRequestRetention))
	}
	if cfg.IngestRetention < regularWindow {
		// threatd_regular_systems reads regularWindowDays of ingest
		// accounting; a shorter retention would undercount it silently.
		errs = append(errs, fmt.Errorf("THREAT_INGEST_RETENTION must be at least %s, got %s", regularWindow, cfg.IngestRetention))
	}
	if cfg.BasicMaxEntries <= 0 {
		errs = append(errs, fmt.Errorf("BLOCKLIST_BASIC_MAX_ENTRIES must be positive, got %d", cfg.BasicMaxEntries))
	} else if cfg.BasicMaxEntries > cfg.MaxEntries {
		// The basic feed is the free tier: it must never carry more
		// addresses than the one the entitlement buys.
		errs = append(errs, fmt.Errorf("BLOCKLIST_BASIC_MAX_ENTRIES (%d) must not exceed BLOCKLIST_MAX_ENTRIES (%d)", cfg.BasicMaxEntries, cfg.MaxEntries))
	}
	if cfg.BasicDelay < time.Millisecond {
		// A zero delay would publish every entry the moment it is listed,
		// handing the full feed out without the entitlement. Sub-millisecond
		// counts as zero: first_listed_at is in milliseconds, and the
		// blocklist package truncates the delay to match.
		errs = append(errs, fmt.Errorf("BLOCKLIST_BASIC_DELAY must be at least 1ms, got %s", cfg.BasicDelay))
	}
	if limits.QueueSize <= 0 {
		errs = append(errs, fmt.Errorf("THREAT_QUEUE_SIZE must be positive, got %d", limits.QueueSize))
	}
	if limits.QueueWorkers <= 0 {
		errs = append(errs, fmt.Errorf("THREAT_QUEUE_WORKERS must be positive, got %d", limits.QueueWorkers))
	}
	if limits.QueueTimeout <= 0 {
		// ingestq.process calls context.WithTimeout(bg, limits.QueueTimeout):
		// zero or negative makes every queued write fail immediately, after
		// the reporter has already been told 202.
		errs = append(errs, fmt.Errorf("THREAT_QUEUE_TIMEOUT must be positive, got %s", limits.QueueTimeout))
	}
	if limits.MaxDecisions <= 0 {
		errs = append(errs, fmt.Errorf("THREAT_MAX_DECISIONS_PER_REQUEST must be positive, got %d", limits.MaxDecisions))
	}
	if limits.MaxAllowlistPerSystem <= 0 {
		// Silently disables the per-system review-queue cap rather than
		// refusing requests past it.
		errs = append(errs, fmt.Errorf("THREAT_MAX_ALLOWLIST_REQUESTS_PER_SYSTEM must be positive, got %d", limits.MaxAllowlistPerSystem))
	}
	return errors.Join(errs...)
}

// loadStartupConfig reads every one of threatd's numeric and duration
// settings with the strict svc.Getenv* variants and then range-checks the
// result with validateConfig. A set-but-unparseable value -- e.g.
// THREAT_EVENT_RETENTION=30d, which time.ParseDuration rejects -- is
// collected as an error exactly like an in-range check that fails, so a
// startup with several problems reports all of them in one error instead of
// only the first one found or, worse, silently running on whichever
// defaults the bad values happened to fall back to.
func loadStartupConfig() (blocklist.Config, time.Duration, ingestLimits, error) {
	var errs []error
	add := func(err error) { errs = append(errs, err) }

	// Threat Shield. Every one has a default, so an existing deployment
	// picks the pipeline up without being reconfigured.
	consensusInterval, err := svc.GetenvDurationStrict("BLOCKLIST_CONSENSUS_INTERVAL", 5*time.Minute)
	add(err)
	blocklistWindow, err := svc.GetenvDurationStrict("BLOCKLIST_WINDOW", time.Hour)
	add(err)
	blocklistMinSystems, err := svc.GetenvIntStrict("BLOCKLIST_MIN_SYSTEMS", 3)
	add(err)
	blocklistTTL, err := svc.GetenvDurationStrict("BLOCKLIST_TTL", 24*time.Hour)
	add(err)
	blocklistMaxEntries, err := svc.GetenvIntStrict("BLOCKLIST_MAX_ENTRIES", 50000)
	add(err)
	// The basic feed, served to every subscriber without an entitlement,
	// publishes each new address two days after the full feed does: what
	// the entitlement buys is the list as it stands now.
	blocklistBasicDelay, err := svc.GetenvDurationStrict("BLOCKLIST_BASIC_DELAY", 48*time.Hour)
	add(err)
	blocklistBasicMaxEntries, err := svc.GetenvIntStrict("BLOCKLIST_BASIC_MAX_ENTRIES", 15000)
	add(err)
	threatRetention, err := svc.GetenvDurationStrict("THREAT_EVENT_RETENTION", 72*time.Hour)
	add(err)
	threatMaxDecisions, err := svc.GetenvIntStrict("THREAT_MAX_DECISIONS_PER_REQUEST", threat.DefaultMaxDecisions)
	add(err)
	// The review queue's two bounds. A client allowlist request is a
	// permanent row that only a human decision ever deletes, so without
	// these the table grows for the life of the deployment and the review
	// queue reads it. 25 distinct pending CIDRs is far more than a customer
	// with a real exemption to ask for ever needs; 90 days is long enough
	// that a queue nobody has looked at in a quarter is the actual problem,
	// and a pruned ask can simply be made again.
	allowlistMaxPerSystem, err := svc.GetenvIntStrict("THREAT_MAX_ALLOWLIST_REQUESTS_PER_SYSTEM", 25)
	add(err)
	allowlistRequestRetention, err := svc.GetenvDurationStrict("THREAT_ALLOWLIST_REQUEST_RETENTION", 2160*time.Hour)
	add(err)
	// 90 days, long enough that a node that has gone quiet still shows up on
	// /systems for a quarter, well past THREAT_EVENT_RETENTION's default
	// week -- ListThreatSystems is driven by this table, not threat_events.
	threatIngestRetention, err := svc.GetenvDurationStrict("THREAT_INGEST_RETENTION", 2160*time.Hour)
	add(err)

	// The ingest queue. It does not make the writes serial -- SetMaxOpenConns(1)
	// plus the store's write mutex already do that -- it bounds how many
	// decoded, sanitized reports can be waiting on that single writer at once,
	// so a burst of reporters sheds load at the edge with a 503 instead of
	// growing the process until it dies.
	threatQueueSize, err := svc.GetenvIntStrict("THREAT_QUEUE_SIZE", 256)
	add(err)
	threatQueueWorkers, err := svc.GetenvIntStrict("THREAT_QUEUE_WORKERS", 2)
	add(err)
	threatQueueTimeout, err := svc.GetenvDurationStrict("THREAT_QUEUE_TIMEOUT", 30*time.Second)
	add(err)

	cfg := blocklist.Config{
		Window:     blocklistWindow,
		MinSystems: blocklistMinSystems,
		TTL:        blocklistTTL,
		MaxEntries: blocklistMaxEntries,
		Retention:  threatRetention,

		BasicDelay:      blocklistBasicDelay,
		BasicMaxEntries: blocklistBasicMaxEntries,

		IngestRetention:           threatIngestRetention,
		AllowlistRequestRetention: allowlistRequestRetention,
	}
	limits := ingestLimits{
		QueueSize:             threatQueueSize,
		QueueWorkers:          threatQueueWorkers,
		QueueTimeout:          threatQueueTimeout,
		MaxDecisions:          threatMaxDecisions,
		MaxAllowlistPerSystem: allowlistMaxPerSystem,
	}
	add(validateConfig(cfg, consensusInterval, limits))
	return cfg, consensusInterval, limits, errors.Join(errs...)
}

func main() {
	startedAt := time.Now().UnixMilli()

	logLevel := svc.Getenv("LOG_LEVEL", "info")
	svc.SetupLogger(logLevel)

	listenAddr := svc.Getenv("LISTEN_ADDR", ":9595")
	// Empty by default: the operator UI is unauthenticated and fleet-wide, so
	// enabling it is one explicit operator act, never a default.
	uiListenAddr := svc.Getenv("UI_LISTEN_ADDR", "")
	uiBasePath := svc.Getenv("UI_BASE_PATH", "")
	dbPath := svc.Getenv("DB_PATH", "/var/lib/threat/threat.db")
	trustedProxyCIDRs := svc.Getenv("TRUSTED_PROXY_CIDRS", "127.0.0.0/8")
	// Off by default: writing the allowlist is the one operation that can
	// stop the fleet blocking an address, so it stays off until an operator
	// turns it on explicitly.
	adminAPIKey := svc.Getenv("ADMIN_API_KEY", "")

	consensusCfg, consensusInterval, limits, err := loadStartupConfig()
	if err != nil {
		slog.Error("invalid Threat Shield configuration", "error", err)
		os.Exit(1)
	}

	trusted, err := httpx.ParseTrustedProxies(trustedProxyCIDRs)
	if err != nil {
		slog.Error("invalid TRUSTED_PROXY_CIDRS", "error", err)
		os.Exit(1)
	}

	if dir := filepath.Dir(dbPath); dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			slog.Error("failed to create db parent directory", "dir", dir, "error", err)
			os.Exit(1)
		}
	}

	s, err := threatstore.Open(dbPath)
	if err != nil {
		slog.Error("failed to open store", "error", err)
		os.Exit(1)
	}
	defer func() { _ = s.Close() }()

	ctx := context.Background()
	if err := s.Init(ctx); err != nil {
		slog.Error("failed to init store", "error", err)
		os.Exit(1)
	}
	optimize(ctx, s, 0)

	// One registry for the whole process: /metrics on the API mux exposes
	// everything registered into it. consensusName is named once and
	// used twice -- to pre-create the pass metrics' children at 0 and to tag
	// the loop itself -- so the metric and the log line cannot disagree.
	const consensusName = "blocklist consensus"
	// The service name prefixes every metric this package defines
	// (threatd_http_requests_total, ...); the standard go_*/process_*
	// collectors deliberately stay unprefixed.
	reg := metrics.NewRegistry("threatd")
	httpMetrics := metrics.NewHTTP(reg)
	passMetrics := metrics.NewPass(reg, consensusName)
	ingestFullMetrics := metrics.NewIngestQueueFull(reg)
	eventMetrics := metrics.NewResults(reg, "events_total",
		"Decisions received on POST /v1/events, by what ingest did with each: accepted, a dropped_* reason, or truncated.",
		model.ThreatCounterResults...)

	// Threat Shield's consensus pass: no LLM, no gate, no fingerprint.
	snapshot := blocklist.NewSnapshot()
	basicSnapshot := blocklist.NewSnapshot()
	// Feed polls are counted in memory per day, feed, client and system,
	// and the consensus pass flushes them to threat_feed_downloads_daily: a
	// write per poll would put the whole fleet's polling on the single
	// writer.
	downloads := blocklist.NewDownloads()
	consensus := blocklist.New(s, snapshot, basicSnapshot, consensusCfg).WithDownloads(downloads)
	feedNames := []string{blocklist.FeedFull, blocklist.FeedBasic}

	// The queue's handler is bound to the store here, before either the queue
	// or the API server exists: the queue's handler must be fixed at
	// construction, and NewServer takes the already-built queue as a
	// parameter, so this is the one order that works.
	ingestQueue := ingestq.New(limits.QueueSize, limits.QueueTimeout, threatapi.NewConsumer(s))
	ingestQueue.Metrics = &ingestq.Metrics{Full: ingestFullMetrics.Counter("threat_events")}
	ingestQueue.Start(limits.QueueWorkers)
	metrics.RegisterQueueGauges(reg, "threat_events", ingestQueue.Depth, ingestQueue.Cap, ingestQueue.Workers)
	storeGauges := metrics.NewStoreGauges(reg,
		metrics.StoreGauge{Name: "active_systems", Help: "Distinct systems with a threat event observed in the last 24 hours."},
		metrics.StoreGauge{Name: "regular_systems", Help: "Distinct systems that reported on at least 2 of the last 7 UTC days, today included."},
		metrics.StoreGauge{Name: "blocklist_entries", Help: "Addresses in each published blocklist feed: full (the entitled /v1/feed) and basic (/v1/basic-feed).",
			Label: "feed", Values: feedNames},
	)

	handler := threatapi.NewServer(s, ingestQueue, snapshot, basicSnapshot, trusted, threatapi.Config{
		MaxDecisions:               limits.MaxDecisions,
		MaxAllowlistRequestsPerSys: limits.MaxAllowlistPerSystem,
		MaxEventAge:                consensusCfg.Retention,
		Now:                        func() int64 { return time.Now().UnixMilli() },
		Events: func(c model.ThreatCounters) {
			for i, n := range c.ByResult() {
				eventMetrics.Add(model.ThreatCounterResults[i], n)
			}
		},
		FeedServed: func(fr threatapi.FeedRequest) {
			downloads.Record(time.Now().UnixMilli(), blocklist.Poll{
				Feed: fr.Feed, Client: fr.Client, SystemID: fr.SystemID, IP: fr.IP,
				Code: fr.Code, Body: fr.Body,
			})
		},
	}, metrics.Handler(reg), httpMetrics)

	httpServer := &http.Server{
		Addr:              listenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	// The status page's configuration table, built here field by field and
	// never by iterating os.Environ(): an accidental new secret in the
	// environment must not appear on an unauthenticated page just because it
	// was set.
	cfgItems := []chrome.ConfigItem{
		{Name: "LISTEN_ADDR", Value: listenAddr},
		{Name: "UI_LISTEN_ADDR", Value: uiListenAddr},
		{Name: "UI_BASE_PATH", Value: uiBasePath},
		{Name: "DB_PATH", Value: dbPath},
		{Name: "LOG_LEVEL", Value: logLevel},
		{Name: "TRUSTED_PROXY_CIDRS", Value: trustedProxyCIDRs},
		{Name: "ADMIN_API_KEY", Value: svc.SecretState(adminAPIKey != "")},
		{Name: "BLOCKLIST_CONSENSUS_INTERVAL", Value: consensusInterval.String()},
		{Name: "BLOCKLIST_WINDOW", Value: consensusCfg.Window.String()},
		{Name: "BLOCKLIST_MIN_SYSTEMS", Value: strconv.Itoa(consensusCfg.MinSystems)},
		{Name: "BLOCKLIST_TTL", Value: consensusCfg.TTL.String()},
		{Name: "BLOCKLIST_MAX_ENTRIES", Value: strconv.Itoa(consensusCfg.MaxEntries)},
		{Name: "BLOCKLIST_BASIC_DELAY", Value: consensusCfg.BasicDelay.String()},
		{Name: "BLOCKLIST_BASIC_MAX_ENTRIES", Value: strconv.Itoa(consensusCfg.BasicMaxEntries)},
		{Name: "THREAT_EVENT_RETENTION", Value: consensusCfg.Retention.String()},
		{Name: "THREAT_INGEST_RETENTION", Value: consensusCfg.IngestRetention.String()},
		{Name: "THREAT_MAX_DECISIONS_PER_REQUEST", Value: strconv.Itoa(limits.MaxDecisions)},
		{Name: "THREAT_MAX_ALLOWLIST_REQUESTS_PER_SYSTEM", Value: strconv.Itoa(limits.MaxAllowlistPerSystem)},
		{Name: "THREAT_ALLOWLIST_REQUEST_RETENTION", Value: consensusCfg.AllowlistRequestRetention.String()},
		{Name: "THREAT_QUEUE_SIZE", Value: strconv.Itoa(limits.QueueSize)},
		{Name: "THREAT_QUEUE_WORKERS", Value: strconv.Itoa(limits.QueueWorkers)},
		{Name: "THREAT_QUEUE_TIMEOUT", Value: limits.QueueTimeout.String()},
	}

	// s satisfies both threatui.Reader and threatui.Writer; the write routes
	// are reachable only when adminAPIKey is non-empty (chrome.CanWrite), so
	// wiring the writer unconditionally is safe -- an operator who has not
	// set ADMIN_API_KEY still gets the plain read-only dashboard. ingestQueue
	// satisfies threatui.Runtime (Depth/Cap/Workers), the same shape
	// insightsd's queue already reports through logsui.Runtime.
	uiServer := newUIServer(uiListenAddr, uiBasePath, s, snapshot, basicSnapshot, s, ingestQueue, adminAPIKey, chrome.Info{
		StartedAt: startedAt,
		Build:     chrome.BuildInfo(),
		Config:    cfgItems,
	}, consensusCfg.Retention)

	// NEVER log the API key or any credential.
	slog.Info("starting threatd", "listen_addr", listenAddr, "ui_listen_addr", uiListenAddr,
		"db_path", dbPath, "log_level", logLevel, "trusted_proxy_cidrs", trustedProxyCIDRs,
		"queue_size", limits.QueueSize, "queue_workers", limits.QueueWorkers)

	go func() {
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("http server error", "error", err)
			os.Exit(1)
		}
	}()

	if uiServer != nil {
		svc.WarnIfNotLoopback(uiListenAddr)
		slog.Info("operator UI enabled", "ui_listen_addr", uiListenAddr,
			"writes_enabled", adminAPIKey != "")
		go func() {
			if err := uiServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				slog.Error("ui server error", "error", err)
				os.Exit(1)
			}
		}()
	}

	// The consensus loop is started after the listeners so a slow first pass
	// cannot delay readiness. The first pass runs immediately rather than one
	// interval in, so a restart does not leave the feed answering 503 for
	// five minutes with a database full of promoted entries.
	consensusCtx, stopConsensus := context.WithCancel(context.Background())
	consensusDone := svc.RunPassLoop(consensusCtx, consensusName,
		svc.Then(svc.Then(consensus, threatGauges(s, snapshot, basicSnapshot, storeGauges)),
			func(ctx context.Context, now int64) error { optimize(ctx, s, now); return nil }),
		consensusInterval, passMetrics)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	slog.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		slog.Error("graceful shutdown failed", "error", err)
	}
	if uiServer != nil {
		if err := uiServer.Shutdown(shutdownCtx); err != nil {
			slog.Error("ui graceful shutdown failed", "error", err)
		}
	}

	// Stop accepting first, then drain: every queued report was already
	// acknowledged to a reporter that will not send it again.
	ingestQueue.Stop()
	slog.Info("ingest queue drained")

	// The consensus loop holds no acknowledged work -- a cancelled pass just
	// leaves the previous snapshot in place -- so it is stopped last and
	// simply waited on.
	stopConsensus()
	<-consensusDone
	slog.Info("consensus loop stopped")

	// Last, once no request and no pass can record or flush any more: the
	// feed-download counts since the last pass would otherwise be lost.
	flushCtx, cancelFlush := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelFlush()
	if _, err := downloads.Flush(flushCtx, s); err != nil {
		slog.Error("final feed download flush failed", "error", err)
	}
}

// threatd_regular_systems counts a system that reported on at least
// regularMinDays of the last regularWindowDays UTC days, today included. A
// reporter sends only when it has a ban, so threatd_active_systems jumps
// whenever one mass scan touches hundreds of otherwise quiet systems at once;
// requiring a second day keeps those one-off wake-ups out of this count. See
// Store.RegularSystems.
const (
	regularWindowDays = 7
	regularMinDays    = 2
	regularWindow     = regularWindowDays * 24 * time.Hour
)

// optimize refreshes the store's planner statistics, at startup and after
// every consensus pass. A failure is logged and never fails the pass, the
// same as the pass's other housekeeping: stale statistics cost speed, a
// failed pass costs a feed refresh.
func optimize(ctx context.Context, s *threatstore.Store, _ int64) {
	if err := s.Optimize(ctx); err != nil {
		slog.Error("threatd: optimize failed", "error", err)
	}
}

// threatGauges refreshes threatd's database-derived gauges after each
// consensus pass: the systems reporting now, from the store, and each
// published feed's size, from the snapshots the pass just generated -- the
// numbers the fleet actually downloads, after the allowlist and each feed's
// cap. The family is exported only once both feeds are ready: its label set
// is closed, so a feed missing from the reading would be exported as 0, and
// "no feed yet" must not read as an empty blocklist. Both are generated on
// the same pass, so in practice they become ready together.
func threatGauges(s activeSystemsReader, full, basic *blocklist.Snapshot, g *metrics.StoreGauges) func(context.Context, int64) error {
	return func(ctx context.Context, now int64) error {
		active, err := s.ActiveSystems(ctx, now-metrics.ActiveWindow.Milliseconds())
		if err != nil {
			return err
		}
		regular, err := s.RegularSystems(ctx, threatstore.DayString(now-(regularWindow-24*time.Hour).Milliseconds()), regularMinDays)
		if err != nil {
			return err
		}
		reading := metrics.StoreReading{
			"active_systems":  {"": float64(active)},
			"regular_systems": {"": float64(regular)},
		}
		if f, b := full.View(), basic.View(); f.Ready && b.Ready {
			reading["blocklist_entries"] = map[string]float64{
				blocklist.FeedFull:  float64(f.Entries),
				blocklist.FeedBasic: float64(b.Entries),
			}
		}
		g.Set(reading)
		return nil
	}
}

// activeSystemsReader is the store methods threatGauges reads.
// *threatstore.Store satisfies it.
type activeSystemsReader interface {
	ActiveSystems(ctx context.Context, since int64) (int, error)
	RegularSystems(ctx context.Context, sinceDay string, minDays int) (int, error)
}
