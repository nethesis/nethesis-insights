// Copyright (C) 2026 Nethesis S.r.l.
// SPDX-License-Identifier: GPL-3.0-or-later

// Package threat is Threat Shield's storage: ingest, consensus inputs, the
// promoted blocklist, the allowlist and its client-facing review queue, and
// per-day ingest accounting. There is no rollup table: daily stats are read
// live from the retained raw events (see ThreatDailyStats in ui.go), so
// threat history is exactly THREAT_EVENT_RETENTION long. It is threatd's
// only store package -- a separate SQLite file from the logs and sizing
// pipelines, sharing nothing with them but the sqlitex runtime settings.
package threat

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/nethesis/nethesis-insights/internal/model"
	"github.com/nethesis/nethesis-insights/internal/platform/sqlitex"
)

// Store is Threat Shield's SQLite-backed store: ingest, consensus inputs, the
// promoted blocklist, allowlist management and the operator UI's reads.
//
// Two pools, and which one a method uses is a correctness decision. Write
// methods take the shared write mutex (sqlitex.DB.Lock/Unlock) and run on
// the writer's one connection (s.db), including any read that must be atomic
// with the write -- UpsertAllowlistRequest's per-system bound is the example.
// Read methods take no lock and run on the read pool (s.db.R()), so a slow
// one never sits between an ingest write and the connection it needs. Each
// read there is a fresh WAL read transaction and sees every commit that
// finished before it started, which is all the consensus pass and the
// operator UI rely on: both read only after the write they follow returned.
type Store struct {
	db *sqlitex.DB
}

// readConns is the size of the read pool. Two, for the host this runs on:
// two vCPUs, and retained events larger than the page cache, so a heavy
// operator page and the consensus pass can read side by side and a third
// reader would only compete for the same disk. A third concurrent read
// waits in database/sql for a free read connection -- never in front of
// ingest.
const readConns = 2

// Open opens the Threat Shield database at path with the project's standard
// SQLite runtime settings (WAL, busy_timeout, a single writer connection
// plus the write mutex) and a query_only read pool of readConns
// connections -- see internal/platform/sqlitex.
//
// The read pool exists because without it every read borrowed the writer's
// connection: on production the /stats scan held it for 98 s, and ingest
// writes queued behind it ran out of THREAT_QUEUE_TIMEOUT and were lost
// (TestSlowReadDoesNotStallIngest).
func Open(path string) (*Store, error) {
	db, err := sqlitex.OpenWithReaders(path, readConns)
	if err != nil {
		return nil, fmt.Errorf("threat: open: %w", err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

// Init creates Threat Shield's tables if they do not already exist: the raw
// event stream, the promoted blocklist, the hand-maintained allowlist,
// ingest accounting, and the client-facing allowlist request queue with its
// review and audit trails.
func (s *Store) Init(ctx context.Context) error {
	s.db.Lock()
	defer s.db.Unlock()

	stmts := []string{
		// attacker_ip is always a normalized netip.Addr.String(), which is
		// what lets a portable TEXT column behave like Postgres INET: text
		// equality is address identity.
		//
		// No surrogate key: an event's identity is the dedup key below. An
		// id TEXT PRIMARY KEY used to sit here, read by nothing, and its
		// unique index was one more B-tree write per event and ~20% of the
		// table's live size. The batched prune deletes by rowid.
		`CREATE TABLE IF NOT EXISTS threat_events (
			system_id TEXT,
			attacker_ip TEXT,
			scenario TEXT,
			observed_at INTEGER,
			hit_count INTEGER,
			metadata TEXT
		)`,
		// Redelivery idempotency: a reporter that retries a batch must not be
		// able to inflate hit_count and manufacture its own consensus.
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_threat_events_dedup
			ON threat_events(system_id, attacker_ip, scenario, observed_at)`,
		`CREATE INDEX IF NOT EXISTS idx_threat_events_ip ON threat_events(attacker_ip, observed_at)`,
		`CREATE INDEX IF NOT EXISTS idx_threat_events_observed ON threat_events(observed_at)`,
		`CREATE TABLE IF NOT EXISTS threat_blocklist (
			attacker_ip TEXT PRIMARY KEY,
			first_listed_at INTEGER,
			last_seen_at INTEGER,
			expires_at INTEGER,
			distinct_systems INTEGER,
			scenarios TEXT,
			listing_reason TEXT
		)`,
		`CREATE INDEX IF NOT EXISTS idx_threat_blocklist_expires ON threat_blocklist(expires_at)`,
		`CREATE TABLE IF NOT EXISTS threat_allowlist (
			cidr TEXT PRIMARY KEY,
			reason TEXT,
			created_by TEXT,
			created_at INTEGER,
			expires_at INTEGER
		)`,
		// Ingest accounting. Without it, "this node contributes nothing and
		// here is which rule is dropping it" is answerable only from logs.
		`CREATE TABLE IF NOT EXISTS threat_ingest_daily (
			day TEXT,
			system_id TEXT,
			accepted INTEGER,
			duplicates INTEGER,
			dropped_type INTEGER,
			dropped_scope INTEGER,
			dropped_origin INTEGER,
			dropped_bad_ip INTEGER,
			dropped_private_ip INTEGER,
			dropped_time INTEGER,
			truncated INTEGER,
			PRIMARY KEY (day, system_id)
		)`,
		// Feed downloads per UTC day, feed ("full", "basic"), client
		// ("nethsecurity", "crowdsec", "direct": which public base URL was
		// called, see blocklist.ClientForPrefix) and system. The counters
		// ACCUMULATE, like threat_ingest_daily: every AddFeedDownloads adds
		// its counts to the row, it never overwrites one, because each flush
		// carries only what was counted since the previous one (see
		// blocklist.Downloads). last_ip and last_seen_at are the latest
		// request's and are kept by last_seen_at, never by arrival order.
		// last_seen_at always falls inside the row's day -- the recorder
		// derives the day from the same instant -- which is what lets
		// FeedDownloadMachines read a machine's latest address off its
		// latest day's row. The distinct systems per (day, feed) that got
		// the list or a 304 are the adoption number; system_id is the
		// forwarded, already-authenticated Basic username, and last_ip is a
		// customer's public address. Pruned with threat_ingest_daily, on
		// THREAT_INGEST_RETENTION.
		`CREATE TABLE IF NOT EXISTS threat_feed_downloads_daily (
			day TEXT,
			feed TEXT,
			client TEXT,
			system_id TEXT,
			requests INTEGER,
			downloads INTEGER,
			not_modified INTEGER,
			last_ip TEXT,
			last_seen_at INTEGER,
			PRIMARY KEY (day, feed, client, system_id)
		)`,

		// --- Allowlist management ---
		//
		// threat_allowlist itself (above) is unchanged. These three tables add
		// a client-facing request queue and its audit trail on top of it, with
		// no path from a request to a live entry that does not pass through an
		// explicit admin decision -- see the "no automatic promotion" rule in
		// CLAUDE.md.
		//
		// Requests persist per (cidr, system_id) only until a decision is
		// recorded for that cidr: decideAllowlistRequest deletes every
		// request row it covers, not just the one that prompted the review
		// (see threat_allowlist_reviews below and PruneAllowlistRequests for
		// the other way a row goes, by age). "Who asked, and when" survives
		// in the audit trail instead. The counter that ranks the review
		// queue is COUNT(DISTINCT system_id) over this table, mirroring the
		// blocklist's own distinct-systems rule.
		`CREATE TABLE IF NOT EXISTS threat_allowlist_requests (
			cidr TEXT,
			system_id TEXT,
			reason TEXT,
			created_at INTEGER,
			PRIMARY KEY (cidr, system_id)
		)`,
		// The latest decision for a cidr, and nothing more: state is
		// "approved" or "rejected". It does not gate the pending queue --
		// handling a request deletes the threat_allowlist_requests rows that
		// raised it, so a later ask for the same cidr is reviewed on its own
		// merits instead of being silently swallowed by an old decision.
		// Re-reviewing an already-decided cidr overwrites the row rather than
		// erroring, since an admin may reject and then reconsider.
		`CREATE TABLE IF NOT EXISTS threat_allowlist_reviews (
			cidr TEXT PRIMARY KEY,
			state TEXT,
			decided_by TEXT,
			decided_at INTEGER,
			note TEXT
		)`,
		// Append-only, and deliberately never updated or deleted: DELETE on
		// threat_allowlist removes the very row that would otherwise hold the
		// trail, so without this table "who removed the exemption that let
		// this through" is unanswerable -- which is the question that gets
		// asked.
		`CREATE TABLE IF NOT EXISTS threat_allowlist_audit (
			id TEXT PRIMARY KEY,
			cidr TEXT,
			action TEXT,
			actor TEXT,
			at INTEGER,
			detail TEXT
		)`,
		`CREATE INDEX IF NOT EXISTS idx_allowlist_audit_at ON threat_allowlist_audit(at)`,
	}

	for _, stmt := range stmts {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("threat: init: %w", err)
		}
	}

	return nil
}

// defaultListLimit is applied whenever a caller passes limit <= 0. This data
// is served to an unauthenticated UI, so "no limit" is never an option.
const defaultListLimit = 200

// clampLimit applies defaultListLimit whenever the caller passed a
// non-positive value.
func clampLimit(limit int) int {
	if limit <= 0 {
		return defaultListLimit
	}
	return limit
}

const dayMillis = 86400000

// Counts is per-table row counts, for the status page.
type Counts struct {
	Events, BlocklistEntries, AllowlistEntries, PendingRequests int
}

// Counts reports per-table row counts. PendingRequests counts distinct CIDRs
// with an outstanding client request -- the review queue's size -- not the
// number of request rows, which can be many per CIDR.
func (s *Store) Counts(ctx context.Context) (Counts, error) {
	var c Counts
	if err := s.db.R().QueryRowContext(ctx, `SELECT count(*) FROM threat_events`).Scan(&c.Events); err != nil {
		return Counts{}, fmt.Errorf("threat: count events: %w", err)
	}
	if err := s.db.R().QueryRowContext(ctx, `SELECT count(*) FROM threat_blocklist`).Scan(&c.BlocklistEntries); err != nil {
		return Counts{}, fmt.Errorf("threat: count blocklist entries: %w", err)
	}
	if err := s.db.R().QueryRowContext(ctx, `SELECT count(*) FROM threat_allowlist`).Scan(&c.AllowlistEntries); err != nil {
		return Counts{}, fmt.Errorf("threat: count allowlist entries: %w", err)
	}
	if err := s.db.R().QueryRowContext(ctx, `SELECT count(DISTINCT cidr) FROM threat_allowlist_requests`).Scan(&c.PendingRequests); err != nil {
		return Counts{}, fmt.Errorf("threat: count pending requests: %w", err)
	}
	return c, nil
}

// ActiveSystems counts the distinct systems with an event observed at or
// after since, for threatd_active_systems. threat_events rather than
// threat_ingest_daily, because the latter is keyed by day and would make the
// count jump at every UTC midnight.
//
// INDEXED BY, here and in consensusCandidatesQuery: without ANALYZE
// statistics the planner prefers walking idx_threat_events_dedup to sorting,
// and that walk reads every retained event rather than the window. On a
// seven-day production table it took 45 s per call, on what was then the
// store's only connection, and ingest writes queued behind it timed out and
// were lost (TestWindowQueriesSearchObservedAt). Reads have their own pool
// now, but a 45 s read still occupies half of it.
const activeSystemsQuery = `
	SELECT count(DISTINCT system_id)
	FROM threat_events INDEXED BY idx_threat_events_observed
	WHERE observed_at >= ?
`

func (s *Store) ActiveSystems(ctx context.Context, since int64) (int, error) {
	var n int
	if err := s.db.R().QueryRowContext(ctx, activeSystemsQuery, since).Scan(&n); err != nil {
		return 0, fmt.Errorf("threat: count active systems: %w", err)
	}
	return n, nil
}

// RegularSystems counts the distinct systems that reported on at least
// minDays UTC days from sinceDay onward, for threatd_regular_systems.
// threat_ingest_daily rather than threat_events, for two reasons: it records
// a report even when every decision in it was dropped, and it is kept for
// THREAT_INGEST_RETENTION rather than the much shorter event retention.
// (day, system_id) is the primary key, so count(*) per system is its number
// of distinct days.
//
// This exists beside ActiveSystems because a reporter sends only when it has
// a ban to report. A quiet system is therefore invisible until something
// touches it, and one mass scan wakes hundreds of them at once: on
// production one address added 372 first-time systems in ten minutes, and
// almost none reported again. Requiring a second day leaves those out.
func (s *Store) RegularSystems(ctx context.Context, sinceDay string, minDays int) (int, error) {
	var n int
	if err := s.db.R().QueryRowContext(ctx, `
		SELECT count(*) FROM (
			SELECT system_id FROM threat_ingest_daily
			WHERE day >= ?
			GROUP BY system_id
			HAVING count(*) >= ?
		) AS regular`, sinceDay, minDays).Scan(&n); err != nil {
		return 0, fmt.Errorf("threat: count regular systems: %w", err)
	}
	return n, nil
}

// ThreatEventRow is one stored threat_events row.
type ThreatEventRow struct {
	SystemID, AttackerIP, Scenario string
	ObservedAt                     int64
	HitCount                       int64
	Metadata                       map[string]any
}

// ThreatCandidateRow is one (attacker_ip, scenario, system_id) group inside
// the consensus window.
//
// The grouping goes all the way down to system_id deliberately. The obvious
// query -- COUNT(DISTINCT system_id) per (ip, scenario) -- cannot answer
// "how many distinct systems reported this IP at all", because per-scenario
// counts do not sum: one system reporting an IP under two scenarios would
// count twice. Aggregating the scenario list in SQL instead would need
// ARRAY_AGG / GROUP_CONCAT / STRING_AGG, none of which are portable across
// SQLite and Postgres. So the triples come back and Go folds them.
type ThreatCandidateRow struct {
	AttackerIP, Scenario, SystemID string
	Hits                           int64
	LastSeen                       int64
}

// ListingReason is the promotion evidence snapshotted into the blocklist row.
//
// Raw events expire after THREAT_EVENT_RETENTION; without this snapshot,
// "why is this IP listed?" becomes unanswerable a week later -- and that
// question gets asked by whoever's customer just got blocked.
type ListingReason struct {
	Systems       int      `json:"systems"`
	Hits          int64    `json:"hits"`
	Scenarios     []string `json:"scenarios"`
	WindowMinutes int      `json:"window_minutes"`
	MinSystems    int      `json:"min_systems"`
	Rule          string   `json:"rule"`
	DecidedAt     int64    `json:"decided_at"`
}

// BlocklistRow is one promoted entry.
type BlocklistRow struct {
	AttackerIP                           string
	FirstListedAt, LastSeenAt, ExpiresAt int64
	DistinctSystems                      int
	Scenarios                            []string
	Reason                               ListingReason
}

// AllowlistRow is one threat_allowlist row. ExpiresAt is nil for a permanent
// entry.
type AllowlistRow struct {
	CIDR, Reason, CreatedBy string
	CreatedAt               int64
	ExpiresAt               *int64
}

// ThreatDailyRow is one day/scenario aggregate, computed live from the
// retained threat_events (see ThreatDailyStats in ui.go) -- not a stored
// rollup row: there is no rollup table for this pipeline's daily stats.
type ThreatDailyRow struct {
	Day, Scenario string
	DistinctIPs   int
	TotalHits     int64
}

// ThreatIngestRow is one day/system ingest accounting row.
type ThreatIngestRow struct {
	Day, SystemID string
	Accepted      int
	Duplicates    int
	model.ThreatCounters
}

// DayString formats a unix-millis instant as the UTC day key used by
// threat_ingest_daily and the live daily-stats query alike. Day bucketing is
// integer division on the millis column and formatting in Go, never a SQL
// date function -- SQLite and Postgres do not share one.
func DayString(ms int64) string {
	return time.UnixMilli(ms).UTC().Format("2006-01-02")
}

// InsertThreatEvents stores a sanitized batch in one transaction.
//
// ON CONFLICT DO NOTHING against the (system_id, attacker_ip, scenario,
// observed_at) unique index is what makes redelivery safe: a reporter that
// retries cannot inflate hit_count, and therefore cannot manufacture its own
// contribution to consensus. Duplicates are counted, not hidden -- an edge
// retrying constantly is worth seeing in the operator UI.
func (s *Store) InsertThreatEvents(ctx context.Context, systemID string, ev []model.ThreatEvent) (int, int, error) {
	if len(ev) == 0 {
		return 0, 0, nil
	}

	s.db.Lock()
	defer s.db.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, fmt.Errorf("store: insert threat events: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var inserted, duplicates int
	for _, e := range ev {
		metadata, err := json.Marshal(e.Metadata)
		if err != nil {
			return 0, 0, fmt.Errorf("store: marshal threat metadata: %w", err)
		}
		res, err := tx.ExecContext(ctx, `
			INSERT INTO threat_events (system_id, attacker_ip, scenario, observed_at, hit_count, metadata)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT(system_id, attacker_ip, scenario, observed_at) DO NOTHING
		`, systemID, e.AttackerIP, e.Scenario, e.ObservedAt, e.HitCount, string(metadata))
		if err != nil {
			return 0, 0, fmt.Errorf("store: insert threat event: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return 0, 0, fmt.Errorf("store: insert threat event rows: %w", err)
		}
		if n > 0 {
			inserted++
		} else {
			duplicates++
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, 0, fmt.Errorf("store: commit threat events: %w", err)
	}
	return inserted, duplicates, nil
}

// RecordIngestCounters accumulates one request's outcome into the day's row
// for that system.
func (s *Store) RecordIngestCounters(ctx context.Context, day, systemID string, c model.ThreatCounters, duplicates int) error {
	s.db.Lock()
	defer s.db.Unlock()

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO threat_ingest_daily (day, system_id, accepted, duplicates,
			dropped_type, dropped_scope, dropped_origin, dropped_bad_ip,
			dropped_private_ip, dropped_time, truncated)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(day, system_id) DO UPDATE SET
			accepted = threat_ingest_daily.accepted + excluded.accepted,
			duplicates = threat_ingest_daily.duplicates + excluded.duplicates,
			dropped_type = threat_ingest_daily.dropped_type + excluded.dropped_type,
			dropped_scope = threat_ingest_daily.dropped_scope + excluded.dropped_scope,
			dropped_origin = threat_ingest_daily.dropped_origin + excluded.dropped_origin,
			dropped_bad_ip = threat_ingest_daily.dropped_bad_ip + excluded.dropped_bad_ip,
			dropped_private_ip = threat_ingest_daily.dropped_private_ip + excluded.dropped_private_ip,
			dropped_time = threat_ingest_daily.dropped_time + excluded.dropped_time,
			truncated = threat_ingest_daily.truncated + excluded.truncated
	`, day, systemID, c.Accepted, duplicates,
		c.DroppedType, c.DroppedScope, c.DroppedOrigin, c.DroppedBadIP,
		c.DroppedPrivateIP, c.DroppedTime, c.Truncated)
	if err != nil {
		return fmt.Errorf("store: record ingest counters: %w", err)
	}
	return nil
}

// FeedDownloadRow is one system's feed polls on one UTC day through one
// client: every request that reached the feed handler with a system_id,
// the full-body downloads (200 on GET) and the not-modified answers (304)
// among them, and the address and time (unix millis) of the latest one.
type FeedDownloadRow struct {
	Day, Feed, Client, SystemID string
	Requests                    int64
	Downloads                   int64
	NotModified                 int64
	LastIP                      string
	LastSeenAt                  int64
}

// AddFeedDownloads adds a batch of counts to threat_feed_downloads_daily in
// one transaction. It adds, never overwrites: a row already stored for the
// same (day, feed, client, system_id) is incremented by the batch's
// counts, and takes the batch's last_ip only when the batch's last_seen_at
// is not older than the stored one.
func (s *Store) AddFeedDownloads(ctx context.Context, rows []FeedDownloadRow) error {
	if len(rows) == 0 {
		return nil
	}

	s.db.Lock()
	defer s.db.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: add feed downloads: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	for _, r := range rows {
		// last_ip is assigned before last_seen_at and compares against the
		// stored value: every right-hand side in DO UPDATE SET reads the row
		// as it was before the update, whatever the assignment order.
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO threat_feed_downloads_daily
				(day, feed, client, system_id, requests, downloads, not_modified, last_ip, last_seen_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(day, feed, client, system_id) DO UPDATE SET
				requests = threat_feed_downloads_daily.requests + excluded.requests,
				downloads = threat_feed_downloads_daily.downloads + excluded.downloads,
				not_modified = threat_feed_downloads_daily.not_modified + excluded.not_modified,
				last_ip = CASE WHEN excluded.last_seen_at >= threat_feed_downloads_daily.last_seen_at
				               THEN excluded.last_ip ELSE threat_feed_downloads_daily.last_ip END,
				last_seen_at = MAX(threat_feed_downloads_daily.last_seen_at, excluded.last_seen_at)
		`, r.Day, r.Feed, r.Client, r.SystemID, r.Requests, r.Downloads, r.NotModified, r.LastIP, r.LastSeenAt); err != nil {
			return fmt.Errorf("store: add feed downloads: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit feed downloads: %w", err)
	}
	return nil
}

// FeedDownloadDayRow is one (day, feed) total: how many distinct systems
// received the feed that day -- the list or a not-modified answer -- and
// the summed counts across every system that asked. Systems is the
// adoption number, so a system whose every request was refused (a 503
// before the first pass, say) or was a HEAD answered 200 is not in it;
// Requests still counts those requests. A 304 counts whatever the method. A system that called through two clients the
// same day is still one system.
type FeedDownloadDayRow struct {
	Day, Feed   string
	Systems     int
	Requests    int64
	Downloads   int64
	NotModified int64
}

// FeedDownloadStats returns per-day, per-feed totals for the UTC days from
// since's day onward, newest day first and "basic" before "full" within a
// day. limit counts (day, feed) rows; limit <= 0 applies defaultListLimit.
//
// The day bound is what keeps this cheap, not the limit: the table holds
// THREAT_INGEST_RETENTION days of one row per feed and polling system
// (about half a million at fleet scale), LIMIT applies only after
// GROUP BY has folded all of them, and the read pool is two connections
// shared with the consensus pass, so an unbounded scan on every /stats
// render would hold one of them for most of the time. WHERE day >= ? is a
// range on the primary key's leading column.
func (s *Store) FeedDownloadStats(ctx context.Context, since int64, limit int) ([]FeedDownloadDayRow, error) {
	rows, err := s.db.R().QueryContext(ctx, `
		SELECT day, feed,
		       COUNT(DISTINCT CASE WHEN downloads + not_modified > 0 THEN system_id END),
		       SUM(requests), SUM(downloads), SUM(not_modified)
		FROM threat_feed_downloads_daily
		WHERE day >= ?
		GROUP BY day, feed
		ORDER BY day DESC, feed
		LIMIT ?
	`, DayString(since), clampLimit(limit))
	if err != nil {
		return nil, fmt.Errorf("store: feed download stats: %w", err)
	}
	defer func() { _ = rows.Close() }()

	result := []FeedDownloadDayRow{}
	for rows.Next() {
		var r FeedDownloadDayRow
		if err := rows.Scan(&r.Day, &r.Feed, &r.Systems, &r.Requests, &r.Downloads, &r.NotModified); err != nil {
			return nil, fmt.Errorf("store: scan feed download stats: %w", err)
		}
		result = append(result, r)
	}
	return result, rows.Err()
}

// PruneFeedDownloadsDaily drops feed-download rows for days older than
// olderThan and returns how many went. The consensus pass calls it with
// THREAT_INGEST_RETENTION, the same window as PruneThreatIngestDaily, and
// compares the day key as a string for the same reason.
func (s *Store) PruneFeedDownloadsDaily(ctx context.Context, olderThan int64) (int, error) {
	s.db.Lock()
	defer s.db.Unlock()

	res, err := s.db.ExecContext(ctx, `DELETE FROM threat_feed_downloads_daily WHERE day < ?`, DayString(olderThan))
	if err != nil {
		return 0, fmt.Errorf("store: prune feed downloads daily: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: prune feed downloads daily rows: %w", err)
	}
	return int(n), nil
}

// ConsensusCandidates returns every (attacker_ip, scenario, system_id) triple
// observed since the given instant. See ThreatCandidateRow for why the
// grouping goes down to system_id.
//
// INDEXED BY: see activeSystemsQuery.
const consensusCandidatesQuery = `
	SELECT attacker_ip, scenario, system_id, SUM(hit_count), MAX(observed_at)
	FROM threat_events INDEXED BY idx_threat_events_observed
	WHERE observed_at >= ?
	GROUP BY attacker_ip, scenario, system_id
	ORDER BY attacker_ip, scenario, system_id
`

func (s *Store) ConsensusCandidates(ctx context.Context, since int64) ([]ThreatCandidateRow, error) {
	rows, err := s.db.R().QueryContext(ctx, consensusCandidatesQuery, since)
	if err != nil {
		return nil, fmt.Errorf("store: consensus candidates: %w", err)
	}
	defer func() { _ = rows.Close() }()

	result := []ThreatCandidateRow{}
	for rows.Next() {
		var r ThreatCandidateRow
		if err := rows.Scan(&r.AttackerIP, &r.Scenario, &r.SystemID, &r.Hits, &r.LastSeen); err != nil {
			return nil, fmt.Errorf("store: scan consensus candidate: %w", err)
		}
		result = append(result, r)
	}
	return result, rows.Err()
}

// ThreatAllowlist returns the non-expired allowlist entries. The allowlist is
// applied on the consensus pass, not at read, so adding an entry retroactively
// unlists the address rather than merely hiding it from the feed: promote
// declines to add a row and the pass's unlist step deletes any live row the
// entry now covers. Applying it at read would leave the row in place, so
// deleting the entry again would silently republish the address.
func (s *Store) ThreatAllowlist(ctx context.Context, now int64) ([]AllowlistRow, error) {
	return s.queryAllowlist(ctx, `
		SELECT cidr, reason, created_by, created_at, expires_at
		FROM threat_allowlist
		WHERE expires_at IS NULL OR expires_at > ?
		ORDER BY cidr
	`, now)
}

func (s *Store) queryAllowlist(ctx context.Context, query string, args ...any) ([]AllowlistRow, error) {
	rows, err := s.db.R().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: threat allowlist: %w", err)
	}
	defer func() { _ = rows.Close() }()

	result := []AllowlistRow{}
	for rows.Next() {
		var (
			r         AllowlistRow
			reason    sql.NullString
			createdBy sql.NullString
			createdAt sql.NullInt64
			expiresAt sql.NullInt64
		)
		if err := rows.Scan(&r.CIDR, &reason, &createdBy, &createdAt, &expiresAt); err != nil {
			return nil, fmt.Errorf("store: scan allowlist entry: %w", err)
		}
		r.Reason, r.CreatedBy, r.CreatedAt = reason.String, createdBy.String, createdAt.Int64
		if expiresAt.Valid {
			v := expiresAt.Int64
			r.ExpiresAt = &v
		}
		result = append(result, r)
	}
	return result, rows.Err()
}

// UpsertBlocklistEntries promotes or refreshes entries.
//
// first_listed_at is never touched on update: it records when the fleet first
// agreed about this address, and a refresh is not a new listing.
func (s *Store) UpsertBlocklistEntries(ctx context.Context, entries []BlocklistRow) error {
	if len(entries) == 0 {
		return nil
	}

	s.db.Lock()
	defer s.db.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: upsert blocklist: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	for _, e := range entries {
		scenarios, err := json.Marshal(e.Scenarios)
		if err != nil {
			return fmt.Errorf("store: marshal blocklist scenarios: %w", err)
		}
		reason, err := json.Marshal(e.Reason)
		if err != nil {
			return fmt.Errorf("store: marshal listing reason: %w", err)
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO threat_blocklist (attacker_ip, first_listed_at, last_seen_at, expires_at,
				distinct_systems, scenarios, listing_reason)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(attacker_ip) DO UPDATE SET
				last_seen_at = excluded.last_seen_at,
				expires_at = excluded.expires_at,
				distinct_systems = excluded.distinct_systems,
				scenarios = excluded.scenarios,
				listing_reason = excluded.listing_reason
		`, e.AttackerIP, e.FirstListedAt, e.LastSeenAt, e.ExpiresAt,
			e.DistinctSystems, string(scenarios), string(reason))
		if err != nil {
			return fmt.Errorf("store: upsert blocklist entry: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit blocklist: %w", err)
	}
	return nil
}

// ExpireBlocklist removes entries whose TTL has run out. A short TTL is what
// stops rented and NAT addresses lingering after reassignment (design D5).
func (s *Store) ExpireBlocklist(ctx context.Context, now int64) (int, error) {
	s.db.Lock()
	defer s.db.Unlock()

	res, err := s.db.ExecContext(ctx, `DELETE FROM threat_blocklist WHERE expires_at <= ?`, now)
	if err != nil {
		return 0, fmt.Errorf("store: expire blocklist: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: expire blocklist rows: %w", err)
	}
	return int(n), nil
}

// ListBlocklistIPs returns every live entry's address and nothing else.
//
// The consensus pass needs the whole live set to decide which rows the
// allowlist now covers, so unlike ListBlocklist this is uncapped and skips
// the JSON columns. Capping it would leave an allowlisted row in the table
// until it happened to drift inside the feed's cap, and the operator UI
// lists the table directly.
func (s *Store) ListBlocklistIPs(ctx context.Context, now int64) ([]string, error) {
	rows, err := s.db.R().QueryContext(ctx, `
		SELECT attacker_ip FROM threat_blocklist WHERE expires_at > ? ORDER BY attacker_ip
	`, now)
	if err != nil {
		return nil, fmt.Errorf("store: list blocklist ips: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := []string{}
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, fmt.Errorf("store: scan blocklist ip: %w", err)
		}
		out = append(out, ip)
	}
	return out, rows.Err()
}

// DeleteBlocklistEntries removes the named entries, reporting how many rows
// went.
//
// This is how an allowlist entry unlists an address that was already
// promoted: ExpireBlocklist deletes on expires_at alone, so without this an
// exemption would take up to BLOCKLIST_TTL to take effect. One statement per
// address inside one transaction rather than an IN list, because the live
// blocklist can hold far more addresses than SQLite allows bound parameters.
func (s *Store) DeleteBlocklistEntries(ctx context.Context, ips []string) (int, error) {
	if len(ips) == 0 {
		return 0, nil
	}

	s.db.Lock()
	defer s.db.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("store: delete blocklist entries: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	deleted := 0
	for _, ip := range ips {
		res, err := tx.ExecContext(ctx, `DELETE FROM threat_blocklist WHERE attacker_ip = ?`, ip)
		if err != nil {
			return 0, fmt.Errorf("store: delete blocklist entry: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return 0, fmt.Errorf("store: delete blocklist entry rows: %w", err)
		}
		deleted += int(n)
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("store: commit blocklist delete: %w", err)
	}
	return deleted, nil
}

// ListBlocklist returns the live entries that make up the feeds, most
// recently seen first, so a cap keeps the attackers the fleet is still
// seeing. limit <= 0 means every live entry: the consensus pass reads them
// all once and cuts both feeds' caps from that one read, and the UI
// listings' default page size must never become a silent cap on it. The
// served order is the snapshot's own (by address), not this one.
func (s *Store) ListBlocklist(ctx context.Context, now int64, limit int) ([]BlocklistRow, error) {
	if limit <= 0 {
		limit = -1 // SQLite: no limit
	}
	return s.queryBlocklist(ctx, `
		SELECT attacker_ip, first_listed_at, last_seen_at, expires_at,
		       distinct_systems, scenarios, listing_reason
		FROM threat_blocklist
		WHERE expires_at > ?
		ORDER BY last_seen_at DESC, attacker_ip
		LIMIT ?
	`, now, limit)
}

func (s *Store) queryBlocklist(ctx context.Context, query string, args ...any) ([]BlocklistRow, error) {
	rows, err := s.db.R().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list blocklist: %w", err)
	}
	defer func() { _ = rows.Close() }()

	result := []BlocklistRow{}
	for rows.Next() {
		var (
			r         BlocklistRow
			scenarios sql.NullString
			reason    sql.NullString
		)
		if err := rows.Scan(&r.AttackerIP, &r.FirstListedAt, &r.LastSeenAt, &r.ExpiresAt,
			&r.DistinctSystems, &scenarios, &reason); err != nil {
			return nil, fmt.Errorf("store: scan blocklist entry: %w", err)
		}
		// A malformed row degrades to "no detail" rather than failing the
		// whole feed or the whole page.
		if scenarios.Valid && scenarios.String != "" {
			_ = json.Unmarshal([]byte(scenarios.String), &r.Scenarios)
		}
		if reason.Valid && reason.String != "" {
			_ = json.Unmarshal([]byte(reason.String), &r.Reason)
		}
		result = append(result, r)
	}
	return result, rows.Err()
}

// optimizeAnalysisLimit bounds how many rows of each index ANALYZE reads
// when Optimize decides a table needs fresh statistics. Unbounded, the first
// run on a table without statistics reads every index in full -- minutes on
// production, under the write lock. Sampled statistics are all the planner
// needs to tell a range search from a full scan.
const optimizeAnalysisLimit = 1000

// Optimize refreshes the planner statistics SQLite has none of by default.
// Without them it guessed the window reads into full scans; those are now
// pinned with INDEXED BY, and every other query is planned from these.
//
// 0x10002 is the mask SQLite recommends for a long-lived connection: check
// every table, not only those this connection has queried. It runs on the
// writer, under the lock, because ANALYZE writes sqlite_stat1; the sampled
// limit keeps that hold short. threatd calls it at startup and after every
// consensus pass, and it is a no-op when the statistics are still fresh.
func (s *Store) Optimize(ctx context.Context) error {
	s.db.Lock()
	defer s.db.Unlock()

	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("store: optimize: %w", err)
	}
	defer func() { _ = conn.Close() }()

	// analysis_limit is per connection: set it on the one optimize runs on.
	if _, err := conn.ExecContext(ctx, fmt.Sprintf("PRAGMA analysis_limit = %d", optimizeAnalysisLimit)); err != nil {
		return fmt.Errorf("store: optimize: analysis_limit: %w", err)
	}
	if _, err := conn.ExecContext(ctx, "PRAGMA optimize = 0x10002"); err != nil {
		return fmt.Errorf("store: optimize: %w", err)
	}
	return nil
}

// pruneBatchSize bounds how many events one DELETE in PruneThreatEvents
// removes. A var so the test can prove the loop iterates.
var pruneBatchSize = 5000

// PruneThreatEvents drops raw events past the retention window. Nothing
// outlives them: /stats reads the events that are left.
//
// It deletes in batches, taking and releasing the write lock once per batch,
// for the reason internal/store/logs's pruneLoop does: a pass is normally a
// few minutes of events, but the first pass after THREAT_EVENT_RETENTION is
// shortened faces days of them -- millions of rows on production -- and one
// DELETE would hold the lock for minutes while every ingest write queued
// behind it passed THREAT_QUEUE_TIMEOUT and was lost.
func (s *Store) PruneThreatEvents(ctx context.Context, olderThan int64) (int, error) {
	total := 0
	for {
		s.db.Lock()
		res, err := s.db.ExecContext(ctx, `
			DELETE FROM threat_events
			WHERE rowid IN (
				SELECT rowid FROM threat_events INDEXED BY idx_threat_events_observed
				WHERE observed_at < ?
				LIMIT ?
			)
		`, olderThan, pruneBatchSize)
		s.db.Unlock()
		if err != nil {
			return total, fmt.Errorf("store: prune threat events: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, fmt.Errorf("store: prune threat events rows: %w", err)
		}
		total += int(n)
		if n < int64(pruneBatchSize) {
			return total, nil
		}
		// Each batch is its own statement, so a cancelled pass keeps what
		// it already deleted and the next pass carries on.
		if err := ctx.Err(); err != nil {
			return total, err
		}
	}
}

// PruneThreatIngestDaily drops per-system ingest-accounting rows for days
// older than olderThan and returns how many went.
//
// Without this, threat_ingest_daily grows by roughly one row per reporting
// system per day forever, and ListThreatSystems aggregates the whole table
// on every GET /systems. day is stored as the TEXT 'YYYY-MM-DD' key
// DayString formats, so the cutoff is compared as that same string --
// lexical order matches calendar order for a fixed-width date. This window
// is deliberately longer than PruneThreatEvents's: a system that has gone
// quiet should still show up on /systems for a while after its raw events
// have already aged out of threat_events.
func (s *Store) PruneThreatIngestDaily(ctx context.Context, olderThan int64) (int, error) {
	s.db.Lock()
	defer s.db.Unlock()

	res, err := s.db.ExecContext(ctx, `DELETE FROM threat_ingest_daily WHERE day < ?`, DayString(olderThan))
	if err != nil {
		return 0, fmt.Errorf("store: prune threat ingest daily: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: prune threat ingest daily rows: %w", err)
	}
	return int(n), nil
}
