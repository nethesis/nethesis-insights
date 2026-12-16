// Copyright (C) 2026 Nethesis S.r.l.
// SPDX-License-Identifier: GPL-3.0-or-later

package threat

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

// Threat Shield cross-system reads for the operator UI, kept in a separate
// file so store.go, the write path used by ingest and consensus, does not
// balloon -- the same split as internal/store/logs's store.go/ui.go. None of
// these take the write mutex, every one is bounded, none of them is on the
// ingest or consensus path, and every one runs on the read pool (s.db.R()),
// so however slow a page is it never holds the writer's connection.

// ListBlocklistEntries returns the promoted entries including expired ones
// not yet swept, newest listing first -- the operator wants to see what just
// happened, whereas the feed wants a stable order.
func (s *Store) ListBlocklistEntries(ctx context.Context, limit int) ([]BlocklistRow, error) {
	return s.queryBlocklist(ctx, `
		SELECT attacker_ip, first_listed_at, last_seen_at, expires_at,
		       distinct_systems, scenarios, listing_reason
		FROM threat_blocklist
		ORDER BY last_seen_at DESC, attacker_ip
		LIMIT ?
	`, clampLimit(limit))
}

// threatEventsQuery builds the events listing with only the filters given.
// A `(? = '' OR col = ?)` form would be one statement for every case, but it
// hides both filters from the planner, which then walks every retained event
// newest first looking for a match (TestThreatEventFiltersUseTheirIndex).
func threatEventsQuery(systemID, attackerIP string, limit int) (string, []any) {
	var where []string
	var args []any
	if systemID != "" {
		where, args = append(where, "system_id = ?"), append(args, systemID)
	}
	if attackerIP != "" {
		where, args = append(where, "attacker_ip = ?"), append(args, attackerIP)
	}
	query := `
		SELECT id, system_id, attacker_ip, scenario, observed_at, hit_count, metadata
		FROM threat_events`
	if len(where) > 0 {
		query += "\n\t\tWHERE " + strings.Join(where, " AND ")
	}
	query += `
		ORDER BY observed_at DESC
		LIMIT ?`
	return query, append(args, clampLimit(limit))
}

// ListThreatEvents returns recent sanitized events, optionally filtered by
// system and by attacker address -- the "who reported this IP" question.
func (s *Store) ListThreatEvents(ctx context.Context, systemID, attackerIP string, limit int) ([]ThreatEventRow, error) {
	query, args := threatEventsQuery(systemID, attackerIP, limit)
	rows, err := s.db.R().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list threat events: %w", err)
	}
	defer func() { _ = rows.Close() }()

	result := []ThreatEventRow{}
	for rows.Next() {
		var (
			r        ThreatEventRow
			metadata sql.NullString
		)
		if err := rows.Scan(&r.ID, &r.SystemID, &r.AttackerIP, &r.Scenario,
			&r.ObservedAt, &r.HitCount, &metadata); err != nil {
			return nil, fmt.Errorf("store: scan threat event: %w", err)
		}
		if metadata.Valid && metadata.String != "" {
			_ = json.Unmarshal([]byte(metadata.String), &r.Metadata)
		}
		result = append(result, r)
	}
	return result, rows.Err()
}

// ThreatDailyStats returns distinct addresses and total hits per UTC day and
// scenario, newest day first, computed from the raw events still retained.
//
// It is read live rather than from a rollup table. A rollup recomputed every
// pass while the prune cut mid-day re-rolled the oldest day from whatever the
// prune had left, so every day past retention ended up describing only its
// last few minutes. The day bucket is integer division on the millis column,
// with the label formatted in Go.
//
// Unlike every other UI listing, this one takes no limit: THREAT_EVENT_RETENTION
// already bounds how many (day, scenario) groups exist -- a row-count LIMIT on
// top of that cut days short instead of bounding an otherwise-unbounded query,
// since a retention window a few scenarios wider than 200/7 rows silently lost
// its oldest kept day mid-scenario. The caller (internal/ui/threat) caches the
// result instead: the scan is the slowest read in this store (98 s on
// production) and holds one of the read pool's two connections for its
// duration. It no longer holds the writer's, which is what used to make
// ingest writes time out behind it.
func (s *Store) ThreatDailyStats(ctx context.Context) ([]ThreatDailyRow, error) {
	rows, err := s.db.R().QueryContext(ctx, `
		SELECT observed_at / ?, scenario, COUNT(DISTINCT attacker_ip), SUM(hit_count)
		FROM threat_events
		GROUP BY observed_at / ?, scenario
		ORDER BY observed_at / ? DESC, scenario
	`, dayMillis, dayMillis, dayMillis)
	if err != nil {
		return nil, fmt.Errorf("store: threat daily stats: %w", err)
	}
	defer func() { _ = rows.Close() }()

	result := []ThreatDailyRow{}
	for rows.Next() {
		var (
			dayIdx int64
			r      ThreatDailyRow
		)
		if err := rows.Scan(&dayIdx, &r.Scenario, &r.DistinctIPs, &r.TotalHits); err != nil {
			return nil, fmt.Errorf("store: scan threat daily stats: %w", err)
		}
		r.Day = DayString(dayIdx * dayMillis)
		result = append(result, r)
	}
	return result, rows.Err()
}

// ThreatIngestStats returns the per-day, per-system ingest accounting --
// what each node contributed and, more usefully, what was dropped and why.
func (s *Store) ThreatIngestStats(ctx context.Context, limit int) ([]ThreatIngestRow, error) {
	rows, err := s.db.R().QueryContext(ctx, `
		SELECT day, system_id, accepted, duplicates,
		       dropped_type, dropped_scope, dropped_origin, dropped_bad_ip,
		       dropped_private_ip, dropped_time, truncated
		FROM threat_ingest_daily
		ORDER BY day DESC, system_id
		LIMIT ?
	`, clampLimit(limit))
	if err != nil {
		return nil, fmt.Errorf("store: threat ingest stats: %w", err)
	}
	defer func() { _ = rows.Close() }()

	result := []ThreatIngestRow{}
	for rows.Next() {
		var r ThreatIngestRow
		if err := rows.Scan(&r.Day, &r.SystemID, &r.Accepted, &r.Duplicates,
			&r.DroppedType, &r.DroppedScope, &r.DroppedOrigin, &r.DroppedBadIP,
			&r.DroppedPrivateIP, &r.DroppedTime, &r.Truncated); err != nil {
			return nil, fmt.Errorf("store: scan threat ingest stats: %w", err)
		}
		result = append(result, r)
	}
	return result, rows.Err()
}

// ThreatSystemRow is one system's aggregate contribution to Threat Shield --
// the blocklist pipeline's counterpart to store.SystemRow, which aggregates
// the log pipeline instead.
type ThreatSystemRow struct {
	SystemID          string
	FirstDay, LastDay string
	Accepted          int
	Duplicates        int
	Dropped           int
	Truncated         int
	Events            int
	DistinctIPs       int
	DistinctScenarios int
	TotalHits         int64
	LastEventAt       *int64
}

// ListThreatSystems aggregates per system_id across both Threat Shield
// tables. threat_ingest_daily is the driving table -- RecordIngestCounters
// (internal/api/threat/threat.go) writes one row there for every POST
// /v1/events regardless of outcome, so it is the complete set of
// systems that have ever reported, including ones whose every event was
// dropped or duplicate and therefore never made it into threat_events.
func (s *Store) ListThreatSystems(ctx context.Context) ([]ThreatSystemRow, error) {
	rows, err := s.db.R().QueryContext(ctx, `
		WITH ingest AS (
			SELECT system_id,
			       min(day) AS first_day, max(day) AS last_day,
			       sum(accepted) AS accepted, sum(duplicates) AS duplicates,
			       sum(dropped_type + dropped_scope + dropped_origin + dropped_bad_ip
			           + dropped_private_ip + dropped_time) AS dropped,
			       sum(truncated) AS truncated
			FROM threat_ingest_daily
			GROUP BY system_id
		), events AS (
			SELECT system_id,
			       count(*) AS events,
			       count(DISTINCT attacker_ip) AS distinct_ips,
			       count(DISTINCT scenario) AS distinct_scenarios,
			       coalesce(sum(hit_count), 0) AS total_hits,
			       max(observed_at) AS last_event_at
			FROM threat_events
			GROUP BY system_id
		)
		SELECT i.system_id, i.first_day, i.last_day, i.accepted, i.duplicates, i.dropped, i.truncated,
		       coalesce(e.events, 0), coalesce(e.distinct_ips, 0), coalesce(e.distinct_scenarios, 0),
		       coalesce(e.total_hits, 0), e.last_event_at
		FROM ingest i
		LEFT JOIN events e ON e.system_id = i.system_id
		ORDER BY i.last_day DESC, i.system_id
	`)
	if err != nil {
		return nil, fmt.Errorf("store: list threat systems: %w", err)
	}
	defer func() { _ = rows.Close() }()

	result := []ThreatSystemRow{}
	for rows.Next() {
		var r ThreatSystemRow
		var lastEventAt sql.NullInt64
		if err := rows.Scan(&r.SystemID, &r.FirstDay, &r.LastDay, &r.Accepted, &r.Duplicates, &r.Dropped, &r.Truncated,
			&r.Events, &r.DistinctIPs, &r.DistinctScenarios, &r.TotalHits, &lastEventAt); err != nil {
			return nil, fmt.Errorf("store: scan threat system row: %w", err)
		}
		if lastEventAt.Valid {
			v := lastEventAt.Int64
			r.LastEventAt = &v
		}
		result = append(result, r)
	}
	return result, rows.Err()
}

// ListThreatAllowlist returns every allowlist entry, expired ones included:
// "this used to be excluded and no longer is" is a question the operator page
// has to be able to answer.
func (s *Store) ListThreatAllowlist(ctx context.Context) ([]AllowlistRow, error) {
	return s.queryAllowlist(ctx, `
		SELECT cidr, reason, created_by, created_at, expires_at
		FROM threat_allowlist
		ORDER BY cidr
	`)
}

// FeedMachineRow is one machine's use of one feed through one client over
// a range of days: the first day it asked, its latest request's time and
// address, and its summed counts.
type FeedMachineRow struct {
	SystemID, Feed, Client string
	FirstDay               string
	LastSeenAt             int64
	LastIP                 string
	Requests               int64
	Downloads              int64
	NotModified            int64
}

// FeedDownloadMachines returns one row per (system_id, feed, client) with a
// download row from since's UTC day onward, latest request first. prefix,
// when not empty, keeps only system_ids starting with it -- an exact id is
// its own prefix. limit <= 0 applies defaultListLimit.
//
// The day bound is what keeps this cheap, as in FeedDownloadStats: a range
// on the primary key's leading column. A machine's latest address is read
// off the row of its latest day, joined on the full primary key: the
// recorder stamps last_seen_at inside the row's day, so the latest day's
// row holds the group's latest last_seen_at, and the join is one key lookup
// per group instead of a per-row subquery over the whole range. instr()
// rather than LIKE because LIKE ignores ASCII case and would need its own
// escaping; instr is an exact, case-sensitive substring test.
func (s *Store) FeedDownloadMachines(ctx context.Context, since int64, prefix string, limit int) ([]FeedMachineRow, error) {
	rows, err := s.db.R().QueryContext(ctx, `
		SELECT g.system_id, g.feed, g.client, g.first_day,
		       d.last_seen_at, d.last_ip, g.requests, g.downloads, g.not_modified
		FROM (
			SELECT system_id, feed, client,
			       MIN(day) AS first_day, MAX(day) AS last_day,
			       SUM(requests) AS requests, SUM(downloads) AS downloads,
			       SUM(not_modified) AS not_modified
			FROM threat_feed_downloads_daily
			WHERE day >= ? AND (? = '' OR instr(system_id, ?) = 1)
			GROUP BY system_id, feed, client
		) g
		JOIN threat_feed_downloads_daily d
		  ON d.day = g.last_day AND d.feed = g.feed
		 AND d.client = g.client AND d.system_id = g.system_id
		ORDER BY d.last_seen_at DESC, g.system_id, g.feed, g.client
		LIMIT ?
	`, DayString(since), prefix, prefix, clampLimit(limit))
	if err != nil {
		return nil, fmt.Errorf("store: feed download machines: %w", err)
	}
	defer func() { _ = rows.Close() }()

	result := []FeedMachineRow{}
	for rows.Next() {
		var r FeedMachineRow
		if err := rows.Scan(&r.SystemID, &r.Feed, &r.Client, &r.FirstDay,
			&r.LastSeenAt, &r.LastIP, &r.Requests, &r.Downloads, &r.NotModified); err != nil {
			return nil, fmt.Errorf("store: scan feed download machines: %w", err)
		}
		result = append(result, r)
	}
	return result, rows.Err()
}
