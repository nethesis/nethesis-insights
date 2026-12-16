// Copyright (C) 2026 Nethesis S.r.l.
// SPDX-License-Identifier: GPL-3.0-or-later

package threat

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/nethesis/nethesis-insights/internal/model"
)

func threatEvent(ip, scenario string, observedAt int64, hits int64) model.ThreatEvent {
	return model.ThreatEvent{
		AttackerIP: ip,
		Scenario:   scenario,
		ObservedAt: observedAt,
		HitCount:   hits,
		Metadata:   map[string]any{"duration_seconds": float64(14400)},
	}
}

// Every threat read must answer empty-and-nil on a fresh database, mirroring
// TestUIMethodsOnEmptyDatabase: an operator page that 503s on a new
// deployment is indistinguishable from one that is broken.
func TestThreatMethodsOnEmptyDatabase(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UnixMilli()

	if rows, err := s.ConsensusCandidates(ctx, 0); err != nil || len(rows) != 0 {
		t.Fatalf("ConsensusCandidates: %v, %d rows", err, len(rows))
	}
	if rows, err := s.ThreatAllowlist(ctx, now); err != nil || len(rows) != 0 {
		t.Fatalf("ThreatAllowlist: %v, %d rows", err, len(rows))
	}
	if rows, err := s.ListBlocklist(ctx, now, 0); err != nil || len(rows) != 0 {
		t.Fatalf("ListBlocklist: %v, %d rows", err, len(rows))
	}
	if rows, err := s.ListBlocklistEntries(ctx, 0); err != nil || len(rows) != 0 {
		t.Fatalf("ListBlocklistEntries: %v, %d rows", err, len(rows))
	}
	if rows, err := s.ListThreatEvents(ctx, "", "", 0); err != nil || len(rows) != 0 {
		t.Fatalf("ListThreatEvents: %v, %d rows", err, len(rows))
	}
	if rows, err := s.ThreatDailyStats(ctx); err != nil || len(rows) != 0 {
		t.Fatalf("ThreatDailyStats: %v, %d rows", err, len(rows))
	}
	if rows, err := s.ThreatIngestStats(ctx, 0); err != nil || len(rows) != 0 {
		t.Fatalf("ThreatIngestStats: %v, %d rows", err, len(rows))
	}
	if rows, err := s.ListThreatAllowlist(ctx); err != nil || len(rows) != 0 {
		t.Fatalf("ListThreatAllowlist: %v, %d rows", err, len(rows))
	}
}

// The whole point of the unique index: a reporter that retries a batch must
// not be able to inflate its own contribution to consensus.
func TestInsertThreatEventsIsIdempotent(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	batch := []model.ThreatEvent{
		threatEvent("203.0.113.7", "ssh_bruteforce", 1000, 3),
		threatEvent("203.0.113.8", "port_scan", 1000, 1),
	}

	inserted, duplicates, err := s.InsertThreatEvents(ctx, "sys-a", batch)
	if err != nil {
		t.Fatalf("first insert: %v", err)
	}
	if inserted != 2 || duplicates != 0 {
		t.Fatalf("first insert: inserted=%d duplicates=%d, want 2/0", inserted, duplicates)
	}

	inserted, duplicates, err = s.InsertThreatEvents(ctx, "sys-a", batch)
	if err != nil {
		t.Fatalf("redelivery: %v", err)
	}
	if inserted != 0 || duplicates != 2 {
		t.Fatalf("redelivery: inserted=%d duplicates=%d, want 0/2", inserted, duplicates)
	}

	rows, err := s.ListThreatEvents(ctx, "", "", 0)
	if err != nil {
		t.Fatalf("ListThreatEvents: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("stored rows: got %d, want 2", len(rows))
	}
	for _, r := range rows {
		if r.AttackerIP == "203.0.113.7" && r.HitCount != 3 {
			t.Fatalf("hit_count was inflated by redelivery: got %d, want 3", r.HitCount)
		}
		if r.Metadata["duration_seconds"] != float64(14400) {
			t.Fatalf("metadata round trip: got %v", r.Metadata)
		}
	}
}

// The same address reported by a different system is a different row -- that
// is what makes distinct-system counting possible at all.
func TestInsertThreatEventsSeparatesSystems(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	ev := []model.ThreatEvent{threatEvent("203.0.113.7", "ssh_bruteforce", 1000, 1)}

	if _, _, err := s.InsertThreatEvents(ctx, "sys-a", ev); err != nil {
		t.Fatalf("sys-a: %v", err)
	}
	inserted, _, err := s.InsertThreatEvents(ctx, "sys-b", ev)
	if err != nil {
		t.Fatalf("sys-b: %v", err)
	}
	if inserted != 1 {
		t.Fatalf("inserted: got %d, want 1", inserted)
	}
}

func TestListThreatEventsFilters(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	_, _, _ = s.InsertThreatEvents(ctx, "sys-a", []model.ThreatEvent{
		threatEvent("203.0.113.7", "ssh_bruteforce", 1000, 1),
		threatEvent("203.0.113.8", "port_scan", 2000, 1),
	})
	_, _, _ = s.InsertThreatEvents(ctx, "sys-b", []model.ThreatEvent{
		threatEvent("203.0.113.7", "ssh_bruteforce", 3000, 1),
	})

	all, _ := s.ListThreatEvents(ctx, "", "", 0)
	if len(all) != 3 {
		t.Fatalf("unfiltered: got %d, want 3", len(all))
	}
	// Newest first.
	if all[0].ObservedAt != 3000 {
		t.Fatalf("order: got observed_at %d first, want 3000", all[0].ObservedAt)
	}
	bySystem, _ := s.ListThreatEvents(ctx, "sys-a", "", 0)
	if len(bySystem) != 2 {
		t.Fatalf("by system: got %d, want 2", len(bySystem))
	}
	byIP, _ := s.ListThreatEvents(ctx, "", "203.0.113.7", 0)
	if len(byIP) != 2 {
		t.Fatalf("by ip: got %d, want 2", len(byIP))
	}
	both, _ := s.ListThreatEvents(ctx, "sys-b", "203.0.113.7", 0)
	if len(both) != 1 {
		t.Fatalf("by system and ip: got %d, want 1", len(both))
	}
}

// Candidates come back as (ip, scenario, system) triples so that Go can count
// distinct systems per IP without double counting a system that reported the
// same address under two scenarios.
func TestConsensusCandidatesGroupsToTheSystem(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	_, _, _ = s.InsertThreatEvents(ctx, "sys-a", []model.ThreatEvent{
		threatEvent("203.0.113.7", "ssh_bruteforce", 1000, 2),
		threatEvent("203.0.113.7", "ssh_bruteforce", 2000, 3),
		threatEvent("203.0.113.7", "port_scan", 1500, 1),
	})
	_, _, _ = s.InsertThreatEvents(ctx, "sys-b", []model.ThreatEvent{
		threatEvent("203.0.113.7", "ssh_bruteforce", 2500, 4),
	})

	rows, err := s.ConsensusCandidates(ctx, 0)
	if err != nil {
		t.Fatalf("ConsensusCandidates: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("rows: got %d, want 3 (two scenarios for sys-a, one for sys-b)", len(rows))
	}
	for _, r := range rows {
		if r.SystemID == "sys-a" && r.Scenario == "ssh_bruteforce" {
			if r.Hits != 5 {
				t.Fatalf("sys-a ssh hits: got %d, want 5", r.Hits)
			}
			if r.LastSeen != 2000 {
				t.Fatalf("sys-a ssh last seen: got %d, want 2000", r.LastSeen)
			}
		}
	}
}

func TestConsensusCandidatesHonoursTheWindow(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	_, _, _ = s.InsertThreatEvents(ctx, "sys-a", []model.ThreatEvent{
		threatEvent("203.0.113.7", "ssh_bruteforce", 1000, 1),
		threatEvent("203.0.113.8", "ssh_bruteforce", 5000, 1),
	})

	rows, _ := s.ConsensusCandidates(ctx, 4000)
	if len(rows) != 1 || rows[0].AttackerIP != "203.0.113.8" {
		t.Fatalf("windowed candidates: got %+v", rows)
	}
}

// first_listed_at records when the fleet first agreed. A refresh is not a new
// listing, so it must survive the upsert untouched.
func TestUpsertBlocklistEntriesPreservesFirstListedAt(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	first := BlocklistRow{
		AttackerIP: "203.0.113.7", FirstListedAt: 1000, LastSeenAt: 1000, ExpiresAt: 5000,
		DistinctSystems: 3, Scenarios: []string{"ssh_bruteforce"},
		Reason: ListingReason{Systems: 3, Hits: 12, Rule: "v1"},
	}
	if err := s.UpsertBlocklistEntries(ctx, []BlocklistRow{first}); err != nil {
		t.Fatalf("first upsert: %v", err)
	}

	refresh := first
	refresh.FirstListedAt = 9999 // a caller passing a later value must not win
	refresh.LastSeenAt = 4000
	refresh.ExpiresAt = 8000
	refresh.DistinctSystems = 5
	refresh.Scenarios = []string{"port_scan", "ssh_bruteforce"}
	if err := s.UpsertBlocklistEntries(ctx, []BlocklistRow{refresh}); err != nil {
		t.Fatalf("refresh: %v", err)
	}

	rows, err := s.ListBlocklist(ctx, 0, 0)
	if err != nil {
		t.Fatalf("ListBlocklist: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows: got %d, want 1", len(rows))
	}
	got := rows[0]
	if got.FirstListedAt != 1000 {
		t.Fatalf("first_listed_at: got %d, want it untouched at 1000", got.FirstListedAt)
	}
	if got.LastSeenAt != 4000 || got.ExpiresAt != 8000 || got.DistinctSystems != 5 {
		t.Fatalf("refresh did not apply: %+v", got)
	}
	if len(got.Scenarios) != 2 {
		t.Fatalf("scenarios: got %v, want 2", got.Scenarios)
	}
	if got.Reason.Rule != "v1" || got.Reason.Hits != 12 {
		t.Fatalf("listing reason round trip: %+v", got.Reason)
	}
}

func TestListBlocklistExcludesExpiredAndExpireDeletes(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	_ = s.UpsertBlocklistEntries(ctx, []BlocklistRow{
		{AttackerIP: "203.0.113.7", FirstListedAt: 1, LastSeenAt: 1, ExpiresAt: 5000, DistinctSystems: 3},
		{AttackerIP: "203.0.113.8", FirstListedAt: 1, LastSeenAt: 1, ExpiresAt: 2000, DistinctSystems: 3},
	})

	live, _ := s.ListBlocklist(ctx, 3000, 0)
	if len(live) != 1 || live[0].AttackerIP != "203.0.113.7" {
		t.Fatalf("live entries: got %+v", live)
	}

	// The operator page still sees the not-yet-swept entry.
	all, _ := s.ListBlocklistEntries(ctx, 0)
	if len(all) != 2 {
		t.Fatalf("operator listing: got %d, want 2", len(all))
	}

	n, err := s.ExpireBlocklist(ctx, 3000)
	if err != nil {
		t.Fatalf("ExpireBlocklist: %v", err)
	}
	if n != 1 {
		t.Fatalf("expired: got %d, want 1", n)
	}
	remaining, _ := s.ListBlocklistEntries(ctx, 0)
	if len(remaining) != 1 {
		t.Fatalf("after expiry: got %d, want 1", len(remaining))
	}
}

// The feed's list comes back most recently seen first, so a cap keeps the
// attackers still active. No limit means every live entry: the UI listing's
// 200-row default must never become a silent cap on the published feed.
func TestListBlocklistIsMostRecentlySeenFirstAndUncappedByDefault(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	var rows []BlocklistRow
	for i := 0; i < 250; i++ {
		rows = append(rows, BlocklistRow{
			AttackerIP: fmt.Sprintf("203.0.%d.%d", 100+i/200, i%200+1), FirstListedAt: 1,
			LastSeenAt: int64(1000 + i), ExpiresAt: 1 << 40, DistinctSystems: 3,
		})
	}
	if err := s.UpsertBlocklistEntries(ctx, rows); err != nil {
		t.Fatalf("UpsertBlocklistEntries: %v", err)
	}

	all, err := s.ListBlocklist(ctx, 2000, 0)
	if err != nil {
		t.Fatalf("ListBlocklist: %v", err)
	}
	if len(all) != 250 {
		t.Fatalf("uncapped: got %d rows, want 250", len(all))
	}
	capped, err := s.ListBlocklist(ctx, 2000, 2)
	if err != nil {
		t.Fatalf("ListBlocklist capped: %v", err)
	}
	if len(capped) != 2 || capped[0].LastSeenAt != 1249 || capped[1].LastSeenAt != 1248 {
		t.Fatalf("capped: got %+v, want the two most recently seen", capped)
	}
}

func TestThreatAllowlistHonoursExpiry(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	// No admin API by design: rows arrive by hand, so the test inserts them
	// the same way an operator would.
	mustExec(t, s, `INSERT INTO threat_allowlist (cidr, reason, created_by, created_at, expires_at)
		VALUES ('203.0.113.0/24', 'partner scanner', 'ops', 1, NULL)`)
	mustExec(t, s, `INSERT INTO threat_allowlist (cidr, reason, created_by, created_at, expires_at)
		VALUES ('198.51.100.0/24', 'temporary', 'ops', 1, 2000)`)

	active, err := s.ThreatAllowlist(ctx, 3000)
	if err != nil {
		t.Fatalf("ThreatAllowlist: %v", err)
	}
	if len(active) != 1 || active[0].CIDR != "203.0.113.0/24" {
		t.Fatalf("active allowlist: got %+v", active)
	}
	if active[0].ExpiresAt != nil {
		t.Fatalf("permanent entry should have a nil ExpiresAt, got %v", *active[0].ExpiresAt)
	}

	all, err := s.ListThreatAllowlist(ctx)
	if err != nil {
		t.Fatalf("ListThreatAllowlist: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("operator allowlist listing: got %d, want 2 (expired entries stay visible)", len(all))
	}
}

func TestRecordIngestCountersAccumulates(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := model.ThreatCounters{Accepted: 5, DroppedOrigin: 2, DroppedPrivateIP: 1, Truncated: 3}

	if err := s.RecordIngestCounters(ctx, "2026-08-28", "sys-a", c, 1); err != nil {
		t.Fatalf("first: %v", err)
	}
	if err := s.RecordIngestCounters(ctx, "2026-08-28", "sys-a", c, 1); err != nil {
		t.Fatalf("second: %v", err)
	}

	rows, err := s.ThreatIngestStats(ctx, 0)
	if err != nil {
		t.Fatalf("ThreatIngestStats: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows: got %d, want 1", len(rows))
	}
	got := rows[0]
	if got.Accepted != 10 || got.DroppedOrigin != 4 || got.DroppedPrivateIP != 2 ||
		got.Truncated != 6 || got.Duplicates != 2 {
		t.Fatalf("counters did not accumulate: %+v", got)
	}
}

// ListThreatSystems must be driven by threat_ingest_daily, not threat_events,
// so a system whose every report was a duplicate or dropped -- and therefore
// never produced a threat_events row -- still shows up.
func TestListThreatSystemsIncludesSystemsWithNoStoredEvents(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	// sys-a: two accepted events, one duplicate retry.
	_, _, _ = s.InsertThreatEvents(ctx, "sys-a", []model.ThreatEvent{
		threatEvent("203.0.113.7", "ssh_bruteforce", 1000, 4),
		threatEvent("203.0.113.8", "port_scan", 2000, 6),
	})
	if err := s.RecordIngestCounters(ctx, "2026-08-28", "sys-a", model.ThreatCounters{Accepted: 2}, 0); err != nil {
		t.Fatalf("record sys-a: %v", err)
	}
	if err := s.RecordIngestCounters(ctx, "2026-08-29", "sys-a", model.ThreatCounters{Accepted: 0}, 1); err != nil {
		t.Fatalf("record sys-a dup: %v", err)
	}

	// sys-b: every report dropped, nothing ever reached threat_events.
	if err := s.RecordIngestCounters(ctx, "2026-08-28", "sys-b", model.ThreatCounters{DroppedPrivateIP: 3}, 0); err != nil {
		t.Fatalf("record sys-b: %v", err)
	}

	rows, err := s.ListThreatSystems(ctx)
	if err != nil {
		t.Fatalf("ListThreatSystems: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 systems, got %d: %+v", len(rows), rows)
	}

	byID := map[string]ThreatSystemRow{}
	for _, r := range rows {
		byID[r.SystemID] = r
	}

	a, ok := byID["sys-a"]
	if !ok {
		t.Fatalf("sys-a missing: %+v", rows)
	}
	if a.Accepted != 2 || a.Duplicates != 1 || a.Events != 2 || a.DistinctIPs != 2 ||
		a.DistinctScenarios != 2 || a.TotalHits != 10 || a.LastEventAt == nil || *a.LastEventAt != 2000 {
		t.Fatalf("sys-a aggregate wrong: %+v", a)
	}

	b, ok := byID["sys-b"]
	if !ok {
		t.Fatalf("sys-b missing (dropped-only system must still appear): %+v", rows)
	}
	if b.Accepted != 0 || b.Dropped != 3 || b.Events != 0 || b.LastEventAt != nil {
		t.Fatalf("sys-b aggregate wrong: %+v", b)
	}
}

// threat_ingest_daily otherwise grows one row per reporting system per day
// forever, and ListThreatSystems aggregates the whole table on every
// GET /systems -- this is what bounds it.
func TestPruneThreatIngestDailyDropsOnlyStaleDays(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	if err := s.RecordIngestCounters(ctx, "2026-05-01", "sys-a", model.ThreatCounters{Accepted: 1}, 0); err != nil {
		t.Fatalf("seed old day: %v", err)
	}
	if err := s.RecordIngestCounters(ctx, "2026-08-28", "sys-a", model.ThreatCounters{Accepted: 1}, 0); err != nil {
		t.Fatalf("seed recent day: %v", err)
	}

	cutoff := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
	n, err := s.PruneThreatIngestDaily(ctx, cutoff)
	if err != nil {
		t.Fatalf("PruneThreatIngestDaily: %v", err)
	}
	if n != 1 {
		t.Fatalf("pruned rows: got %d, want 1", n)
	}

	rows, err := s.ThreatIngestStats(ctx, 0)
	if err != nil {
		t.Fatalf("ThreatIngestStats: %v", err)
	}
	if len(rows) != 1 || rows[0].Day != "2026-08-28" {
		t.Fatalf("after prune: got %+v, want only 2026-08-28", rows)
	}
}

// Daily stats are read from the retained raw events themselves: there is no
// rollup table, so nothing has to run first and nothing can go stale -- a
// pruned day simply leaves the page.
func TestThreatDailyStatsIsComputedFromTheRawEvents(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	day1 := time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC).UnixMilli()
	day2 := time.Date(2026, 8, 27, 12, 0, 0, 0, time.UTC).UnixMilli()
	_, _, _ = s.InsertThreatEvents(ctx, "sys-a", []model.ThreatEvent{
		threatEvent("203.0.113.7", "ssh_bruteforce", day1, 4),
		threatEvent("203.0.113.8", "ssh_bruteforce", day1+1000, 6),
		threatEvent("203.0.113.9", "port_scan", day2, 2),
	})
	// The same address from a second system is one distinct IP, two hits' worth.
	_, _, _ = s.InsertThreatEvents(ctx, "sys-b", []model.ThreatEvent{
		threatEvent("203.0.113.7", "ssh_bruteforce", day1+2000, 1),
	})

	stats, err := s.ThreatDailyStats(ctx)
	if err != nil {
		t.Fatalf("ThreatDailyStats: %v", err)
	}
	want := []ThreatDailyRow{
		{Day: "2026-08-27", Scenario: "port_scan", DistinctIPs: 1, TotalHits: 2},
		{Day: "2026-08-20", Scenario: "ssh_bruteforce", DistinctIPs: 2, TotalHits: 11},
	}
	if len(stats) != len(want) {
		t.Fatalf("daily stats: got %+v, want %+v", stats, want)
	}
	for i := range want {
		if stats[i] != want[i] {
			t.Fatalf("row %d: got %+v, want %+v", i, stats[i], want[i])
		}
	}

	if _, err := s.PruneThreatEvents(ctx, day2); err != nil {
		t.Fatalf("PruneThreatEvents: %v", err)
	}
	stats, err = s.ThreatDailyStats(ctx)
	if err != nil {
		t.Fatalf("ThreatDailyStats after the prune: %v", err)
	}
	if len(stats) != 1 || stats[0].Day != "2026-08-27" {
		t.Fatalf("after the prune: got %+v, want only 2026-08-27", stats)
	}
}

// ThreatDailyStats must never cut a day short. A row-count LIMIT here is not
// bounding an otherwise-unbounded query -- THREAT_EVENT_RETENTION already
// does that -- it is quietly truncating the oldest kept day mid-scenario the
// first time a retention window holds more than LIMIT/7 scenarios in a day,
// which presents as a day whose "total" is missing whatever scenario the cut
// landed on.
func TestThreatDailyStatsHasNoRowLimit(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	const scenarios = 250 // comfortably over the old per-query LIMIT of 200
	day := time.Date(2026, 8, 20, 12, 0, 0, 0, time.UTC).UnixMilli()
	for i := 0; i < scenarios; i++ {
		scenario := fmt.Sprintf("scenario-%03d", i)
		if _, _, err := s.InsertThreatEvents(ctx, "sys-a", []model.ThreatEvent{
			threatEvent(fmt.Sprintf("203.0.113.%d", i%250), scenario, day, 1),
		}); err != nil {
			t.Fatalf("insert scenario %d: %v", i, err)
		}
	}

	stats, err := s.ThreatDailyStats(ctx)
	if err != nil {
		t.Fatalf("ThreatDailyStats: %v", err)
	}
	if len(stats) != scenarios {
		t.Fatalf("daily stats rows: got %d, want %d (every scenario, uncut)", len(stats), scenarios)
	}
}

func TestCountsIncludeThreatTables(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	_, _, _ = s.InsertThreatEvents(ctx, "sys-a", []model.ThreatEvent{
		threatEvent("203.0.113.7", "ssh_bruteforce", 1000, 1),
	})
	_ = s.UpsertBlocklistEntries(ctx, []BlocklistRow{
		{AttackerIP: "203.0.113.7", FirstListedAt: 1, LastSeenAt: 1, ExpiresAt: 5000, DistinctSystems: 3},
	})
	if err := s.AddAllowlistEntry(ctx, AllowlistRow{CIDR: "198.51.100.0/24", CreatedBy: "ops", CreatedAt: 1}); err != nil {
		t.Fatalf("AddAllowlistEntry: %v", err)
	}
	if _, err := s.UpsertAllowlistRequest(ctx, "203.0.113.0/24", "sys-a", "please", 1000, 0); err != nil {
		t.Fatalf("UpsertAllowlistRequest: %v", err)
	}

	c, err := s.Counts(ctx)
	if err != nil {
		t.Fatalf("Counts: %v", err)
	}
	if c.Events != 1 || c.BlocklistEntries != 1 || c.AllowlistEntries != 1 || c.PendingRequests != 1 {
		t.Fatalf("counts: got %+v", c)
	}
}

func newTestStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	path := dir + "/test.db"
	s, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := s.Init(context.Background()); err != nil {
		t.Fatalf("init: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func mustExec(t *testing.T, s *Store, query string) {
	t.Helper()
	if _, err := s.db.ExecContext(context.Background(), query); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

func TestActiveSystemsCountsDistinctRecentReporters(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for sys, evs := range map[string][]model.ThreatEvent{
		"old": {threatEvent("203.0.113.1", "ssh", 1000, 1)},
		// Two events from one system count once.
		"busy": {threatEvent("203.0.113.2", "ssh", 6000, 1), threatEvent("203.0.113.3", "http", 7000, 1)},
		"edge": {threatEvent("203.0.113.4", "ssh", 5000, 1)},
	} {
		if _, _, err := s.InsertThreatEvents(ctx, sys, evs); err != nil {
			t.Fatalf("insert %s: %v", sys, err)
		}
	}
	n, err := s.ActiveSystems(ctx, 5000)
	if err != nil {
		t.Fatalf("ActiveSystems: %v", err)
	}
	if n != 2 {
		t.Fatalf("ActiveSystems = %d, want 2", n)
	}
}

// A system a single mass scan woke up reports on one day only, and must not
// count; one that reports on two days inside the window must.
func TestRegularSystemsNeedsSeveralDaysInTheWindow(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for _, r := range []struct{ day, sys string }{
		{"2026-11-03", "regular"}, {"2026-11-05", "regular"},
		// Several batches on one day are still one day.
		{"2026-11-03", "one-shot"}, {"2026-11-03", "one-shot"},
		// The second day is before the cutoff, so only one counts.
		{"2026-11-02", "lapsed"}, {"2026-11-04", "lapsed"},
		// The cutoff day itself is inside the window.
		{"2026-11-03", "edge"}, {"2026-11-09", "edge"},
	} {
		if err := s.RecordIngestCounters(ctx, r.day, r.sys, model.ThreatCounters{}, 0); err != nil {
			t.Fatalf("record %s/%s: %v", r.day, r.sys, err)
		}
	}
	n, err := s.RegularSystems(ctx, "2026-11-03", 2)
	if err != nil {
		t.Fatalf("RegularSystems: %v", err)
	}
	if n != 2 {
		t.Fatalf("RegularSystems = %d, want 2 (regular, edge)", n)
	}
}

// Shortening THREAT_EVENT_RETENTION makes the next pass delete days of
// events at once. One DELETE would hold the write lock for minutes, and every
// ingest write queued behind it would pass THREAT_QUEUE_TIMEOUT and be lost.
// The prune must go in batches, keep what is inside retention, and count
// every row it removed.
func TestPruneThreatEventsDeletesInBatches(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	defer func(n int) { pruneBatchSize = n }(pruneBatchSize)
	pruneBatchSize = 3

	cutoff := time.Date(2026, 8, 20, 0, 0, 0, 0, time.UTC).UnixMilli()
	var old []model.ThreatEvent
	for i := 0; i < 10; i++ {
		old = append(old, threatEvent(fmt.Sprintf("203.0.113.%d", i), "s", cutoff-int64(i+1)*1000, 1))
	}
	keep := []model.ThreatEvent{threatEvent("198.51.100.1", "s", cutoff, 1)}
	if _, _, err := s.InsertThreatEvents(ctx, "sys-a", append(old, keep...)); err != nil {
		t.Fatalf("insert: %v", err)
	}

	n, err := s.PruneThreatEvents(ctx, cutoff)
	if err != nil {
		t.Fatalf("PruneThreatEvents: %v", err)
	}
	if n != 10 {
		t.Fatalf("pruned %d rows, want 10", n)
	}
	left, err := s.ListThreatEvents(ctx, "", "", 0)
	if err != nil {
		t.Fatalf("ListThreatEvents: %v", err)
	}
	if len(left) != 1 || left[0].AttackerIP != "198.51.100.1" {
		t.Fatalf("left %+v, want only the event at the cutoff", left)
	}
}
