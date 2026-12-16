// Copyright (C) 2026 Nethesis S.r.l.
// SPDX-License-Identifier: GPL-3.0-or-later

package threat

import (
	"context"
	"strings"
	"testing"
)

// queryPlan returns SQLite's EXPLAIN QUERY PLAN details for query, one line
// per step.
func queryPlan(t *testing.T, s *Store, query string, args ...any) string {
	t.Helper()
	rows, err := s.db.QueryContext(context.Background(), "EXPLAIN QUERY PLAN "+query, args...)
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var lines []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatalf("scan plan: %v", err)
		}
		lines = append(lines, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("plan rows: %v", err)
	}
	return strings.Join(lines, "\n")
}

// The window reads on the consensus path must range-search observed_at.
// Left to itself the planner walks idx_threat_events_dedup to save the
// GROUP BY a sort, which reads every retained event: on production (seven
// days, ~10M rows) that held the store's only connection for 40-60 s per
// query, twice per pass, and the ingest writes queued behind it hit
// THREAT_QUEUE_TIMEOUT and were dropped. threatd runs no ANALYZE, so the
// plan an empty test database gets is the plan production gets.
func TestWindowQueriesSearchObservedAt(t *testing.T) {
	s := newTestStore(t)
	for name, q := range map[string]string{
		"ConsensusCandidates": consensusCandidatesQuery,
		"ActiveSystems":       activeSystemsQuery,
	} {
		plan := queryPlan(t, s, q, int64(0))
		if !strings.Contains(plan, "USING INDEX idx_threat_events_observed (observed_at>?)") {
			t.Errorf("%s does not range-search observed_at:\n%s", name, plan)
		}
	}
}

// A filter on the events page must reach its index. The old
// `(? = '' OR attacker_ip = ?)` form hid both from the planner, which then
// walked every retained event newest first looking for a match: 75 s on
// production for an address with six events.
func TestThreatEventFiltersUseTheirIndex(t *testing.T) {
	s := newTestStore(t)
	cases := []struct {
		name, system, ip, want string
	}{
		{"ip", "", "203.0.113.7", "idx_threat_events_ip (attacker_ip=?)"},
		{"system", "NETH-1", "", "idx_threat_events_dedup (system_id=?)"},
		{"both", "NETH-1", "203.0.113.7", "SEARCH threat_events USING INDEX"},
		{"none", "", "", "idx_threat_events_observed"},
	}
	for _, c := range cases {
		q, args := threatEventsQuery(c.system, c.ip, 200)
		if plan := queryPlan(t, s, q, args...); !strings.Contains(plan, c.want) {
			t.Errorf("%s filter: want %q in plan:\n%s", c.name, c.want, plan)
		}
	}
}
