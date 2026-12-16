// Copyright (C) 2026 Nethesis S.r.l.
// SPDX-License-Identifier: GPL-3.0-or-later

package threat

import (
	"context"
	"testing"
	"time"

	"github.com/nethesis/nethesis-insights/internal/model"
)

// The production stall, as a test. /stats (ThreatDailyStats) scanned every
// retained event for 98 s on the store's only connection; the ingest writes
// queued behind it ran out of THREAT_QUEUE_TIMEOUT and were lost.
//
// Here a read is held open mid-scan on each of the read pool's connections
// -- a rows cursor that has returned one row and not been closed is exactly
// what a slow scan looks like to the pool -- and an ingest write must still
// finish well inside a short deadline. If reads go back to the writer's
// connection, the first held cursor owns it and InsertThreatEvents blocks
// until the deadline.
func TestSlowReadDoesNotStallIngest(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	if _, _, err := s.InsertThreatEvents(ctx, "sys-a", []model.ThreatEvent{
		threatEvent("203.0.113.7", "ssh_bruteforce", 1000, 1),
		threatEvent("203.0.113.8", "ssh_bruteforce", 1001, 1),
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	// The deadline only bounds the failure: without a read pool the second
	// held read waits for the connection the first one owns.
	holdCtx, release := context.WithTimeout(ctx, 10*time.Second)
	t.Cleanup(release)
	for i := 0; i < readConns; i++ {
		rows, err := s.db.R().QueryContext(holdCtx, `SELECT attacker_ip FROM threat_events`)
		if err != nil {
			t.Fatalf("open held read %d: %v -- the read pool has fewer than %d connections", i, err, readConns)
		}
		if !rows.Next() {
			t.Fatalf("held read %d returned no row: %v", i, rows.Err())
		}
		t.Cleanup(func() { _ = rows.Close() })
	}

	writeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	inserted, _, err := s.InsertThreatEvents(writeCtx, "sys-b", []model.ThreatEvent{
		threatEvent("203.0.113.9", "port_scan", 2000, 1),
	})
	if err != nil {
		t.Fatalf("ingest write behind held reads: %v -- a read is holding the writer's connection", err)
	}
	if inserted != 1 {
		t.Fatalf("inserted = %d, want 1", inserted)
	}
	if err := s.RecordIngestCounters(writeCtx, "1970-01-01", "sys-b", model.ThreatCounters{Accepted: 1}, 0); err != nil {
		t.Fatalf("ingest counters behind held reads: %v", err)
	}
}

// The other half of the split: the store's read pool cannot write. A method
// moved onto s.db.R() by mistake fails on its first statement instead of
// writing outside the write mutex.
func TestStoreReadPoolRefusesWrites(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	if s.db.R() == s.db.DB {
		t.Fatal("the threat store has no read pool: R() is the writer")
	}
	if _, err := s.db.R().ExecContext(ctx, `DELETE FROM threat_events`); err == nil {
		t.Fatal("DELETE succeeded on the read pool, want a query_only refusal")
	}
	if _, err := s.db.R().ExecContext(ctx, `
		INSERT INTO threat_allowlist (cidr, reason, created_by, created_at)
		VALUES ('203.0.113.0/24', 'x', 'x', 1)
	`); err == nil {
		t.Fatal("INSERT succeeded on the read pool, want a query_only refusal")
	}
}

// Every read that moved follows a write that has already returned, and must
// see it: a new WAL read transaction sees every finished commit. This walks
// the consensus pass's own sequence (expire, upsert, list) and the operator
// pages' reads after an ingest.
func TestReadPoolSeesCommittedWrites(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	for i := int64(0); i < 20; i++ {
		if _, _, err := s.InsertThreatEvents(ctx, "sys-a", []model.ThreatEvent{
			threatEvent("203.0.113.7", "ssh_bruteforce", 1000+i, 1),
		}); err != nil {
			t.Fatalf("insert %d: %v", i, err)
		}
		c, err := s.Counts(ctx)
		if err != nil {
			t.Fatalf("counts %d: %v", i, err)
		}
		if c.Events != int(i)+1 {
			t.Fatalf("after insert %d the read pool counts %d events, want %d", i, c.Events, i+1)
		}
	}

	if err := s.UpsertBlocklistEntries(ctx, []BlocklistRow{{
		AttackerIP: "203.0.113.7", FirstListedAt: 10, LastSeenAt: 10, ExpiresAt: 100,
		DistinctSystems: 3, Scenarios: []string{"ssh_bruteforce"},
	}}); err != nil {
		t.Fatalf("upsert blocklist: %v", err)
	}
	if rows, err := s.ListBlocklist(ctx, 50, 0); err != nil || len(rows) != 1 {
		t.Fatalf("ListBlocklist after upsert: %v, %d rows, want 1", err, len(rows))
	}
	if n, err := s.DeleteBlocklistEntries(ctx, []string{"203.0.113.7"}); err != nil || n != 1 {
		t.Fatalf("delete blocklist: %v, %d", err, n)
	}
	if ips, err := s.ListBlocklistIPs(ctx, 50); err != nil || len(ips) != 0 {
		t.Fatalf("ListBlocklistIPs after delete: %v, %d rows, want 0", err, len(ips))
	}
}

// The same rule from the other side, method by method: with the writer's one
// connection taken, every lock-free read must still answer. A read moved
// back onto s.db would wait for that connection until the deadline -- which
// is the production stall with the roles swapped, and the reason this lists
// every read rather than a sample.
func TestReadsNeverBorrowTheWriter(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	if _, err := s.UpsertAllowlistRequest(ctx, "203.0.113.0/24", "sys-a", "ours", 1, 0); err != nil {
		t.Fatalf("seed allowlist request: %v", err)
	}

	writer, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatalf("take the writer's connection: %v", err)
	}
	t.Cleanup(func() { _ = writer.Close() })

	readCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	reads := map[string]func() error{
		"Counts":              func() error { _, err := s.Counts(readCtx); return err },
		"ActiveSystems":       func() error { _, err := s.ActiveSystems(readCtx, 0); return err },
		"RegularSystems":      func() error { _, err := s.RegularSystems(readCtx, "1970-01-01", 1); return err },
		"ConsensusCandidates": func() error { _, err := s.ConsensusCandidates(readCtx, 0); return err },
		"ThreatAllowlist":     func() error { _, err := s.ThreatAllowlist(readCtx, 0); return err },
		"ListBlocklistIPs":    func() error { _, err := s.ListBlocklistIPs(readCtx, 0); return err },
		"ListBlocklist":       func() error { _, err := s.ListBlocklist(readCtx, 0, 0); return err },
		"FeedDownloadStats":   func() error { _, err := s.FeedDownloadStats(readCtx, 0, 0); return err },

		"ListBlocklistEntries": func() error { _, err := s.ListBlocklistEntries(readCtx, 0); return err },
		"ListThreatEvents":     func() error { _, err := s.ListThreatEvents(readCtx, "", "", 0); return err },
		"ThreatDailyStats":     func() error { _, err := s.ThreatDailyStats(readCtx); return err },
		"ThreatIngestStats":    func() error { _, err := s.ThreatIngestStats(readCtx, 0); return err },
		"ListThreatSystems":    func() error { _, err := s.ListThreatSystems(readCtx); return err },
		"ListThreatAllowlist":  func() error { _, err := s.ListThreatAllowlist(readCtx); return err },
		"FeedDownloadMachines": func() error { _, err := s.FeedDownloadMachines(readCtx, 0, "", 0); return err },

		// With a pending request seeded, so its reasons helper runs too.
		"PendingAllowlistRequests": func() error {
			rows, err := s.PendingAllowlistRequests(readCtx, 0)
			if err == nil && (len(rows) != 1 || len(rows[0].Reasons) != 1) {
				t.Errorf("PendingAllowlistRequests = %+v, want one CIDR with one reason", rows)
			}
			return err
		},
		"ListAllowlistAudit": func() error { _, err := s.ListAllowlistAudit(readCtx, 0); return err },
	}
	for name, read := range reads {
		if err := read(); err != nil {
			t.Errorf("%s with the writer's connection taken: %v -- it is reading on the writer", name, err)
		}
	}
}
