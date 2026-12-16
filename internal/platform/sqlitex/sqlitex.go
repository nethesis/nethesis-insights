// Copyright (C) 2026 Nethesis S.r.l.
// SPDX-License-Identifier: GPL-3.0-or-later

// Package sqlitex opens a SQLite database with the runtime settings this
// project requires everywhere: WAL, a busy timeout, a single writer
// connection, and a mutex that serializes writes. The spec asks for a single
// writer goroutine; a mutex gives the same guarantee with no lifecycle to
// leak.
//
// A store may also ask for a read pool (OpenWithReaders): a few more
// connections to the same file that refuse every write. Without one, every
// query -- reads included -- borrows the writer's connection, so one slow
// read stalls every write queued behind it. In WAL mode a reader on its own
// connection does not block the writer at all.
package sqlitex

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/sqlitedialect"
	_ "modernc.org/sqlite"
)

// DB is a *bun.DB plus the write mutex. Every store in this repository
// embeds one; Lock/Unlock is what makes "single writer" true across three
// processes that each own their own file.
//
// The embedded *bun.DB is the writer: one connection, and the only one that
// can change the file. r, when set, is the read pool.
type DB struct {
	*bun.DB
	mu sync.Mutex
	r  *bun.DB
}

func (d *DB) Lock()   { d.mu.Lock() }
func (d *DB) Unlock() { d.mu.Unlock() }

// R returns the pool a lock-free read belongs on: the read pool when the
// database was opened with one, the writer otherwise -- so a store written
// against R() behaves exactly as before when no readers are configured.
//
// A read on R() starts a new WAL read transaction, which sees every commit
// that finished before it began, so reading back what a completed write
// stored is safe. What must NOT go through R() is a read that has to be
// atomic with a write (it belongs under Lock, on the writer), or anything
// inside a transaction.
func (d *DB) R() *bun.DB {
	if d.r != nil {
		return d.r
	}
	return d.DB
}

// Close closes the read pool, if any, and then the writer -- the writer
// last, so the connection that checkpoints the WAL on close is the one that
// is allowed to write.
func (d *DB) Close() error {
	var rerr error
	if d.r != nil {
		rerr = d.r.DB.Close()
	}
	return errors.Join(rerr, d.DB.DB.Close())
}

// Open opens path with the writer only. Reads share its one connection.
func Open(path string) (*DB, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)", path)
	sqldb, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("sqlitex: open: %w", err)
	}
	sqldb.SetMaxOpenConns(1)
	return &DB{DB: bun.NewDB(sqldb, sqlitedialect.New())}, nil
}

// OpenWithReaders opens path like Open and adds a read pool of readers
// connections, returned by R().
//
// The read connections are query_only rather than mode=ro: a read-only
// connection cannot run WAL recovery or create the -shm file, while
// query_only keeps a normal connection and makes SQLite itself refuse any
// statement that would change the database -- so a write routed to the
// read pool by mistake fails loudly instead of bypassing the write mutex.
// journal_mode is not set on them: WAL is a property of the file, and the
// writer is connected first (the Ping below) precisely so the file is
// already in WAL mode before any reader touches it.
//
// The pool is capped, so a burst of reads waits in database/sql for a free
// read connection -- never in front of a write.
func OpenWithReaders(path string, readers int) (*DB, error) {
	if readers < 1 {
		return nil, fmt.Errorf("sqlitex: open: readers must be at least 1, got %d", readers)
	}
	db, err := Open(path)
	if err != nil {
		return nil, err
	}
	if err := db.PingContext(context.Background()); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlitex: open: %w", err)
	}

	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=query_only(1)", path)
	sqldb, err := sql.Open("sqlite", dsn)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlitex: open read pool: %w", err)
	}
	sqldb.SetMaxOpenConns(readers)
	db.r = bun.NewDB(sqldb, sqlitedialect.New())
	return db, nil
}
