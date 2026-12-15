// Copyright (C) 2026 Nethesis S.r.l.
// SPDX-License-Identifier: GPL-3.0-or-later

package logs

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/nethesis/nethesis-insights/internal/model"
)

// The operator review reads: the class queue behind ui/logs' /review, the
// per-prompt-version statistics behind /review/stats, and the decision trail
// behind /review/audit. The writes are in classes.go.

// reviewTitles bounds how many distinct finding titles a review row shows.
// The titles are what an operator actually recognises a class by -- the key
// is a hash -- but a class raised on forty systems can carry forty wordings
// of one problem.
const reviewTitles = 3

// severityRankSQL is a SQL CASE ranking findings.severity the same way
// model.SeverityRank does -- critical first -- built from model.Severities
// rather than spelled out a second time, so the SQL ranking and the Go one
// cannot drift apart. A severity outside model.Severities ranks last.
var severityRankSQL = buildSeverityRankSQL()

func buildSeverityRankSQL() string {
	var b strings.Builder
	b.WriteString("CASE severity")
	for i, sev := range model.Severities {
		fmt.Fprintf(&b, " WHEN '%s' THEN %d", sev, i)
	}
	fmt.Fprintf(&b, " ELSE %d END", len(model.Severities))
	return b.String()
}

// ClassFilter selects ListClasses' rows. Visibility "" means every
// visibility but dismissed, unless Key or Group is set: a dismissed class
// leaves the "all" queue, yet a link to it by key, or to the group it belongs
// to, must still find it. Key is a LIKE
// prefix, as on the findings page. Sort is one of the ClassSort* keys and Dir
// is SortAsc or SortDesc; anything else in either leaves the default order.
type ClassFilter struct {
	Visibility string
	Key        string
	Group      string // only the classes whose group anchor is this key
	Sort       string
	Dir        string
	Limit      int
}

// The review queue's sort keys, one per column of /review's table.
const (
	ClassSortTitle      = "class"
	ClassSortModule     = "module"
	ClassSortSeverity   = "severity"
	ClassSortVisibility = "visibility"
	ClassSortSystems    = "systems"
	ClassSortFindings   = "findings"
	ClassSortLastSeen   = "last_seen"
)

// The two sort directions ClassFilter.Dir accepts.
const (
	SortAsc  = "asc"
	SortDesc = "desc"
)

// latestFindingSQL selects one column of a class's latest finding, the one
// attachClassDetails' detail row shows (last_seen, then id).
const latestFindingSQL = `(SELECT x.%s FROM findings x WHERE x.class_key = c.class_key ORDER BY x.last_seen DESC, x.%s LIMIT 1)`

// classSortSQL maps each ClassSort* key to the fixed ORDER BY expression
// ListClasses sorts on. It is the whole whitelist: a key that is not here
// never reaches the SQL, and no part of a request is ever interpolated.
// Each expression grows in the column's natural "more" direction, so
// SortDesc is always "most first" -- for severity that means the most severe
// first, which is why severity is weighted (critical highest) rather than
// ranked (critical 0). The title, module and severity expressions are
// correlated subqueries evaluated only when that column is chosen; modules
// sort on the stored JSON text, whose first element is the module shown.
// The title is the one the row shows: the class wording's (override, else
// seed), else the latest finding's, ordered as attachClassDetails' detail
// row is.
var classSortSQL = map[string]string{
	ClassSortTitle: `coalesce(nullif(t.title_override, ''), nullif(t.title, ''), ` +
		fmt.Sprintf(latestFindingSQL, "title", "id") + `) COLLATE NOCASE`,
	ClassSortModule: fmt.Sprintf(latestFindingSQL, "modules", "id"),
	ClassSortSeverity: fmt.Sprintf(`(%d - coalesce((SELECT MIN(%s) FROM findings x WHERE x.class_key = c.class_key), %d))`,
		len(model.Severities), severityRankSQL, len(model.Severities)),
	ClassSortVisibility: `c.visibility`,
	ClassSortSystems:    `systems`,
	ClassSortFindings:   `findings`,
	ClassSortLastSeen:   `c.last_seen`,
}

// classOrder returns ListClasses' ORDER BY clause and its arguments: the
// chosen column with class_key as the stable tiebreaker when f names a known
// sort and direction, the queue's default order otherwise. NULLS LAST keeps a
// decided class whose findings were all pruned -- no title, no module -- at
// the bottom in both directions instead of heading an A-to-Z sort.
func classOrder(f ClassFilter) (string, []any) {
	expr, ok := classSortSQL[f.Sort]
	if ok && (f.Dir == SortAsc || f.Dir == SortDesc) {
		return expr + " " + strings.ToUpper(f.Dir) + " NULLS LAST, c.class_key", nil
	}
	return "(c.visibility = ?) DESC, systems DESC, findings DESC, c.last_seen DESC, c.class_key",
		[]any{VisibilityPending}
}

// ClassRow is one class as the review queue shows it. The key is a hash, so
// what an operator recognises it by is what the model wrote: up to
// reviewTitles distinct titles across systems, the most severe stored
// severity across the class's findings (never the model's wording -- the
// class carries no free-text severity of its own), and the latest finding's
// summary, suggested action, modules and evidence. Wording is what the
// customer reads for the class: its class_texts wording field by field, else
// the latest finding's own text.
type ClassRow struct {
	Class
	Systems         int
	Findings        int
	Wording         Wording
	Titles          []string
	Severity        string
	Summary         string
	SuggestedAction string
	Modules         []string
	Evidence        []string

	GroupAnchor     string  // "" when the class has no group row
	GroupSize       int     // classes in the group, this one included
	GroupSimilarity float64 // this class's cosine to its anchor
	Suggestion      string  // a Visibility* value, only on a pending class; "" otherwise
	SuggestionVotes int     // decided classes in the group carrying Suggestion
}

// ListClasses returns classes ranked the way the review queue wants them.
// By default: pending classes first -- an operator reviewing "all" must not
// have to scroll past already-decided classes to find the one still waiting
// -- then the class raised on the most systems, then the one with the most
// findings. An explicit f.Sort replaces that whole order with the one column
// (class_key breaking ties), pending-first included: an operator who clicked
// a column asked for that column. Sorting happens in SQL, before the limit,
// so a sorted page is the top of the whole queue rather than a reordering of
// the default top. Counts are derived from findings rather than stored, so
// they cannot drift from what is actually retained.
func (s *Store) ListClasses(ctx context.Context, f ClassFilter) ([]ClassRow, error) {
	order, orderArgs := classOrder(f)
	args := []any{f.Visibility, f.Visibility, f.Key, f.Group, VisibilityDismissed, f.Key, likePattern(f.Key), f.Group, f.Group}
	args = append(append(args, orderArgs...), clampLimit(f.Limit))
	// order is one of classOrder's fixed clauses, never request text.
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+classSelect+`,
		       (SELECT count(DISTINCT x.system_id) FROM findings x WHERE x.class_key = c.class_key) AS systems,
		       (SELECT count(*) FROM findings x WHERE x.class_key = c.class_key) AS findings
		FROM finding_classes c LEFT JOIN class_texts t ON t.class_key = c.class_key
		WHERE (c.visibility = ? OR (? = '' AND (? != '' OR ? != '' OR c.visibility != ?)))
		  AND (? = '' OR c.class_key LIKE ?)
		  AND (? = '' OR c.class_key IN (SELECT g.class_key FROM class_groups g WHERE g.anchor_key = ?))
		ORDER BY `+order+`
		LIMIT ?
	`, args...) // #nosec G202 -- order is a fixed clause from classSortSQL
	if err != nil {
		return nil, fmt.Errorf("store: list classes: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := []ClassRow{}
	for rows.Next() {
		var r ClassRow
		if err := scanClass(rows, &r.Class, &r.Systems, &r.Findings); err != nil {
			return nil, fmt.Errorf("store: scan class: %w", err)
		}
		r.Wording = r.Text.Customer()
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list classes: %w", err)
	}
	if err := s.attachClassDetails(ctx, out); err != nil {
		return nil, err
	}
	if err := s.attachGroups(ctx, out); err != nil {
		return nil, err
	}
	return out, nil
}

// RecurringRow is one class on /recurring. Systems and Findings count only
// the class's findings seen since the page's cutoff.
type RecurringRow struct {
	ClassRow
	// WindowsPerDay adds up, over those findings, each one's
	// occurrence_count (the analysis windows it was seen in) divided by its
	// age in days, floored at one day. It is a lifetime average: no daily
	// counts are stored, so a finding heavy long ago and light now still
	// scores high.
	WindowsPerDay float64
}

// RecurringInternal returns the internal classes with at least one finding
// seen since since, ranked for someone deciding what to fix: the class seen
// on the most systems first, then the most frequent, then the most recent.
// No limit: the window already bounds it to what is still happening. A
// finding's age is floored at one day, so one seen in a single window does
// not divide by zero.
func (s *Store) RecurringInternal(ctx context.Context, since int64) ([]RecurringRow, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+classSelect+`, r.systems, r.findings, r.per_day
		FROM (
			SELECT class_key,
			       count(DISTINCT system_id) AS systems,
			       count(*) AS findings,
			       sum(occurrence_count * CAST(? AS REAL) / max(?, last_seen - first_seen)) AS per_day
			FROM findings WHERE last_seen >= ? AND class_key IS NOT NULL
			GROUP BY class_key
		) r
		JOIN finding_classes c ON c.class_key = r.class_key
		LEFT JOIN class_texts t ON t.class_key = c.class_key
		WHERE c.visibility = ?
		ORDER BY r.systems DESC, r.per_day DESC, c.last_seen DESC, c.class_key
	`, dayMillis, dayMillis, since, VisibilityOperator)
	if err != nil {
		return nil, fmt.Errorf("store: recurring internal: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := []RecurringRow{}
	for rows.Next() {
		var r RecurringRow
		if err := scanClass(rows, &r.Class, &r.Systems, &r.Findings, &r.WindowsPerDay); err != nil {
			return nil, fmt.Errorf("store: scan recurring class: %w", err)
		}
		r.Wording = r.Text.Customer()
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: recurring internal: %w", err)
	}
	classes := make([]ClassRow, len(out))
	for i := range out {
		classes[i] = out[i].ClassRow
	}
	if err := s.attachClassDetails(ctx, classes); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].ClassRow = classes[i]
	}
	return out, nil
}

// attachClassDetails fills Titles, Severity, Summary, SuggestedAction,
// Modules and Evidence -- and the latest finding's text into any field of
// Wording the class wording leaves empty -- for rows in two bounded queries,
// never one row per finding, which at fleet scale is ~100k rows for 200
// classes:
//
//   - titles: one row per distinct (class_key, title), aggregated in SQL,
//     most recently seen first.
//   - detail: one row per class_key (a window function partitioned on it),
//     carrying the latest finding's summary/suggested_action/modules/evidence
//     and the whole class's most severe stored severity -- a window
//     aggregate sees every partitioned row, not just the one ROW_NUMBER
//     keeps, so both come out of a single pass.
func (s *Store) attachClassDetails(ctx context.Context, rows []ClassRow) error {
	if len(rows) == 0 {
		return nil
	}
	index := make(map[string]*ClassRow, len(rows))
	args := make([]any, 0, len(rows))
	for i := range rows {
		index[rows[i].Key] = &rows[i]
		args = append(args, rows[i].Key)
	}
	in := strings.TrimSuffix(strings.Repeat("?,", len(rows)), ",")

	// The IN list is built from placeholders only, never from values.
	titleRows, err := s.db.QueryContext(ctx, `
		SELECT class_key, title, max(last_seen) AS ls
		FROM findings WHERE class_key IN (`+in+`)
		GROUP BY class_key, title
		ORDER BY class_key, ls DESC, title
	`, args...) // #nosec G202 -- only "?" placeholders are concatenated
	if err != nil {
		return fmt.Errorf("store: class titles: %w", err)
	}
	defer func() { _ = titleRows.Close() }()

	for titleRows.Next() {
		var key, title string
		var lastSeen int64
		if err := titleRows.Scan(&key, &title, &lastSeen); err != nil {
			return fmt.Errorf("store: scan class title: %w", err)
		}
		r := index[key]
		if r == nil || len(r.Titles) >= reviewTitles {
			continue
		}
		r.Titles = append(r.Titles, title)
	}
	if err := titleRows.Err(); err != nil {
		return fmt.Errorf("store: class titles: %w", err)
	}

	detailRows, err := s.db.QueryContext(ctx, `
		SELECT class_key, title, summary, suggested_action, modules, evidence, best_rank
		FROM (
			SELECT class_key, title, summary, suggested_action, modules, evidence,
			       ROW_NUMBER() OVER (PARTITION BY class_key ORDER BY last_seen DESC, id) AS rn,
			       MIN(`+severityRankSQL+`) OVER (PARTITION BY class_key) AS best_rank
			FROM findings WHERE class_key IN (`+in+`)
		) WHERE rn = 1
	`, args...) // #nosec G202 -- only "?" placeholders are concatenated
	if err != nil {
		return fmt.Errorf("store: class details: %w", err)
	}
	defer func() { _ = detailRows.Close() }()

	for detailRows.Next() {
		var key, title, summary, suggestedAction, modulesJSON, evidenceJSON string
		var bestRank int
		if err := detailRows.Scan(&key, &title, &summary, &suggestedAction, &modulesJSON, &evidenceJSON, &bestRank); err != nil {
			return fmt.Errorf("store: scan class detail: %w", err)
		}
		r := index[key]
		if r == nil {
			continue
		}
		r.Summary = summary
		r.SuggestedAction = suggestedAction
		// A field the class wording leaves empty reads as the finding's
		// own, exactly as ListFindings falls back.
		if r.Wording.Title == "" {
			r.Wording.Title = title
		}
		if r.Wording.Summary == "" {
			r.Wording.Summary = summary
		}
		if r.Wording.SuggestedAction == "" {
			r.Wording.SuggestedAction = suggestedAction
		}
		if bestRank >= 0 && bestRank < len(model.Severities) {
			r.Severity = model.Severities[bestRank]
		}
		if err := json.Unmarshal([]byte(modulesJSON), &r.Modules); err != nil {
			return fmt.Errorf("store: unmarshal class modules: %w", err)
		}
		if err := json.Unmarshal([]byte(evidenceJSON), &r.Evidence); err != nil {
			return fmt.Errorf("store: unmarshal class evidence: %w", err)
		}
	}
	return detailRows.Err()
}

// ClassStatsRow is /review/stats' row: what one prompt.Version raised and
// what operators made of it. Pending, Delivered, Internal and Dismissed
// partition Classes. Security overlaps them: it counts classes tagged security,
// whatever their visibility.
type ClassStatsRow struct {
	PromptVersion string
	Classes       int
	Pending       int
	Delivered     int
	Internal      int
	Dismissed     int
	Security      int
}

// ClassStats groups the retained classes by the prompt version that first
// raised them, newest version first.
func (s *Store) ClassStats(ctx context.Context) ([]ClassStatsRow, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT coalesce(first_prompt_version, ''), count(*),
		       sum(CASE WHEN visibility = ? THEN 1 ELSE 0 END),
		       sum(CASE WHEN visibility = ? THEN 1 ELSE 0 END),
		       sum(CASE WHEN visibility = ? THEN 1 ELSE 0 END),
		       sum(CASE WHEN visibility = ? THEN 1 ELSE 0 END),
		       sum(security)
		FROM finding_classes GROUP BY 1 ORDER BY max(first_seen) DESC
	`, VisibilityPending, VisibilityCustomer, VisibilityOperator, VisibilityDismissed)
	if err != nil {
		return nil, fmt.Errorf("store: class stats: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := []ClassStatsRow{}
	for rows.Next() {
		var r ClassStatsRow
		if err := rows.Scan(&r.PromptVersion, &r.Classes, &r.Pending, &r.Delivered, &r.Internal, &r.Dismissed, &r.Security); err != nil {
			return nil, fmt.Errorf("store: scan class stats: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListClassDecisions returns the decision trail across every class, newest
// first, bounded by limit.
func (s *Store) ListClassDecisions(ctx context.Context, limit int) ([]ClassDecision, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT class_key, actor, action, detail, prompt_version, created_at
		FROM class_decisions ORDER BY created_at DESC, id DESC LIMIT ?
	`, clampLimit(limit))
	if err != nil {
		return nil, fmt.Errorf("store: list class decisions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	return scanClassDecisions(rows)
}
