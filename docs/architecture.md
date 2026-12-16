<!--
Copyright (C) 2026 Nethesis S.r.l.
SPDX-License-Identifier: GPL-3.0-or-later
-->

# Architecture

How `nethesis-insights` is built: package layout, request flow, storage, the
formulas that decide cost and identity, and the rules that must not be broken.
Written for engineers changing the code.

For concepts in plain language and for installing and operating a deployment,
see `docs/admin-guide.md`. For the HTTP contract, see `docs/api/openapi.yaml`.

## Contents

- [Scope](#scope)
- [System context](#system-context)
- [Package layering](#package-layering)
- [Request flow](#request-flow)
  - [Ingest: `POST /v1/bundles`](#ingest-post-v1bundles-public-path-logsv1bundles)
  - [The queue](#the-queue)
  - [Analysis: `analyzer.Process`](#analysis-analyzerprocess)
  - [Read: `GET /v1/findings`](#read-get-v1findings-public-path-logsv1findings)
  - [Maintenance pass](#maintenance-pass-maintrunnerrun)
  - [Threat ingest: `POST /v1/events`](#threat-ingest-post-v1events-public-path-blocklistv1events)
  - [Consensus pass](#consensus-blocklistrunnerrun)
  - [Feed: `GET /v1/feed`](#feed-get-v1feed-public-path-blocklistv1feed)
  - [Basic feed: `GET /v1/basic-feed`](#basic-feed-get-v1basic-feed-public-path-blocklistv1basic-feed)
  - [Sizing ingest: `POST /v1/reports`](#sizing-ingest-post-v1reports-public-path-sizingv1reports)
  - [Cohort pass](#cohort-pass-baselinerunnerrun)
  - [Operator UI](#operator-ui)
  - [Metrics](#metrics)
- [Data model and storage](#data-model-and-storage)
  - [The empty module is a real bucket](#the-empty-module-is-a-real-bucket)
  - [Node attribution: which machine, and what it is called](#node-attribution-which-machine-and-what-it-is-called)
  - [Scenarios are not interpreted](#scenarios-are-not-interpreted)
  - [Local origin only](#local-origin-only)
  - [The two consensus rules are not symmetric](#the-two-consensus-rules-are-not-symmetric)
  - [The allowlist write routes](#the-allowlist-write-routes)
- [Data protection](#data-protection)
- [Finding identity: the fingerprint](#finding-identity-the-fingerprint)
- [Cost control: the gate](#cost-control-the-gate)
  - [What the prompt carries](#what-the-prompt-carries)
- [Cost control: the ceiling](#cost-control-the-ceiling)
- [Review: per finding class](#review-per-finding-class)
  - [Grouping and suggested decisions](#grouping-and-suggested-decisions)
  - [Automatic decisions](#automatic-decisions)
- [Degradation and failure modes](#degradation-and-failure-modes)
- [Determinism](#determinism)
- [LLM integration](#llm-integration)
- [Authentication](#authentication)
  - [Entitlements: a second route, one cache](#entitlements-a-second-route-one-cache)
  - [Denials are log-only](#denials-are-log-only)
- [Configuration and wiring](#configuration-and-wiring)
- [Testing strategy](#testing-strategy)
- [Known limits](#known-limits)

## Scope

The server analyses logs, shares threat observations, and sizes hardware for a
fleet of NethServer nodes. Three pipelines, one proxy, three databases.

What it does:

- Accepts deduplicated, masked log bundles; decides whether a bundle is worth
  an LLM call; stores findings under a server-computed identity so one problem
  is raised once.
- Accepts CrowdSec ban decisions from nodes and publishes the addresses enough
  distinct nodes agree on.
- Accepts daily cluster workload and performance reports, scores each node, and
  publishes cohort hardware baselines.

What it deliberately does not do:

- **No consumer-facing dashboard.** The three operator dashboards are for
  whoever runs the fleet. Findings reach a customer through the read API.
- **No control of a node.** The server never initiates a connection to a node
  and has no channel to change anything on one. Every exchange is a node
  calling in.
- **No raw log storage.** Bundles carry masked templates; the samples that
  accompany them are never written to disk.
- **No classification of its own.** `category=security` is assigned at the
  edge and propagated. The server never decides what a log line means.
- **No interpretation of a CrowdSec scenario.** See "Scenarios are not
  interpreted".
- **No automatic allowlisting.** See "The two consensus rules are not
  symmetric".
- **No multi-tenancy.** The validator returns yes or no, never a tenant, so
  nothing here can scope a query to an organization.

## System context

```
edge (ns8-insights)      edge (ns8-crowdsec)         edge (ns8-core, leader)
   │ /logs/v1/bundles       │ /blocklist/crowdsec/v1/*   │ /sizing/v1/reports
   │                        │ (NethSecurity: /blocklist/v1/*)
   ▼                        ▼                            ▼
┌──────────────────────────────────────────────────────────────────────┐
│                               Traefik                                 │
│  strips the pipeline prefix; forwardAuth → authd on every /v1/* route  │
│  (entitlement variant on /v1/feed and /v1/allowlist-requests);        │
│  BasicAuth (ADMIN_API_KEY as the htpasswd password) on every UI path  │
└──────────┬────────────────────────┬───────────────────────┬──────────┘
           │ /v1/bundles            │ /v1/events            │ /v1/reports
           │ /v1/findings           │ /v1/feed              │
           │                        │ /v1/basic-feed        │
           │                        │ /v1/allowlist-requests│
           ▼                        ▼                       ▼
   ┌────────────────┐      ┌─────────────────┐      ┌─────────────────┐
   │    insightsd     │      │     threatd      │      │     sizingd      │
   │ api/logs         │      │ api/threat       │      │ api/sizing       │
   │ queue → analyzer │      │ threat (sanitize)│      │ sizing (sanitize)│
   │ gate/fingerprint │      │ blocklist        │      │ baseline         │
   │ prompt / llm     │      │ consensus pass   │      │ cohort pass      │
   │ store/logs       │      │ store/threat     │      │ store/sizing     │
   │ (SQLite: logs)   │      │ (SQLite: threat) │      │ (SQLite: sizing) │
   │ ui/logs (/logs)  │      │ ui/threat        │      │ ui/sizing        │
   └────────────────┘      │ (/blocklist)      │      │ (/sizing)        │
                             └─────────────────┘      └─────────────────┘
                    ▲
                    │ GET /auth                     (subscription)
                    │ GET /auth/service/<name>      (subscription + entitlement)
             ┌──────┴──────┐
             │    authd     │──► AUTH_VALIDATE_URL (external,
             │ cache + TTL  │    default https://my.nethesis.it/auth)
             └─────────────┘    └► …/service/ng-blacklist (NethSecurity) or
                                   …/service/crowdsec-advanced-threat-shield
                                   (NS8 CrowdSec) for the live feed
```

One cluster ships one bundle per 15-minute window, from the
[`ns8-insights`](https://github.com/NethServer/ns8-insights) module. The
server never initiates contact with a node. All six pod containers — Traefik, `authd`, the
three pipelines and the `embedder` sidecar — share one podman pod and therefore one network namespace, so
Traefik's connection to a backend is a genuine loopback connection with no NAT
in the path; see "Authentication" below for why that is load-bearing.

The host runs firewalld (`deploy/host-firewall.sh`: ssh, http and https only,
Cockpit off), but that filters the host's own listeners and nothing more:
netavark's DNAT sends a container's published port around it, which was
verified on the deployed host. So the rule that keeps the three
unauthenticated dashboards private is still "no container publishes a port
except the pod's 80 and 443", not the firewall.

`node-exporter.container` is the one thing the firewall *does* guard, and that
is why it is outside the pod on the host network: a host-network listener is
an ordinary host listener, so firewalld filters it. Port 9100 is open only to the
addresses and CIDRs in `METRICS_SCRAPER`, a comma-separated list in
`/etc/insights/deploy.env` that defaults to `2.119.67.169,24.144.77.240`.
The unit uses `BindsTo=firewalld.service` so the exporter stops with the
firewall. Traefik enforces the same allowlist on `/metrics/*` (see "Metrics"
below).

**Three independent pipelines, one proxy, one auth cache, three databases.**
The bundle path spends money per call, so everything in it exists to avoid
spending it. Threat Shield and fleet sizing are both high-volume factual data
with no LLM anywhere in them: there is no gate and no fingerprint. Fleet
sizing's ingest is synchronous end to end; Threat Shield's sanitizes
synchronously but queues the write behind `internal/platform/ingestq`, a bound
against its single-writer database rather than anything to do with an LLM
call. Each pipeline is its own binary with its own SQLite file; the
only things shared across all three are Traefik, `authd` and
`internal/platform/{auth,httpx,sqlitex}`. They are described separately
throughout this document for that reason.

## Package layering

```
cmd/authd  cmd/insightsd  cmd/threatd  cmd/sizingd    four binaries; authd owns
                                                       no pipeline of its own

internal/platform/auth  httpx  sqlitex   shared: ForwardAuth+cache, HTTP
                                          plumbing (ClientIP, SystemID,
                                          Logging, Healthz), SQLite Open
internal/platform/metrics                shared: the Prometheus registry
                                          construction and /metrics handler
                                          every binary mounts next to
                                          /healthz, plus the typed
                                          counter/gauge/histogram
                                          constructors (HTTP, LLM, Budget,
                                          Pass, Auth, IngestQueueFull) other
                                          packages' main()s wire up
internal/platform/ingestq                generic bounded queue; threatd's
                                          ingest bound. Not shared with
                                          internal/queue (below) -- that one
                                          carries logs-only window-claim logic
internal/platform/svc                    Getenv/GetenvInt/GetenvDuration and
                                          RunPassLoop -- the binary-startup
                                          helpers threatd, sizingd and (via
                                          internal/maint) insightsd all need

model                       no deps; imported by everything
fingerprint  gate  prompt   PURE — no I/O, no clock beyond an injected now() — logs only
threat                      PURE — the Threat Shield sanitizer and allowlist
sizing                      PURE — the sizing sanitizer, pressure score, cohort keying
grouping                    PURE — review grouping: embedded text, cosine, anchor
                             rule, suggestion rule — logs only
decide                      PURE — automatic review decisions: the rules text and
                             RulesVersion, request, response, cost — logs only
llm  queue  budget          logs only; interfaces where I/O is needed
embed                       logs only; client for the embedding sidecar
decisions                   logs only; client for the OpenAI Decisions API
analyzer                    the bundle pipeline; depends on all of the above
blocklist                   Threat Shield consensus + the served snapshot
baseline                    fleet-sizing cohort pass; same shape as blocklist
maint                       insightsd's housekeeping pass; same shape again,
                             depends only on store/logs
classgroup                  insightsd's review-grouping pass; same shape again,
                             depends on grouping, embed and store/logs
classdecide                 insightsd's automatic review-decision pass; same
                             shape, depends on decide, decisions and store/logs

store/logs  store/threat  store/sizing   one store package per pipeline,
                                          each its own SQLite file
api/logs  api/threat  api/sizing         HTTP: ingest + read, per pipeline
ui/chrome                                shared layout, static assets, write
                                          auth, base-path-aware links
ui/logs  ui/threat  ui/sizing            per-pipeline operator dashboard,
                                          off by default
```

This is a strict DAG — nothing lower in the list imports anything above it.
Each pipeline's binary imports exactly one of `store/*`, `api/*` and `ui/*`;
`ui/{logs,threat,sizing}` do not import `api/*` or `analyzer`.

| Package | Responsibility |
|---|---|
| `internal/model` | Wire types (`Bundle`, `Finding`, `Template`, …) and the pure helpers (`SortFindings`, `SeverityRank`) that operate on them. |
| `internal/platform/auth` | `ForwardAuth` — forwards `Authorization: Basic` to an external validator, with a pepper-hashed TTL cache and fail-closed behaviour. `Validate` takes a service: empty for the plain subscription check, a name for `<base>/service/<name>`, which is both the URL and part of the cache key. Used only by `cmd/authd` now; moved from `internal/auth`. An optional nil-safe `ForwardAuth.Metrics` hook (`CacheHit`, `CacheMiss`, `Upstream`) is fed on every `Validate` call; `cmd/authd` wires it to `metrics.Auth`. |
| `internal/platform/httpx` | `ClientIP`/`SystemID` (the trusted-proxy boundary every pipeline relies on), `Logging` (the request logger, wrapped around every binary's mux) and `Healthz`. `Logging` takes an optional `MetricsRecorder` (`*metrics.HTTP` satisfies it) and feeds it method/route/status/duration for every request after logging it -- `RouteLabel` derives the metrics label from the matched `net/http` `ServeMux` pattern (`Request.Pattern`), never `r.URL.Path`, so the label set stays the small fixed list of registered routes instead of being unbounded. |
| `internal/platform/sqlitex` | `Open` — WAL, `busy_timeout=5000`, one writer connection (`SetMaxOpenConns(1)`) — plus the write mutex every `store/*` package embeds. `OpenWithReaders` adds a `query_only` read pool on the same file, reached through `DB.R()`, which is the writer itself when no pool was opened; threatd's store is the only user. See "Data model and storage". |
| `internal/platform/metrics` | `NewRegistry(service)`/`Handler` (a per-process `Registry` pairing the raw `*prometheus.Registry` the scrape is gathered from with a `WrapRegistererWithPrefix(service+"_", …)` registerer everything here registers through, plus the `/metrics` handler over it) and typed constructors -- `HTTP` (request count/duration, fed by `httpx.Logging`), `LLM`, `Budget`, `Pass` (satisfies `svc.PassRecorder`), `Auth` (satisfies `auth.Metrics`'s hooks), `IngestQueueFull`, `Results` (a counter with one caller-owned `result` vocabulary: `insightsd_windows_total`, `insightsd_gate_templates_total`, `threatd_events_total`), `RegisterQueueGauges` (GaugeFuncs over `queue.Queue`/`ingestq.Queue[T]`'s already-live `Depth`/`Cap`/`Workers`), `StoreGauges` (database-derived gauges a periodic pass `Set`s and the scrape serves from memory -- see "Metrics"). Every label set is a small closed enumeration -- never `system_id`, a raw path, a scenario, a template or a module, the same cardinality rule "Gate reasons carry no computed values" states for `gate_reasons`. |
| `internal/platform/ingestq` | Generic bounded work queue (`Queue[T]`, `ErrFull`, a fixed worker pool, `Depth`/`Cap`/`Workers`). Bounds concurrency against a single-writer database; it is not a durability layer and not a latency-hiding one. threatd's ingest is the only user; `internal/queue` (log-pipeline bundles) is deliberately not rebuilt on top of it — see that row. An optional nil-safe `Queue.Metrics.Full` hook (`*metrics.IngestQueueFull` supplies it) counts `ErrFull`, separately from the generic `503` `<svc>_http_requests_total` already records, because it names the specific saturated-queue condition rather than the generic symptom. |
| `internal/platform/svc` | `Getenv`/`GetenvInt`/`GetenvDuration` and `RunPassLoop` (plus the `Pass` interface it takes, and `Then`, which appends a refresh step to a pass). These were three byte-for-byte-identical copies — in `cmd/threatd/main.go`, `cmd/sizingd/main.go` and, for the loop, `internal/maint` — until this package existed to hold them; see "Consensus pass", "Cohort pass" and "Maintenance pass" below for how each caller uses it. `RunPassLoop` also takes an optional `PassRecorder` (`*metrics.Pass` satisfies it), fed the pass's name, error and duration after every run — the one hook that gives `blocklist consensus`, `sizing cohort` and `log maintenance` their `<svc>_pass_runs_total`/`_pass_duration_seconds`/`_pass_last_success_timestamp_seconds` metrics without each caller wiring its own timing. |
| `internal/gate` | `gate.Evaluate` — decides whether a bundle is worth an LLM call. Pure function of `(Bundle, SystemState, Config)`. |
| `internal/fingerprint` | `fingerprint.Compute` — the server-computed identity of a finding — and `fingerprint.Class`, the same identity without the system, which is what an operator reviews. Pure, sha256-based. |
| `internal/prompt` | Selects which templates are worth showing (`prompt.Select`), renders the deterministic LLM prompt, and parses/validates the strict-JSON response. Owns `prompt.Version`. |
| `internal/grouping` | Review grouping's pure half: `Text` (what a class is embedded as), `Cosine`, `Assign` (the anchor rule) and `Suggest`. See "Grouping and suggested decisions". |
| `internal/embed` | Client for the embedding sidecar's `/v1/embeddings`; returns the model name the server reports and retries a non-2xx at shorter cuts. |
| `internal/classgroup` | `Runner.Run` — the grouping pass: probe the sidecar, embed ungrouped classes, assign to anchors, store. Writes only `class_groups`. |
| `internal/decide` | Automatic review decisions' pure half: `rules.md` (the review rules, embedded verbatim with `go:embed`) and `RulesVersion`, `Describe` (what a class is sent as), `Nearest` (the precedents, by cosine over the grouping vectors), `BuildRequest`, `ParseResponse` and `Prices.CostMicros`. See "Automatic decisions". |
| `internal/decisions` | Client for the Decisions API's `POST {base}/decisions`; raw bytes in and out, never retries. A non-2xx is a `StatusError` that says whether it is `Fatal` (401, 403, 404) or `Retryable` (429, 5xx). |
| `internal/classdecide` | `Runner.Run` — the class decision pass: deliver pending security classes, then ask the Decisions API about up to `DECISIONS_BATCH` other pending classes and record each answer. Writes only through `RecordDecisionAsk` and `DeliverSecurityClass`. |
| `internal/llm` | `llm.Client` interface; `openai.go` is the real OpenAI-compatible implementation, `stub.go` a test double. |
| `internal/store/logs` | insightsd's only store package: ingest bookkeeping (systems, templates, nodes), the analyses cost ledger, findings, plus the cross-system reads the operator UI needs (`ui.go`) and the finding-class review state (`classes.go` for the decisions, `review.go` for the queue's reads, `groups.go` for grouping, `decisions.go` for the automatic decisions and their ask ledger). A separate SQLite file from threat and sizing, sharing nothing with them but the `sqlitex` runtime settings. `prune.go` holds `PruneTemplates`/`PruneNodes`/`PruneFindings`/`PruneClasses`/`PruneAnalyses`/`PruneDecisionAsks`, each internally batched (`pruneBatchSize`) so a large backlog is worked off across many short write-lock holds rather than one. |
| `internal/budget` | `budget.Controller` — the fleet-level ceiling the gate cannot provide: an in-flight concurrency bound, a per-system daily call cap, and a daily spend cap that degrades the gate to security-only. Counts off the `analyses` ledger, never an in-process counter. |
| `internal/analyzer` | `Analyzer.Process` — the pipeline that ties budget, gate, fingerprint, prompt, llm and `store/logs` together for one bundle. An optional nil-safe `Analyzer.Metrics` hook (`BudgetRejected`, `LLMCall`, `Window`, `Templates`) reports one call per budget-suppressed window, one per LLM attempt, classed `success`/`transient`/`permanent`/`parse`, one per fresh window, classed by `WindowResults`, and the gate's near-known and returning template counts, classed by `TemplateResults` — `cmd/insightsd` wires it to `metrics.Budget`/`metrics.LLM`/`metrics.Results`. |
| `internal/maint` | `Runner.Run` — insightsd's housekeeping pass: prune `system_templates`, `findings`, `finding_classes`, `analyses`, `class_decision_asks` and `system_nodes` against the three retention windows in `maint.Config`. Same `Runner`/`Config`/`Run(ctx, now) error` shape as `internal/blocklist` and `internal/baseline`, but with no ordering constraint between its steps — see "Maintenance pass" below. |
| `internal/queue` | In-memory bounded channel decoupling ingest from analysis, plus in-flight dedup so a resend never starts a second LLM call for the same window. Not the same package as `internal/platform/ingestq`: this one's window claim is load-bearing and specific to bundle redelivery, which threat events neither have nor need. |
| `internal/threat` | Threat Shield's pure half: `Sanitize` (every ingest drop rule) and `Allowlist` (portable CIDR containment). It deliberately holds no scenario allowlist — see "Scenarios are not interpreted". |
| `internal/blocklist` | `Runner.Run` — one consensus pass: expire, promote, unlist the newly allowlisted, prune, regenerate the full feed and then the basic one from the same rows (`BasicCutoff`). `Snapshot` holds one rendered feed behind an `RWMutex`; `threatd` holds two. |
| `internal/store/threat` | threatd's only store package: ingest, consensus inputs, the promoted blocklist, the allowlist and its client-facing review queue, the append-only allowlist audit trail, and the per-system ingest accounting. |
| `internal/sizing` | Fleet sizing's pure half: `Sanitize` (every ingest drop rule, including the numbers-only workload rule), `Evaluate` (the `pressure` score), `EvaluateVerdict` (the multi-day k-of-n verdict), `ClusterPlacement`, the two cohort keyings and `IsPlatform` (which families are ignorable when testing "solo"). Owns `PressureVersion`. |
| `internal/baseline` | `Runner.Run` — one cohort pass: recompute stale pressure, verdicts, cluster imbalance, cohorts, publish, expire, roll up, prune. Deliberately the same shape as `internal/blocklist`. |
| `internal/store/sizing` | sizingd's only store package: ingest, the cohort pass's inputs and outputs, and the rollups that outlive the daily rows. |
| `internal/api/logs` | HTTP handlers for `POST /v1/bundles`, `GET /v1/findings`, `/healthz`, `/metrics` (registered unprefixed; Traefik adds `/logs` to the first two, and routes `/metrics` separately under `/metrics/logs` -- see "Metrics" below). |
| `internal/api/threat` | HTTP handlers for `POST /v1/events`, `GET /v1/feed`, `GET /v1/basic-feed`, `POST /v1/allowlist-requests`, `/healthz`, `/metrics`. Entitlement is entirely the proxy's business — these handlers are identical whichever `forwardAuth` ran, and the two feed handlers differ only in the snapshot they read (Traefik adds `/blocklist` to the first four; `/metrics` is routed under `/metrics/threat`). `handleEvents` sanitizes synchronously and publishes to an `ingestq.Queue[Work]`; `NewConsumer` builds the queue's handler (`InsertThreatEvents` then `RecordIngestCounters`) against the same `Store`. |
| `internal/api/sizing` | HTTP handlers for `POST /v1/reports`, `/healthz`, `/metrics` (Traefik adds `/sizing` to the first; `/metrics` is routed under `/metrics/sizing`). |
| `internal/ui/chrome` | Everything the three operator dashboards share: layout and stylesheet, the formatters in `view.go`, the GET-only-plus-enumerated-POST route discipline, `AuthenticateWrite`/`CanWrite` (HTTP Basic against `ADMIN_API_KEY`), and `Link` — the one place that knows the deployment's base path exists, since Traefik strips the prefix before a handler ever sees a request. |
| `internal/ui/logs` | insightsd's operator dashboard: findings (every one, whatever its class's visibility, each opening in a `<dialog>`), systems, the analyses cost ledger, the gate rollup, per-day spend, templates, and the finding-class review pages (`/review`, `/review/stats`, `/review/audit`), and `/recurring`, the internal classes seen since a 7-, 14- or 30-day cutoff ranked by systems then windows per day (`logsstore.RecurringInternal`; a lifetime average, since no daily counts are stored). Its three review routes (`writableRoutes`: decide, group, bulk) are insightsd's only operator writes, reachable only with `ADMIN_API_KEY`, and refused (`403`) to the usernames the automatic decisions record as their actor. |
| `internal/ui/threat` | threatd's operator dashboard: the blocklist and its allowlist, per-system ingest accounting, the raw event stream, daily totals over the retained events, feed downloads per machine (`/downloads`), the allowlist review queue, and `/audit` — the only reader of the allowlist audit trail. Its four write routes (`writableRoutes`) are threatd's only writes. `/status` also reports the ingest queue's depth/cap/workers through a local `Runtime` interface, the same shape `internal/ui/logs` uses for the bundle queue. |
| `internal/ui/sizing` | sizingd's operator dashboard: per-node pressure and verdicts, published cohort baselines, pipeline status. Read-only — sizingd has no write routes at all. |
| `cmd/authd` | A thin HTTP shell over `internal/platform/auth`: `GET /auth` for Traefik's `forwardAuth`, `GET /auth/service/{service}` for the entitlement variant (closed `[a-z0-9-]` charset, `404` otherwise), `GET /healthz`, `GET /metrics` (routed under `/metrics/authd`). Owns no store and no UI: every `401`/`403` is one `authd: denied` log line and nothing else (see "Denials are log-only"). Wires `auth.ForwardAuth.Metrics` to `metrics.Auth`'s cache-hit/miss and upstream-result counters. |
| `cmd/insightsd` | Reads environment config, wires `api/logs`, `ui/logs`, `store/logs`, the bundle pipeline and the `maint` housekeeping ticker and, only when `EMBED_URL` is set, the class-grouping pass loop and, only when `DECISIONS_API_KEY` is set, the class-decision pass loop together, runs graceful shutdown. |
| `cmd/threatd` | Same shape for Threat Shield: `api/threat`, `ui/threat`, `store/threat`, the consensus ticker. |
| `cmd/sizingd` | Same shape for fleet sizing: `api/sizing`, `ui/sizing`, `store/sizing`, the cohort-pass ticker. |

The purity of `gate`, `fingerprint`, `prompt`, `threat` and `sizing` is
deliberate: each holds all the correctness and privacy logic for its concern,
and is table-driven-testable with no fixtures, no clock, no I/O. `llm` and
every `store/*` package being interfaces at the consumer is what lets
`analyzer_test.go` and each pipeline's `api`/`ui` tests run end to end with
nothing running — there is no longer one combined `Store` interface; each
consumer declares its own narrow one over its own pipeline's store package.

`internal/threat` is pure for a sharper reason than cost: everything deciding
whether a third party's IP address is stored and published lives there, so a
bug in it is a data-protection incident rather than a wrong answer.

`internal/sizing` is pure for both reasons at once. It decides what a sizing
report is allowed to store — per-customer commercial data, derived from metrics
that carry identifying labels — and it holds the whole `pressure` formula,
which is computed **server-side only**: scoring at the edge would make every
node an uncoordinated second implementation, and then a threshold
recalibration would need the fleet's cooperation instead of one recompute pass.
It imports `threat.CleanText` rather than declaring a second free-text
sanitizer; that is the only edge between the two pure packages.

`internal/blocklist`, `internal/baseline`, `internal/api/threat` and
`internal/api/sizing` each declare their own narrow interface over their
pipeline's store (`blocklist.Reader`, `baseline.Reader`, `threatapi.Store`,
`sizingapi.Store`) rather than taking the whole store package, so each stays
testable with a small fake and the layering stays a DAG.
`internal/ui/{logs,threat,sizing}` do the same on the read side (`Reader`) and,
for threatd only, on the write side (`Writer`). `ui/logs` declares a local
`Runtime` interface (`Depth`/`Cap`, satisfied by `*queue.Queue`) for live queue
state; `ui/threat` declares a local `Feed` interface over the blocklist
snapshot's state — the UI learns how many entries are served and when, never
the body.

## Request flow

### Ingest: `POST /v1/bundles` (public path `/logs/v1/bundles`)

1. `logs.handleBundles` reads the system identity via `httpx.SystemID`, which
   trusts the already-forwarded `Authorization: Basic` header's username only
   when the request arrived from `TRUSTED_PROXY_CIDRS` — the credential itself
   was validated upstream by Traefik's `forwardAuth` call to `authd`, not here.
   See "Authentication" below.
2. The body is decoded (gzip-aware) into a `model.Bundle`, with two size caps
   enforced by `http.MaxBytesReader`: the compressed body at 8 MiB (a bound on
   the socket read) and the decoded JSON at 30 MiB (the one that actually
   bounds memory — a compressed-only cap is defeated by a gzip bomb). The
   bundle is then validated: schema version, `system_id` matches the
   authenticated identity, `window.end > window.start`, `window.end` not in
   the future, `window.start` no older than 6 hours (the room the edge needs
   to retry a bundle across several failed send cycles without the server
   discarding data it eventually delivers), a 1000-entry ceiling on each of
   `templates` and `budget.truncated_modules`, and at most 2 `samples` per
   template. The byte caps bound the body; the count caps bound the work the
   body implies — hundreds of thousands of entries fit inside 30 MiB of JSON,
   and each template costs an upsert inside one transaction holding the write
   mutex. The `digest` array the collector still sends is no longer decoded.
   An over-ceiling bundle is **rejected**, never trimmed: the edge still holds
   the window and re-sends, whereas a silently trimmed bundle would have the
   gate reason about a window the server only partly received.
3. Modules named by `PIPELINE_EXCLUDE_MODULES` (default `crowdsec`) are
   stripped by `model.Bundle.ExcludeModules` — templates and truncation
   records together. An entry matches an exact `module_id` **or**
   its `model.ModuleFamily`, and the family is what belongs in configuration:
   NS8 instance numbers vary per cluster, so an exclusion written `crowdsec1`
   stops working on a node running `crowdsec3`, with no error to say so. This happens here, before the queue, so that
   the gate, the prompt and `system_templates` all read the same filtered
   bundle and cannot disagree about which modules are in
   scope. CrowdSec is excluded by default because it already has its own
   pipeline (`POST /blocklist/v1/events` → the blocklist); analysing its log
   lines as well pays twice for one signal. `PIPELINE_EXCLUDE_SERVICES`
   (default `insights,alert-proxy`) then filters on a second axis — the
   `[service]` tag `model.ServiceTag` reads off each masked record — which
   exists because host records all carry `module_id: ""` and the module filter
   cannot reach them. The tag is read off **every** record, not only host ones,
   which is what lets `alert-proxy` be excluded without excluding the `metrics`
   module that hosts it (see "A tagged line need not be a host line" below). A
   line whose shape `ServiceTag` does not recognise is kept, and truncation
   records are not filtered by service since they carry no service dimension.
4. The bundle is handed to `queue.Publish`, which either enqueues it or
   returns `queue.ErrFull`.
5. The handler answers **immediately** — `202 Accepted` on success, `503` if
   the queue is full or the bundle is a duplicate still in flight. It never
   waits for analysis. This is what lets `ANALYSIS_TIMEOUT` be minutes long
   without ever risking the edge's own HTTP client timeout.

### The queue

`queue.Queue` is a bounded Go channel plus an `inflight` set keyed by
`(system_id, window_start)`. The `inflight` set exists because the store
deliberately keeps a window claimable until analysis *completes* (so a retry
after a transient LLM failure isn't rejected as a duplicate) — without it, a
resend while analysis is still running would start a second, wasted LLM call.
`Queue.Stop` closes the channel and drains what's buffered before exiting,
since those bundles were already acknowledged to an edge that won't resend
them.

### Analysis: `analyzer.Process`

This is the pipeline's core, and its step order is a correctness requirement.
Two of the steps must not move:

- **Prior state is read before any is written.** `KnownTemplates` (step 3)
  must precede `UpsertTemplates` (step 6 or 10). Reversed, every template
  looks known and the gate never fires again.
- **Templates are recorded only after a fully successful analysis.**
  `record()` is the sole caller of `UpsertTemplates`, and it
  runs only on a gated-out bundle or after the LLM call succeeded. Written
  before a failed call, the retry would find them known, the gate would
  decline, and the anomaly would be lost permanently. `analyzer_test.go`
  asserts this.

In order:

1. **Claim the window** (`BeginAnalysis`) — a duplicate is a no-op.
2. **Register the system** (`UpsertSystem`), record the node roster
   (`UpsertNodes`), and **refresh the system's findings from this window's
   lines** (`RefreshFindings`) — see "Findings live as long as their lines"
   below. Both are facts about the window, so they run on every path,
   gated out, suppressed or paid.
3. **Read prior state** — `KnownTemplates` — *before* writing anything. It
   is keyed by `model.CanonicalKey`, not by raw template text, and carries
   each template's `last_seen`, which the gate's silence rule reads.
4. **Ask the budget** (`budget.Check`) what this system may spend. A window
   over the per-system daily cap is recorded with `gated = 1`,
   `suppressed_by = "system_call_cap"` and **no** gate reasons, and returns.
   Over the daily spend cap the gate is narrowed to security-only instead.
5. **Gate** (`gate.Evaluate`) using that prior state.
6. If the gate declines: **record** bookkeeping (templates, stale sweep, the
   `analyses` ledger row) and return. No LLM call, no cost.
7. Otherwise build one `prompt.Selection` from what the gate found,
   render the prompt (`prompt.Render`, including currently-open findings so the
   model doesn't re-report them — step 2 has already kept open, or reopened,
   every finding whose lines are in this window), take a slot from the budget's concurrency
   bound, and call the LLM.
   - A **transient** failure (`RecordAttemptError`) leaves the window
     claimable for retry.
   - A **permanent** failure (`llm.HTTPError.Permanent()`, or a schema/parse
     failure) finalizes and closes the window — retrying would hit the same
     wall forever.
8. Parse the strict-JSON response (`prompt.Parse`), resolve each finding's
   cited template IDs back to real templates (`prompt.ResolveEvidence`, given
   the **same** `Selection` used to render) — this is the *only* path from
   model output to stored data, and it is what keeps model-authored prose out
   of the fingerprint.
9. Choose the evidence key — the first cited line that is already a class's
   primary (`ExistingClasses`), else the first cited line — then compute the
   fingerprint (`fingerprint.Compute`) and the class
   (`fingerprint.Class`, over the same derived fields) and `UpsertFinding` —
   insert, bump the occurrence count, or reopen a stale finding, and in the
   same transaction create or touch its `finding_classes` row. Each finding
   carries its class key, which is what review decisions reach it through.
10. **Record** bookkeeping now that the whole analysis succeeded — this is the
   only path that writes templates after an LLM call, and it is what makes a
   failed call retry-safe: nothing looks "known" that wasn't actually
   processed.

### Findings live as long as their lines

A finding is **seen** whenever a window carries one of its evidence lines,
and the server decides that, not the model. `RefreshFindings` matches every
template in the bundle against every retained finding of the system on
`model.CanonicalKey` — the key the gate's novelty and the prompt's ALREADY
KNOWN lookup use, tried under each of the finding's modules because a stored
evidence line does not say which one it came from — and for each match moves
`last_seen`, counts the window once in `occurrence_count`, reopens a stale
finding (`reopened_at`), replaces `nodes` with the nodes the matching lines
came from (kept when the window carries none), and moves the class's
`last_seen`. No LLM call is involved.

Before it, only `UpsertFinding` moved `last_seen`, and only when the model
re-reported the finding — which the prompt tells it never to do. So a problem
that never stopped went stale after `STALE_AFTER`, left ALREADY KNOWN, and the
next paid window raised it again under whatever subset of its lines the model
cited that time. On the dev fleet that split one SIP auth-failure condition on
one system into two classes: `{INVITE, REGISTER}` keyed on the (since
removed, `v5`) bucket, then, two days later and after going stale,
`{REGISTER}` alone keyed on the primary template. It also made "came back on" a lie for a customer whose problem had
never gone away. Consequences to preserve:

- **It runs before step 7**, so a finding it reopens is listed to the model as
  already known in the same window instead of being raised afresh.
- **A window counts once.** `occurrence_count` is the number of windows the
  finding was seen in. `UpsertFinding` adds one only when the row's
  `last_seen` is older than its `now`, so the model re-reporting a finding in
  the window that refreshed it adds nothing; a window retried after a
  transient LLM error runs later and may count twice, which is accepted.
- **"Stale" now means the lines stopped**, for `STALE_AFTER`. A finding cited
  from a line that appears in normal operation as well stays open as long as
  that line keeps arriving: the model chose the line as the evidence.
- **Every status is refreshed**, a dismissed class's findings included —
  dismissal hides a finding, it does not stop its bookkeeping.
- It touches findings only, never `system_templates`, so the two step-order
  rules above are unaffected.

### Read: `GET /v1/findings` (public path `/logs/v1/findings`)

Authenticates the same way as ingest, then `store.ListFindings` returns that
system's **delivered** findings (optionally filtered by `since`/`status`),
sorted by `model.SortFindings` — severity descending, then most-recently-seen
first. Delivered means the finding's class has `visibility = customer`,
reached in one join on `findings.class_key`; a pending or internal class's
findings, and a finding with no class key, are withheld. The class's
`severity_override` replaces `severity`, its wording (`class_texts`)
replaces `title`, `summary` and `suggested_action`, and its `doc_ref` and
`security` tag are returned, all here and nowhere else — see "Review: per
finding class".

### Maintenance pass: `maint.Runner.Run`

Driven by a ticker in `cmd/insightsd` at `MAINT_INTERVAL` (default 10m), with
one pass run immediately at startup so a restart does not leave months of
unpruned backlog sitting until the first tick — the same reasoning as
`blocklist.Runner`'s and `baseline.Runner`'s own immediate-first-pass loops,
and now the same code: `cmd/insightsd` drives it through `svc.RunPassLoop`,
the same helper the consensus and cohort passes use, wrapped in `svc.Then` so
the database-derived gauges are refreshed after every run (see "Metrics"). insightsd had no
housekeeping at all before this: `internal/store/logs` carried zero `DELETE`
statements, so with the fleet feeding it every 15 minutes,
`system_templates`, `findings` and `analyses` all grew without bound.

Unlike the consensus and cohort passes, its prunes have **no ordering
constraint** between them — neither dictates the other's correctness, because
`sizing_node_monthly`'s situation (a rollup that must run before its prune, or
the dropped day's history is lost for good) does not apply here: the logs
pipeline keeps no rollup table for any of them (deliberately out of
scope; see below), and neither does threatd's, so there is nothing a prune
could run ahead of and invalidate. `maint.Runner.Run` therefore just prunes
each table independently
and logs, rather than aborts, on a failure in any one — pruning is this
pass's entire job, not a secondary step guarding a published artifact the
way baseline's rollup-then-prune steps are.

```
1. PruneTemplates(now - TEMPLATE_RETENTION)
2. PruneFindings(now - FINDING_RETENTION)        -- open findings are never candidates
3. PruneClasses(now - FINDING_RETENTION)         -- never one with an operator decision
4. PruneAnalyses(now - ANALYSIS_RETENTION)
5. PruneDecisionAsks(now - ANALYSIS_RETENTION)
6. PruneNodes(now - TEMPLATE_RETENTION)
```

`class_decision_asks` shares `ANALYSIS_RETENTION` because it is the other
half of `/cost`'s spend history: with one cutoff for both, the page's
history ends on the same day for analysis and review spend. An ask row is
not the decision — that is `finding_classes` plus its `class_decisions`
row, which no retention touches — so pruning one costs only the record that
a class was asked. A class still pending when its unsure ask is pruned
counts as not asked and is put to the API once more: at most one call per
class per `ANALYSIS_RETENTION`, which is accepted rather than given a
retention of its own.

The review state has no retention knob of its own; it shares
`FINDING_RETENTION`. `PruneClasses` deletes a
`finding_classes` row not seen since the cutoff only when no
`class_decisions` row names it and no retained finding carries its key — an
undecided class with nothing left to review. A decided class is never pruned
however old: the decision must keep applying when the condition returns, on
any system, and the append-only audit trail would otherwise name nothing.
The same call then deletes the `class_groups` and `class_texts` rows of
classes that no longer exist, so neither grows forever; an edited wording
is a decision, so only an untouched seed ever goes.
Step 3 runs right after step 2 only so a class that step 2 just orphaned is
collected in the same pass; there is still no ordering constraint for
correctness.

Each call is itself internally batched (`logsstore.pruneBatchSize`, 5000 rows
per `DELETE`, looped with the write lock released between batches) rather
than one unbounded statement — see `internal/store/logs/prune.go`'s doc for
why: the first pass against a live deployment can face hundreds of thousands
of `analyses` rows alone, and one long `DELETE` holding the write mutex
(`SetMaxOpenConns(1)` plus `sqlitex.DB`'s lock) for as long as that takes
would stall the ingest queue's workers behind it for the whole duration.

Three retention defaults, each a deliberate trade-off (see `maint.Config`'s
doc and the matching comments in `cmd/insightsd/main.go` for the full
reasoning):

- **`TEMPLATE_RETENTION` (400 days)** prunes `system_templates`, the gate's
  "have I seen this template before" memory. It no longer decides what is
  paid for: a template silent for longer than `GATE_SILENCE` already counts
  as new when it returns, pruned or not, so the retention only has to stay
  above `GATE_SILENCE`. What the long default still buys is the Templates
  page's history and, because `PruneNodes` shares the cutoff, the node
  roster that findings retained for `FINDING_RETENTION` resolve their node
  ids against — so it must also stay above `FINDING_RETENTION`.
- **`FINDING_RETENTION` (180 days) only costs continuity.** A finding is a
  candidate only once it is not open (`findings.status != model.StatusOpen`
  — currently that means `stale`; an open finding is never a candidate
  regardless of age). Past this window, a recurrence of the same fingerprint
  finds no prior row and reports `OutcomeInserted` instead of
  `OutcomeReopened`: `occurrence_count` and `first_seen` restart, but nothing
  about cost or gating is affected — unlike `TEMPLATE_RETENTION`, this is a
  display cost only, which is why it is allowed a shorter default.
- **`ANALYSIS_RETENTION` (90 days) is a hard, permanent loss, and is the one
  to read carefully before shortening.** `analyses` is both the cost ledger
  and the gate-reason record, and it is what the operator UI's `/cost` and
  `/gate` pages roll up. There is **no rollup table** for this pipeline
  (unlike `sizing_node_monthly`, written before its own prune specifically so
  a dropped day's history survives it — building one here was considered and
  is explicitly out of scope for this change; threatd has no rollup table
  either, and reads `/stats` live from its retained events instead). So
  every row `PruneAnalyses` removes is gone for good:
  `CostRollup` has **no time bound at all** (`internal/store/logs/ui.go`), so
  `/cost`'s spend history silently truncates at `ANALYSIS_RETENTION`, and
  `GateRollup` already windows to 7 days by default on `/gate`, so as long as
  `ANALYSIS_RETENTION` comfortably exceeds that the page itself is
  unaffected — but the option to look further back is gone the moment a row
  is pruned. 90 days is chosen to keep a quarter of spend trend on `/cost`
  while bounding this table, which is the pipeline's largest and
  fastest-growing: one row per system per 15-minute window, whether or not
  the gate fired.

### Threat ingest: `POST /v1/events` (public path `/blocklist/v1/events`)

Sanitizing is synchronous; the write is queued. The database already has
exactly one writer — `SetMaxOpenConns(1)` plus the store's write mutex, and
`InsertThreatEvents` already wraps a whole report in one transaction with
`ON CONFLICT … DO NOTHING` — so `internal/platform/ingestq` in front of this
handler does not introduce single-writer semantics; those hold regardless.
What it adds is a bound: without it, a burst of reporters produces one
blocked goroutine per in-flight request, each holding a decoded, sanitized
report, all queued on the mutex with no limit and no way to shed load. A
bounded channel with a fixed consumer pool turns that into a queue depth an
operator can see (threatd's `/status` page) and a fast `503` the reporter
retries — the same trade `internal/queue` makes for bundles, for a different
reason: there is still no LLM call to outlive the client's timeout here, the
queue exists to bound concurrency against the single writer, not to hide
latency.

1. `threat.handleEvents` reads the system identity via `httpx.SystemID`, the
   same trusted-proxy rule as the bundle path.
2. The body is decoded (gzip-aware, 8 MiB cap) into a `model.ThreatReport` and
   checked for `schema_version`, plus the same "body `system_id` must match the
   credential when present" rule as bundles.
3. `threat.Sanitize` turns raw CrowdSec decisions into `model.ThreatEvent`s,
   dropping and counting anything that fails a rule. The reporter's own source
   address is passed in and excluded. This step stays on the request
   goroutine, synchronous, so the `202`'s `dropped` counters are always
   accurate and the queue only ever holds clean events, never a raw report.
4. Unless the report held **no decisions at all** (nothing to write, nothing
   to count), `api/threat.Work{SystemID, Events, Counters, Day}` is published
   to the ingest queue (`ingestq.Queue[Work]`). This includes a batch every
   decision of which was dropped: `RecordIngestCounters` (step 6) is what
   keeps that reporter visible on `/systems` at all, and a batch with an empty
   `Events` slice is a no-op for `InsertThreatEvents`, not a wasted store
   call. Past capacity, `Publish` returns `ingestq.ErrFull` and the handler
   answers `503` — the batch was never queued, so nothing was lost, and the
   reporter retries.
5. `202` with `accepted` and the full drop accounting (`dropped`). `stored`
   and `duplicates` are **not** in this response: they are post-write facts,
   and the write has not happened yet when this is sent.
6. Asynchronously, one of the queue's workers calls `api/threat.NewConsumer`'s
   handler: `InsertThreatEvents` stores the batch, then
   `RecordIngestCounters` records the per-day counters (including the
   `duplicates` count `InsertThreatEvents` returned).

**A crash (or a store error) between step 5 and step 6 loses the batch, with
no compensation.** The `(system_id, attacker_ip, scenario, observed_at)`
unique index makes a *duplicate* delivery harmless — it says nothing about
recovering a dropped one — and the reporter is alert-driven and already
advanced its watermark on the `202`, so it will not re-send those decisions on
its own. This is judged acceptable only because promotion needs three
distinct systems observing the same address, and an attacker active enough to
matter keeps triggering fresh alerts and fresh batches. Because the client
already has its `202`, `NewConsumer`'s log line on an insert failure is the
only remaining record of the loss, which is why it names `system_id` and the
event count rather than just the bare error.

**Fail-closed on authentication, fail-open on content.** An insert failure in
step 6 is logged (with the batch's identity, per above) and the item is
dropped by the queue (`ingestq` recovers a failing or panicking handler so one
bad batch cannot take a worker, and every batch queued behind it, down); a
`RecordIngestCounters` failure is logged and never fails the work item,
because the evidence is already stored and the counters are an operator
convenience. Neither can reach the client any more — the `202` was already
sent in step 5.

`internal/platform/ingestq` is deliberately not `internal/queue`: the log
pipeline's queue carries a `(system_id, window_start)` in-flight claim that
makes bundle redelivery idempotent while an LLM call is still running, which
threat events neither have (no LLM call) nor need — there is no equivalent
recovery for a threat-events batch lost after its `202`, by design (see
above). `ingestq` is the generic half — bounded channel, `ErrFull`, a fixed
worker pool, `Depth`/`Cap` for the status page — with no window claim at all.

**The reporter's source address is `httpx.ClientIP`, not bare `r.RemoteAddr`** —
this reverses the prototype's rule. Behind Traefik, `RemoteAddr` is always the
proxy's own address, which used to make step 3's reporter-own-address check
permanently dead: the address it compared against was never the reporter's, it
was Traefik's. `ClientIP` instead reads `X-Forwarded-For`, and only when
`RemoteAddr` is inside `TRUSTED_PROXY_CIDRS` — Traefik is configured to
overwrite that header with the connection it actually accepted, so a caller
that reaches the container directly (never a trusted proxy) still cannot spoof
its way past the check with a forged header. In the deployed shape all
containers share one podman pod's network namespace, so Traefik's connection
to `threatd` is a genuine loopback connection and `RemoteAddr` really is
`127.0.0.1` by construction — see "Authentication" below.

### Consensus: `blocklist.Runner.Run`

Driven by a ticker in `cmd/threatd` at `BLOCKLIST_CONSENSUS_INTERVAL`, with
one pass run immediately at startup so a restart does not leave the feed
answering `503` while the database is full of live entries. The order is
load-bearing:

1. `ConsensusCandidates(now - BLOCKLIST_WINDOW)` returns
   `(attacker_ip, scenario, system_id)` triples. The query, like
   `ActiveSystems` after it, names `INDEXED BY idx_threat_events_observed`:
   without statistics SQLite walks the dedup index to skip a sort, reading
   the whole retention instead of the window. threatd now gathers
   statistics (`Store.Optimize`, `PRAGMA optimize` with a sampled
   `analysis_limit`, at startup and after every pass, logged and never
   fatal), but the plan stays pinned: statistics are sampled and absent
   until the first run, and these two reads are the ones that must never
   regress. On production that took 40–60 s per query on what was then the
   store's only connection, so ingest writes queued behind it passed
   `THREAT_QUEUE_TIMEOUT` and were dropped. Reads now run on the read pool
   (see "Data model and storage"), but the plan still matters: a walk that
   long occupies one of its two connections.
   `TestWindowQueriesSearchObservedAt` pins both plans.
2. Go folds them per address into a distinct-system set, a scenario set, a hit
   sum and the latest sighting, and the allowlist is loaded.
3. Expired entries are deleted — **before** step 4's upsert, not after it.
   The upsert keeps an existing row's `first_listed_at`, which is right for
   an address that never left the list, but an address whose listing
   expired and that the fleet reports again before a pass has deleted the
   row would otherwise refresh the dead row and keep its old
   `first_listed_at` — skipping the basic feed's delay on a listing that
   had already ended. Deleted first, it gets a new row and waits the whole
   delay again.
4. Allowlisted addresses are dropped — **at promotion, not at read**, so
   adding an entry unlists an address rather than hiding it. Addresses with
   at least `BLOCKLIST_MIN_SYSTEMS` distinct systems are upserted with `expires_at = last_seen + BLOCKLIST_TTL` and a
   `listing_reason` snapshot of the evidence. `last_seen` is clamped to `now`
   here if the newest sighting is dated later than that: the feed is ordered
   by `last_seen_at DESC` and `BLOCKLIST_MAX_ENTRIES` cuts on that order, so a
   reporter with a fast clock posting sightings hours into the future would
   otherwise put its addresses first under the cap and, since `expires_at`
   hangs off the same value, extend their listing by the same margin. Only
   the derived `threat_blocklist` row is clamped; the `threat_events` row
   keeps whatever timestamp it was stored with.
5. `Runner.unlist` deletes the **live** entries the allowlist now covers —
   `ListBlocklistIPs` then `DeleteBlocklistEntries`. Step 4 is only half of
   "applied at promotion": it declines to *add* a row, while an address the
   fleet already agreed about keeps one until its TTL runs out, and
   `ExpireBlocklist` deletes on `expires_at` alone. Two properties of this
   step are load-bearing. It is keyed on the **live blocklist, not on this
   pass's candidates** — the TTL outlives the observation window many times
   over, so by the time an operator exempts a listed address its events have
   usually aged out and the candidate set holds nothing for it. And it runs
   **before** the `ListBlocklist` of step 9, so the address leaves the served
   feed on the same pass it leaves the table. `ListBlocklistIPs` is uncapped
   on purpose: capping it would leave an allowlisted row in the table until it
   drifted inside the feed's cap, and the operator UI lists the table itself.
6. `PruneThreatEvents(now - THREAT_EVENT_RETENTION)`, in batches of 5000
   rows with the write lock released between them, so the pass after a
   retention cut does not stall ingest for minutes. Nothing is rolled up
   first: `/stats` counts the retained events directly, so threat history is
   exactly the retention window. A `threat_daily_stats` rollup used to run
   here and was removed — recomputed every pass while this prune cut mid-day,
   it re-rolled the oldest day from whatever the prune had left, so every day
   past retention described only its last few minutes. That live scan
   (`GROUP BY day, scenario` with `COUNT(DISTINCT attacker_ip)` over every
   retained event) took 98 s on production. It runs on the read pool, so
   it no longer stands between ingest and the writer's connection, but it
   holds one of the pool's two connections for its duration, so
   `internal/ui/threat` caches it —
   at most one scan every five minutes, whatever the page traffic, and a
   request arriving mid-refresh blocks on the same cache rather than
   starting a second scan of its own. `ThreatDailyStats` itself takes no row
   limit, unlike every other UI listing: `THREAT_EVENT_RETENTION` already
   bounds how many `(day, scenario)` groups exist, and a row-count `LIMIT` on
   top of that used to cut the oldest kept day short mid-scenario the first
   time a retention window held more scenarios than the limit allowed for.
   Two of the days `/stats` shows are routinely incomplete regardless of that
   fix, and the page says so: the oldest retained day, because the rolling
   prune above cuts it mid-day rather than at a boundary, and today (UTC),
   because it has not finished yet.
7. `PruneThreatIngestDaily(now - THREAT_INGEST_RETENTION)` drops per-system
   ingest-accounting rows past their own, much longer retention (default
   `2160h`, 90 days, against `THREAT_EVENT_RETENTION`'s default 3 days).
   `ListThreatSystems` is driven by this table, not `threat_events`, so
   without this step it grows by roughly one row per reporting system per
   day forever and every `GET /systems` aggregates the whole thing. The two
   retentions are independent on purpose: a system that has gone quiet
   should still show up on `/systems` for a while after its raw sightings
   have already aged out of `threat_events`. The same step flushes the
   in-memory feed-download counts (`blocklist.Downloads.Flush`, see "Feed
   downloads" below) and then prunes `threat_feed_downloads_daily` on the
   same retention: both are per-system daily accounting, read on `/stats`
   (and the download rows on `/downloads`).
8. `PruneAllowlistRequests(now - THREAT_ALLOWLIST_REQUEST_RETENTION)` drops
   unreviewed client allowlist requests. It rides along here because this is
   the only periodic job `threatd` runs, and the table is client-fed:
   handling a request deletes its rows, so an unreviewed one would otherwise
   live for the life of the deployment. Order-independent, and the audit
   trail is never pruned.
9. The snapshots are regenerated from the live entries, read **once**:
    `ListBlocklist` with `limit <= 0` returns every live entry, most
    recently seen first, and both feeds are cut from that one slice in Go,
    so the pass does not sort the live table twice. The full feed is its
    first `BLOCKLIST_MAX_ENTRIES` rows; when there are more, the addresses
    seen longest ago are cut, a warning is logged and the snapshot is marked
    capped, which both dashboard pages that show the feed report. An active
    attacker matters more than one the fleet last saw hours ago.
    (`limit <= 0` meaning every live entry, rather than the UI listings'
    200-row default, is also what stopped that default capping the feed
    silently.)
    The basic feed keeps the rows of the same slice listed at least the
    delay ago, then takes the first `BLOCKLIST_BASIC_MAX_ENTRIES` of those,
    with its own capped flag (see "Basic feed" below). The read follows
    steps 3 and 5, so every removal reaches both feeds on this pass. Each feed's size, capped flag and
    `generated_at` are shown side by side on the dashboard's index and
    status pages, exported as `threatd_blocklist_entries{feed="full"|"basic"}`,
    and logged on the pass's `blocklist consensus pass` line as `entries`
    and `basic_entries`.

An error in steps 1–5 or 9 aborts the pass and returns (if the full feed
generated and the basic one did not, the basic feed keeps its previous
snapshot, like any failed pass); all three prunes (6, 7, 8) and the
feed-download flush are logged and skipped instead, because housekeeping
must not stop the feed reflecting promotions already made. A malformed allowlist row is the
one housekeeping-shaped thing that *does* abort: skipping it would fail open
and publish an address someone had explicitly excluded.

### Feed downloads: counted in memory, flushed on the pass

Both feed handlers report every answer through `Config.FeedServed`, which
`threatd` wires to `blocklist.Downloads`. The live rate needs no counter of
its own: `threatd_http_requests_total{method,route,status}` already counts
`/v1/feed` and `/v1/basic-feed` separately by route, so a dedicated
`{feed,code}` counter would only restate it. `blocklist.Downloads` is the
persisted count: it counts, per UTC day, feed, client and `system_id`, every request
(`requests`), the full-body answers (`downloads`: a `GET` answered `200`,
never a `HEAD`) and the `304`s (`not_modified`); a `401` or `405` has no
`system_id` and is not attributed. Each key also keeps the latest
request's time (`last_seen_at`, unix millis) and the machine's address
(`last_ip`, from `httpx.ClientIP`, so `X-Forwarded-For` only from
`TRUSTED_PROXY_CIDRS`); a merge — two requests, or a failed flush merged
back — keeps the later of the two by `last_seen_at`, never by arrival
order, and the store's upsert does the same. The consensus pass flushes it into
`threat_feed_downloads_daily` with `ON CONFLICT … DO UPDATE` **adding** the
counts, and `/stats` reads, per day and feed, the distinct systems that
received the feed — `COUNT(DISTINCT CASE WHEN downloads + not_modified > 0
THEN system_id END)`, the adoption number for each tier. A system whose
every request that day was a `503` (no snapshot yet, as right after a
restart) or a `HEAD` answered `200` asked but took nothing, so it is not
counted; its requests still are, in the `requests` sum. A `304` counts
whatever the method: it confirms the machine holds the current list. That read is bounded to the 30 days the
page shows (`WHERE day >= ?`, a range on the primary key), never the whole
retained table: at fleet scale that is about half a million rows, `LIMIT`
applies only after `GROUP BY` has folded all of them, and the scan would
hold one of the store's two read connections, the ones the pass reads on,
for every page render. A
machine that called through both base URLs on one day is still one machine
there.

**The client is read off `X-Forwarded-Prefix`, for statistics only.**
Traefik's `stripPrefix` adds the prefix it removed (`Header.Add`, verified
in Traefik v3.7's `pkg/middlewares/stripprefix`), so threatd sees
`/blocklist` from NethSecurity's base URL and `/blocklist/crowdsec` from
NS8 CrowdSec's; `blocklist.ClientForPrefix` maps them to `nethsecurity` and
`crowdsec`, and anything else to `direct`. The header is believed only from
`TRUSTED_PROXY_CIDRS`, like `X-Forwarded-For`, and only its last value,
since `Add` appends after anything a client sent — though Traefik's
entrypoint already deletes every `X-Forwarded-*` header, this one included,
from a client outside its empty `forwardedHeaders.trustedIPs`. It labels a
download row and nothing else: the route's `forwardAuth` has already
decided, and threatd still never learns *which entitlement* ran — the
prefix names the URL that was called, not the check that let it through,
and no answer may ever depend on it.

`/downloads` reads the same table per machine:
`FeedDownloadMachines` groups the last 30 days by `(system_id, feed,
client)` — first day, summed counts, latest `last_seen_at` — newest first,
capped at 500 rows (the page says when it cut), with an optional
case-sensitive `system_id` prefix filter (`instr(...) = 1`, not `LIKE`,
which ignores ASCII case). The latest address is joined from the row of
the group's latest day on the full primary key: the recorder derives the
day from the same instant it stamps `last_seen_at`, so that row holds the
group's latest request, and the join is one key lookup per group rather
than a subquery over the whole range. `last_ip` is a customer's public
address, kept for `THREAT_INGEST_RETENTION` like the rest of the row.

Counting in memory rather than writing per request is the point: ~2700
nodes polling every few minutes would put one write per poll on the single
SQLite writer that ingest and the consensus pass already share, and a feed
answer that waits on the database would undo `Snapshot`'s promise that
serving never touches it. The price is that a crash loses at most one
consensus interval of counts; `threatd` flushes once more on a graceful
shutdown, after the HTTP servers and the consensus loop have stopped, so a
restart loses nothing. A failed flush merges its batch back for the next
pass instead of dropping it. The map is bounded at
`blocklist.MaxDownloadKeys` keys between flushes — far above two feeds
times the fleet, since a machine normally calls through one client — so nothing a client sends can grow it without limit;
a request past the bound still counts on the Prometheus counter, and the
flush logs how many were dropped from the daily table.

### Feed: `GET /v1/feed` (public path `/blocklist/v1/feed`)

`blocklist.Snapshot` holds the body, its gzip encoding, its `ETag`
(`sha256` of the entry set and the rule, not of the body, whose `generated:`
line changes every pass), the entry count, `generated_at` and whether the
feed cap bound, behind an `RWMutex`. Serving never touches the database, so
the cost of the feed is flat regardless of subscriber count, and only a
successful generation replaces what is held — a failed pass keeps serving the
previous list with its original `generated:` timestamp.

`View()` is the only way anything outside the package reads that state, and
it returns every field together under one read lock — there are no separate
per-field accessors. This handler reads it for the `ETag` and the two bodies:
read separately, a generation landing between the `ETag` and the body paired
one generation's tag with another's body, and a client caching that pair was
then held on the wrong list by `304`s whenever the entry set came back to the
first one. `internal/ui/threat`'s status and index pages read the same `View`
for the entry count, `generated_at` and capped flag, for the same reason: five
separate accessors under five separate locks used to let a Generate landing
mid-read pair one generation's `ETag` with another's entry count.

Before the first successful pass the snapshot is not ready and the handler
answers `503`. That distinction matters: to a client importing the list, an
empty body means "no threats" and silently disables protection.

**This route requires the Threat Shield entitlement**, and so does
`POST /v1/allowlist-requests`; `POST /v1/events` requires only a subscription.
The request route is entitled because asking for an exemption is part of what
the add-on buys, not because only a feed consumer can be harmed — a node on
the basic feed blocks the same false positives two days later, and its operator
has to ask out of band (support adds the entry by hand) or buy the add-on.
Nothing in this handler implements that — it is a second `forwardAuth`
middleware in front of it, pointing at `authd`'s `/auth/service/ng-blacklist`
on `/blocklist/v1/feed` (NethSecurity) and at
`/auth/service/crowdsec-advanced-threat-shield` on
`/blocklist/crowdsec/v1/feed` (NS8 CrowdSec). An unentitled subscriber gets `403`, which is not `401` and not retryable; see
"Entitlements: a second route, one cache" under Authentication.

### Basic feed: `GET /v1/basic-feed` (public path `/blocklist/v1/basic-feed`)

The same list for subscribers without the add-on, served by
`handleBasicFeed` through the same `serveFeed` code as `/v1/feed` —
`ETag`, gzip, `304`, `503` before the first pass — from a second
`blocklist.Snapshot` that `Runner.Run` fills on every pass. What the
entitlement buys is the list **as it stands now**; this one publishes each
new address only once it has been listed for `BLOCKLIST_BASIC_DELAY`
(default `48h`).

```
BasicCutoff(now, delay) = now - delay                    (unix millis)
basic feed = { live row r : r.first_listed_at <= BasicCutoff(now) }
```

The delay is measured from each address's own `first_listed_at`, so every
new address reaches the basic feed one delay after the full one (on the
first pass past it), and
additions land spread across the day as they were promoted. An earlier
version rounded `now` down to an epoch multiple of the interval instead: the
real delay was then anywhere from minutes to a whole day, and every pending
addition landed on the whole fleet's basic feed at 00:00 UTC at once. Three
properties are load-bearing:

- **Only additions are delayed.** The basic rows are read on every pass from
  the same table state the full feed was just rendered from — after this
  pass's expiry (step 3) and unlisting (step 5, `Runner.unlist`) — so an
  address that expires or is newly allowlisted leaves both feeds on the same
  pass. Delaying removals too — a copy of the full feed frozen two days ago —
  would make the free tier the one that keeps blocking a legitimate address
  for up to two days after an operator exempted it, and a wrong entry is
  exactly what removal exists to correct.
- **It is derived from `first_listed_at`, not from state kept in memory.**
  `first_listed_at` is stored and survives a restart, so the basic feed
  after a restart is the same set as before it. An in-memory copy would be
  empty at startup and refilled from the live list, handing every
  subscriber the full feed each time `threatd` restarted. An entry that
  expires and is later promoted again gets a new `first_listed_at` and
  waits out the whole delay again — correct, since it was off the list.
- **The delay is part of the rule.** `Rule.Delay` is set only on the basic
  snapshot and renders into the header as `… / new entries after 48h0m0s`;
  since the `ETag` hashes the rule, the two feeds never share a tag even when
  their entry sets agree, so a cache keyed on it cannot answer one feed's
  poll with the other's body.

`BLOCKLIST_BASIC_DELAY` must be at least `1ms` at startup: a zero delay
would publish every entry the pass that lists it — the full feed, without
the entitlement — and `first_listed_at` is in milliseconds, so a
sub-millisecond delay truncates to zero. `BasicCutoff` also fails closed on
its own (a delay whose `Milliseconds()` is not positive yields an empty
basic feed, never a zero delay), so a caller that skips the startup check
cannot leak the live list.

**The basic feed is capped on its own, after the delay.** It is cut at
`BLOCKLIST_BASIC_MAX_ENTRIES` (default `15000`, validated positive and at
most `BLOCKLIST_MAX_ENTRIES`), most recently seen first, with its own capped
flag and its own warning. The delay filter runs over every live entry of
the pass's one read *before* that cap, never over the full feed's
already-capped rows. An earlier version filtered the full feed's already-capped rows instead, and
whenever `BLOCKLIST_MAX_ENTRIES` bound, the rows that cap keeps — the most
recently seen, which are disproportionately the newly listed ones — took
the slots and eligible rows were lost to the basic feed. The guarantee is
therefore: every basic entry is live, non-allowlisted and listed at least
the delay ago; while the full feed is uncapped, the basic feed is a subset
of it; when the full feed is capped, the basic feed may carry an eligible
address the full cap cut for being seen longer ago. That is accepted — it
is an address the fleet agreed on, not one anybody removed.

**The basic feed carries persistent attackers, by construction.** An entry
expires `BLOCKLIST_TTL` after its last report, and it reaches the basic feed
only `BLOCKLIST_BASIC_DELAY` after it was first listed. With the defaults
(TTL 24h, delay 48h) an address reaches the basic feed only if the fleet
still reports it at least 24h after listing it; one reported for less than
that expires before it is due and never appears, and one the fleet keeps
reporting appears two days after listing and stays as long as the reports
continue. The default is two days rather than one so the add-on keeps a
clear lead: published blocklist studies find roughly 40% of attacking
addresses gone within two days, so the basic feed is left with the
persistent half. That is intended, and
there is deliberately no startup rule tying the delay to the TTL:
lengthening the basic feed's TTL would publish addresses the full feed has
already dropped, and short-lived attacks are exactly what the live feed is
for.

**This route needs only a subscription.** It has no Traefik router of its
own: `/blocklist/v1/basic-feed` and `/blocklist/crowdsec/v1/basic-feed`
fall under the subscription-only `blocklist-api` and
`blocklist-crowdsec-api` `PathPrefix` routers, because the entitled routers
match the exact `Path`s `/feed` and `/allowlist-requests` and nothing else.
That is deliberate, and it is why a new consumer route must never be added to
the entitled routers by prefix.

### Sizing ingest: `POST /v1/reports` (public path `/sizing/v1/reports`)

Fleet sizing is a **third independent pipeline**, beside the bundle path and
Threat Shield, and it is `sizingd`, a separate binary with its own SQLite file.
It shares Traefik, `authd` and `model.ModuleFamily` with the other two —
deliberately, because that is already the single definition of module identity
and a second one would eventually disagree — and nothing else: no LLM call, no
gate, no fingerprint, no queue.

```
handleReports
  ├── read system identity (httpx.SystemID; fail-closed on an untrusted proxy)
  ├── 413 if Content-Length exceeds 8 MiB (declared over-cap, not truncated)
  ├── gunzip if Content-Encoding: gzip, capped at 8 MiB
  ├── decode; 400 on bad JSON or schema_version != model.SizingSchemaVersion
  ├── 403 if body system_id is present and is not the authenticated system
  ├── sizing.Sanitize   ← every drop rule, fail-open on content
  ├── sizing.Evaluate   ← the pressure score, per node-day, server-side only
  ├── store.UpsertSizingDays      (recompute)
  ├── store.RecordSizingIngest    (accumulate; a failure never costs the 202)
  └── 202 with the counters
```

Three rules are load-bearing:

- **The unit is a cluster-day, and a day is absolute.** `day` is sent
  explicitly and every value in it is computed over
  `[day 00:00 UTC, day+1 00:00 UTC)`. That is what makes the reporter's three
  daily sends byte-identical restatements — the upsert recomputes rather than
  accumulates, so redelivery is free. A `day` outside `[today-15, today-1]` is
  rejected: yesterday is the newest complete day, and older than Prometheus'
  retention cannot have been computed from real data.
- **`modules[].workload` is an open `string → number` map, and "number" is the
  entire privacy control.** Open vocabulary for the same reason Threat Shield
  accepts every scenario. Numbers-only because an FQDN, an IP address, a
  hostname or a DMI serial cannot be encoded in a float — a stronger guarantee
  than any field blocklist someone has to maintain. Caps bound shape, never
  vocabulary, and truncate rather than reject.
- **A coverage gate precedes the score.** `metrics_present == false`,
  `sample_coverage < 0.80`, `cpu_cores < 1` or `mem_total_bytes <= 0` yields
  `pressure = NULL`, not a clamped number: a node that was off for eighteen
  hours is not a low-pressure node, and a score from missing data is worse than
  no score. A missing individual input makes its penalty term **absent**, which
  is not the same as zero.

The contract clients build against is `docs/api/sizing-ingest.md`.

### Cohort pass: `baseline.Runner.Run`

Runs every `SIZING_PASS_INTERVAL` (default 1h — the inputs are whole days, so
faster cannot produce a different answer), started after the listeners, first
pass immediately, in `cmd/sizingd`, via `svc.RunPassLoop(ctx, "sizing cohort",
cohortPass, sizingPassInterval)`. Same call, with a different `svc.Pass` and
name, drives the consensus loop in `cmd/threatd` and insightsd's
housekeeping pass — see
`internal/platform/svc` in "Package layering". The two `cmd/*` copies of this
loop were byte-for-byte identical (confirmed by diff before extracting
`svc.RunPassLoop`), which is why they moved rather than staying "the same
shape, different code": there was no shape difference to preserve.

```
1. recompute pressure where pressure_version is stale (bounded batch)
2. recompute node verdicts over the trailing SIZING_WINDOW_DAYS
3. recompute cluster imbalance for multi-node clusters
4. build cohorts: per-node reduction, then across-node percentiles, applying
   and counting the censoring / coverage / hardware-change exclusions
5. upsert the baselines that clear the floor
6. DELETE the cohorts that no longer clear it
7. RollupSizingMonthly          housekeeping: logged, never fatal
8. PruneSizingDaily             only if 7 succeeded
```

Two orderings must not move. **1 before 4**, or a `pressure_version` bump
publishes a baseline mixing two score definitions. **7 before 8**, or the day
being dropped loses its history permanently. Steps 2, 3 and 4
all read one `SizingWindow` query, because a second query would be a second
chance for them to disagree.

The correctness of the pass is in three places:

- **Censoring.** An undersized node's memory demand is capped by the memory it
  has: a node needing 12 GiB but holding 8 reports ~7.6 GiB. Feeding that into
  an estimator of "how much RAM does a mail node need" biases the answer *down*,
  which then declares more nodes adequately sized — the exact inverse of the
  feature's purpose. That is systematic bias, not noise, so censored nodes are
  excluded from the percentiles and **published as `censored_nodes`**. Nodes are
  not excluded for being unhealthy in general, and disk-bound nodes stay in:
  "what a healthy node uses", derived by deleting the unhealthy ones, is
  survivorship bias with extra steps.
- **Two-stage aggregation.** Each node is reduced to the p90 across its daily
  `ram_used_bytes_p95` (p90, not the median: a 28-day window holds eight weekend
  days on which a business workload is idle) and only then do percentiles run
  across nodes. Without it, always-online nodes and one MSP's forty identical
  clusters dominate every published number.
- **The floor counts distinct `system_id`**, the same rule and the same reason as
  Threat Shield's promotion, and a cohort that falls below it is **deleted**
  rather than left stale — mirroring `ExpireBlocklist`.

`pressure`'s versioning deliberately diverges from `fingerprint.Version`. A
fingerprint is an identity and is never backfilled, because the point of a bump
is that the change is visible. `pressure` is a derived analytic over inputs that
are all stored as first-class columns, so leaving 100 days of mixed-definition
scores would make every trailing verdict wrong and every cohort statistic
incomparable — hence step 1.

### Operator UI

Three separate dashboards now, one per binary — `internal/ui/logs`,
`internal/ui/threat`, `internal/ui/sizing` — each a second, independent HTTP
server on its own listener (`UI_LISTEN_ADDR`, off by default) built on the
shared `internal/ui/chrome`. Each depends only on `model` and its own
`store/*` package (through a local `Reader` interface, plus a local `Writer`
for threatd's write routes); `ui/logs` adds a local `Runtime` interface
(`Depth`/`Cap`, satisfied by `*queue.Queue`) for queue state, `ui/threat` adds
a local `Feed` interface (satisfied by `*blocklist.Snapshot`), whose one method
returns `blocklist.View` — the same type the feed handler itself reads, so
both callers share one torn-read-free view of the snapshot's state — and
`ui/sizing` imports `internal/sizing` for the score's threshold table and its
constants. None imports `api/*`, `analyzer` or `baseline`, and `ui/threat`'s
only reason to import `blocklist` at all is that one type.

In front of all three sits Traefik, serving them at `/logs`, `/blocklist` and
`/sizing` and BasicAuth-protecting every request with `ADMIN_API_KEY` as the
htpasswd password. That layer is **additive, not a replacement**: each app's
own `GET` remains unauthenticated at the app layer (so a direct connection —
bypassing Traefik — still reaches it, which is why the pod publishes no port
for these listeners in the deployed shape), and threatd's and insightsd's
write routes still authenticate against `ADMIN_API_KEY` and refuse cross-site
requests inside the app, because Traefik BasicAuth is still Basic auth and a browser replays it on
a forged cross-site POST exactly as it would replay credentials cached against
the app directly. `docs/admin-guide.md` lists every route and the exposure
rules, and explains what a finding, template and cohort baseline are.

### Metrics

Each of the four binaries mounts `GET /metrics` on its existing API mux, next
to `/healthz` (`internal/api/logs`, `internal/api/threat`,
`internal/api/sizing`, `cmd/authd`'s own mux) -- never a fifth listener, the
same "one process, one set of listeners" shape `/healthz` already has.
`internal/platform/metrics.NewRegistry(service)` builds one unshared
`Registry` per process in `main()`, carrying the standard Go runtime/process
collectors; every counter, histogram and gauge that package's other
constructors return is registered into that same registry, and
`metrics.Handler(reg)` is what gets mounted. No binary ever registers into
`prometheus.DefaultRegisterer` -- an imported dependency that registers there
on init would otherwise leak into the scrape output with no way to trace it
back.

**Every metric this package defines is prefixed with the exporting
container's name** (`insightsd`, `threatd`, `sizingd`, `authd` -- the
`ContainerName=` of `deploy/quadlet/*.container`), so one Prometheus holding
all five targets never disambiguates two services' request counts by label
alone. `metrics.Registry` is what makes that structural rather than a
convention: it holds the raw `*prometheus.Registry` **and** a
`prometheus.WrapRegistererWithPrefix(service+"_", raw)` registerer, both
unexported, and every constructor in the package takes a `*Registry` and
registers through the prefixed half. The prefix is therefore applied once, at
the registry, rather than as a `Namespace:` on each of the metric
definitions -- a metric added later is prefixed automatically, whereas a
per-definition `Namespace` is something a future change can silently forget,
and one unprefixed family in an otherwise prefixed set is the kind of
inconsistency nobody notices until a dashboard query comes back empty. There
is correspondingly no way to register one of this package's metrics on the
unprefixed half by accident.

The standard collectors are the deliberate exception: `go_*`, `process_*` and
promhttp's own `promhttp_*` are registered on the **raw** registry and keep
their conventional names, because every off-the-shelf Go/Grafana dashboard
and every `go_*`-based alert rule queries those exact strings -- prefixing
them would buy internal consistency at the cost of breaking all of it. The
scrape is served from the raw registry, so one response carries both halves.
`TestStandardCollectorsAreNotPrefixed` pins both directions of that rule.
Traefik's own exporter already emits `traefik_*` and needs nothing from this
package.

`httpx.Logging` is the single instrumentation point for HTTP: every mux in
the codebase already wraps its handler in it, so `Logging`'s optional
`MetricsRecorder` parameter (`*metrics.HTTP` satisfies it) is fed
method/route/status/duration for every request that flows through any of
them, UI muxes included (which simply pass `nil` today, since only the four
API muxes carry a `/metrics` endpoint). The route label is
`httpx.RouteLabel(r)` -- the `net/http` `ServeMux` pattern that matched
(`Request.Pattern`, populated by every pattern-based match since the request
was dispatched through a registered pattern, `"unmatched"` for a 404) --
**never** `r.URL.Path`. This is the same cardinality discipline "Gate reasons
carry no computed values" describes for `gate_reasons`: a raw path is
unbounded (an attacker or a typo can mint any string), a registered pattern
is a small fixed set per binary. No metric anywhere carries a `system_id`
label, for the same customer-identifying reason threat and sizing data never
appear in a log line's fixed text.

Everywhere a live accessor already exists -- `queue.Queue.Depth/Cap/Workers`,
`ingestq.Queue[T].Depth/Cap/Workers` -- `metrics.RegisterQueueGauges` wires a
`GaugeFunc` reading it directly at scrape time, so there is no polling loop
and no second source of truth to drift from the queue's own state. The same
"read the existing accessor, add no bookkeeping" rule is why a DB-derived
gauge is never queried at scrape time: each pipeline has exactly one SQLite
writer, and a gauge that ran a query per scrape would compete with it on the
scraper's schedule. The ones that exist -- `insightsd_active_systems`,
`insightsd_findings{status}`, `threatd_active_systems`,
`threatd_regular_systems`, `threatd_blocklist_entries` -- are
`metrics.StoreGauges`: computed once on
the pipeline's own periodic pass and served from memory. `svc.Then(pass,
refresh)` runs the refresh after every pass whatever the pass returned (a
failed consensus pass must not also freeze the gauges) and fails the run if
either failed, so a broken refresh shows on `<svc>_pass_runs_total`. A
failed refresh leaves the last good reading up; before the first one every
family is absent, because "not counted yet" must not read as "none". The
same reason leaves `threatd_blocklist_entries{feed}` out until both feeds
are `Ready`: its `feed` label (`full`, `basic`) is a closed set, and a
closed-set family exports every value it does not read as 0. Their resolution is therefore the pass interval -- 5 minutes for
consensus, 10 for maintenance -- which is plenty for counts that move over
hours. "Active" means reported within `metrics.ActiveWindow` (24 h), one
value for both binaries; threatd measures it on `threat_events.observed_at`
rather than `threat_ingest_daily`, whose day key would make the count jump
at every UTC midnight.

`threatd_regular_systems` sits beside it because "active" is the wrong count
for a reporter that sends only when it has a ban. A quiet system is invisible
until something touches it, and one mass scan touches hundreds at once: on
production on 2026-11-03 a single address added 372 first-time systems in ten
minutes, and almost none of them reported again. The active count jumps for a
day on every such sweep. The regular count is the systems with a
`threat_ingest_daily` row on at least 2 of the last 7 UTC days, today
included. It reads `threat_ingest_daily`, not `threat_events`, because that
table records a report even when every decision in it was dropped, and it is
kept for `THREAT_INGEST_RETENTION` rather than the much shorter event
retention. That is why `THREAT_INGEST_RETENTION` has a 7-day floor: a shorter
value would undercount it silently. The day key does move this count at UTC
midnight, unlike the active count, but only by the systems whose second day
just fell out of the window. The scanners themselves are **not** filtered
from anything: their sightings are real evidence, and an address many systems
report at once is exactly what the consensus pass promotes. Only the gauge
asks for a second day.

**Every enumerable child is pre-created at 0.** A prometheus `CounterVec`
creates a child only on the first `WithLabelValues` call, and a family with
no children is absent from the scrape output entirely — no `HELP`, no `TYPE`,
no series. An alert like
`rate(insightsd_llm_calls_total{result="permanent"}[5m]) > 0` then evaluates against
*no data* rather than 0 on a freshly restarted process, so it never fires
until the first permanent error has already happened — exactly the moment it
was written for; dashboards show gaps instead of flat zero lines for the same
reason. So each constructor calls `WithLabelValues` for every label value it
can enumerate and discards the result, which registers the child at 0.
Where the vocabulary belongs to another package the constructor takes it as a
parameter (`metrics.NewBudget(reg, budget.SuppressedSystemCap)`,
`metrics.NewAuth(reg, auth.Upstream*)`, `metrics.NewPass(reg, maint.PassName)`,
`metrics.NewResults(reg, …, analyzer.WindowResults...)`, the same for
`analyzer.TemplateResults`, and
`model.ThreatCounterResults`)
rather than restating the strings, so there is never a second copy to drift.
Two deliberate exceptions: the `HTTP` families stay lazy, because `status`
and `method` are not closed sets and enumerating them would invent series
that can never occur; and `<svc>_pass_last_success_timestamp_seconds` stays absent
until a pass actually succeeds, because a pre-created 0 reads as "last
succeeded at the Unix epoch" and would fire
`time() - threatd_pass_last_success_timestamp_seconds > 3600` on every restart.
Absent is the honest representation of "has not succeeded yet".

Five optional, nil-safe hooks feed the rest: `analyzer.Analyzer.Metrics`
(LLM call outcome, budget rejections, and `Window` -- one call per fresh
window, `called`/`gated_out`/`budget`, for `insightsd_windows_total`, a
duplicate window not counted; and `Templates` -- the gate's `near_known` and
`returning` template counts, for `insightsd_gate_templates_total`), the threat
API's `Config.Events` (each `202`'s `model.ThreatCounters`, for
`threatd_events_total{result}`; a `503` is not counted because the reporter
re-sends it), both wired in their `cmd/*`,
`auth.ForwardAuth.Metrics` (cache hit/miss and upstream result, wired in
`cmd/authd`), `ingestq.Queue[T].Metrics.Full` (the saturated-queue
counter, wired in `cmd/threatd`), and `classdecide.Config.Metrics` (one
`Result` per class the decision pass handled, `applied`/`unsure`/`failed`/
`late`/`security`, or `error` for a pass an API outage ended, for
`insightsd_review_decisions_total{result}`; and `Cost`, for the unlabelled
`insightsd_review_decision_cost_micros_total`, kept apart from
`insightsd_llm_cost_micros_total` for the reason "Automatic decisions" gives
for keeping it out of the spend cap) -- each the same shape as the pattern
established elsewhere in this codebase for an optional side effect: a struct
of function fields, checked for nil before every call, so every existing
caller and test predates the field and needs no change. `svc.RunPassLoop`'s
optional `PassRecorder` parameter (`*metrics.Pass` satisfies it) is the
sixth: it is what gives `blocklist consensus`, `sizing cohort` and `log
maintenance` their run/duration/last-success metrics without each pass
package depending on `internal/platform/metrics` itself -- only the three
`main()`s that already import it do.

Traefik republishes each binary's `/metrics`, plus its own built-in
Prometheus exporter, at a public path under `/metrics/*`
(`deploy/traefik/dynamic.yaml.tmpl`), gated by source address alone: the
`metrics-allow` `ipAllowList` admits only the monitoring allowlist, the
comma-separated addresses and CIDRs in `METRICS_SCRAPER` (rendered from
`deploy.env` into `METRICS_SOURCE_RANGES` by `deploy/render.sh`), and answers
everyone else `403`. There is
no password, matching every other host `metrics.nethesis.it` scrapes; a
BasicAuth credential shipped first and was removed as the one exception. It
is Traefik's check rather than firewalld's because the pod's 443 is
published through netavark's DNAT, which firewalld never filters. It relies
on the depth-0 source criterion, the connection's `RemoteAddr`, being the
real client: rootful netavark DNATs inbound traffic without masquerading,
the same fact the per-IP `rate-limit` buckets depend on, and
`forwardedHeaders.trustedIPs` is empty so no `X-Forwarded-For` can stand in
for it. See `docs/admin-guide.md`'s "Metrics" section for the full endpoint
list and the metric catalogue. Because `/metrics/<name>` strips its whole
public path and needs the backend's fixed `/metrics` back afterwards --
`stripPrefix` alone cannot do this: stripping a request path's entire length
leaves `""`, which Traefik forces to `"/"`, never `"/metrics"` -- each
`strip-metrics-*` middleware is chained with one shared `add-metrics-prefix`
(`addPrefix: {prefix: /metrics}`) rather than the single `stripPrefix` each
pipeline router uses, whose public prefix (`/logs`, `/blocklist`,
`/blocklist/crowdsec`, `/sizing`) is always followed by more path, not the
whole thing. One pipeline router strips less than its match on purpose:
`blocklist-crowdsec-fence` matches `/blocklist/crowdsec` but strips only
`/blocklist`, so `threatd` sees `/crowdsec/...` and answers `404` (see
"Entitlements: a second route, one cache").

Traefik's file provider is pointed at the **directory** `/etc/traefik/dynamic`
rather than at `dynamic.yaml` itself, so a host that needs extra routers can
drop a second file in beside the rendered `dynamic.yaml` instead of editing
it: `deploy/render.sh` would overwrite the edit on the next render, and an
entry in `dynamic.yaml.tmpl` would ship those routers to every deployment.
The cost is that all files in the directory merge into one provider
namespace, so a second file must never redefine a name the first one uses:
that is a last-one-wins race decided by filename order, not an error.

## Data model and storage

SQLite via `bun` + `modernc.org/sqlite` (pure Go, no cgo), one file per
pipeline, one writer connection (`SetMaxOpenConns(1)`), WAL mode,
`busy_timeout=5000`, writes serialized by an in-process mutex — the spec's
"single writer" guarantee without a goroutine to leak.

insightsd and sizingd read on that same connection. threatd does not: its
store opens a second pool on the same file (`sqlitex.OpenWithReaders`, two
connections) and every lock-free read goes through it (`DB.R()`). With one
connection a read is in the writer's way — on production the `/stats` scan
held it for 98 s, and ingest writes queued behind it passed
`THREAT_QUEUE_TIMEOUT` and were lost. In WAL mode a reader on its own
connection does not block the writer at all.

- **`query_only`, not `mode=ro`.** A read-only connection cannot run WAL
  recovery or create the `-shm` file; `query_only` keeps an ordinary
  connection and has SQLite refuse every statement that would change the
  database, so a write sent to the read pool by mistake fails instead of
  bypassing the write mutex. The pool sets no `journal_mode`: WAL is stored
  in the file, and the writer connects first.
- **Two connections**, for a host with two vCPUs and more retained events
  than page cache: one heavy operator page and the consensus pass can read
  side by side. A third read waits in `database/sql` for a free read
  connection, never in front of ingest.
- **What stays on the writer**: every write, anything in a transaction, and
  any read that must be atomic with a write — `UpsertAllowlistRequest`
  counts a system's pending requests under the write lock, and that count
  read elsewhere could be raced past.
- **Reading back a write is safe**: each read is a new WAL read transaction
  and sees every commit that finished before it began. The consensus pass
  (expire, upsert, unlist, list) starts each read after the previous write
  returned, and the operator UI's write routes redirect, so the page that
  follows is a new request.
- **A long read still costs something**: while one is open the WAL cannot be
  checkpointed past the point it started at, so the `-wal` file grows until
  the read ends. That is disk, not a stalled write.

`TestSlowReadDoesNotStallIngest` and `TestReadsNeverBorrowTheWriter`
(`internal/store/threat`) fail if a read goes back to the writer.

| Table | Purpose |
|---|---|
| `systems` | One row per system seen; first/last-seen timestamps, collector version. |
| `system_templates` | Every masked log-line template ever seen for a system — the gate's "is this new" memory. Keyed `(system_id, module_id, template_key)`, where `template_key` is `model.CanonicalTemplate` of the raw text and `module_id` is the module **family** (`model.ModuleFamily`) rather than the instance, so 82 `nethvoice*` instances emitting one cron line are one row. `template` keeps the raw text of the last variant seen, which is what the UI shows. `last_seen` never moves backwards (a late retry of an older window must not make a template look silent to the gate). Pruned past `TEMPLATE_RETENTION` by `maint.Runner`; see "Maintenance pass" for what that default still buys. |
| `system_nodes` | The reporting cluster's node roster: `(system_id, node_id)` plus the `fqdn` that node reports for itself, and first/last-seen. A `system_id` is an NS8 *cluster*, so this is the dimension that lets a finding name a machine. It is the **only** table in this pipeline holding a customer-identifying string — see "Node attribution" below and "Data protection". Names live here and nowhere else: `findings` stores node ids and joins this table at read time. Pruned on the `TEMPLATE_RETENTION` cutoff by `maint.Runner`, which it shares rather than having a knob of its own. |
| `analyses` | One row per `(system_id, window_start)` — the cost/decision ledger: gated or not, `gate_reasons`, tokens (including `cached_tokens`), cost, duration, error, and `suppressed_by` when a budget limit refused the window (`system_call_cap`, no reasons). Unique on that key for idempotency; `completed` distinguishes a claimable retry from a finished window. Pruned past `ANALYSIS_RETENTION` by `maint.Runner`; there is no rollup table, so this permanently truncates `/cost`'s and `/gate`'s history beyond that window — see "Maintenance pass". |
| `findings` | One row per `(system_id, fingerprint)` — unique so a repeat detection bumps the same row instead of inserting a duplicate. `class_key` names its class (`fingerprint.Class`) and never changes, since it is the fingerprint minus the system: the join every review decision goes through, never part of the read API. `nodes` holds the cluster node ids the cited templates were seen on, **replaced** on every occurrence (a model re-report or a `RefreshFindings` match) rather than accumulated, and resolved to names against `system_nodes` at read time. Non-open (`status != model.StatusOpen`) rows are pruned past `FINDING_RETENTION` by `maint.Runner`; an open finding is never a candidate regardless of age. |
| `finding_classes` | Fleet-wide, one row per class key: `visibility` (`pending`/`customer`/`operator`/`dismissed`; every class starts `pending`), the `security` tag (seeded from the edge's category on first sight, never reset by a recurrence), `severity_override`, `doc_ref`, `first_prompt_version`, first/last seen. Holds the current effect of every decision, an operator's or an automatic one. Pruned past `FINDING_RETENTION` only when undecided and no retained finding names it. |
| `class_decisions` | Append-only audit trail of every action on a class: actor, action, detail, the class's `first_prompt_version`, time. The actor is the operator's Basic username, or `decisions-api` / `security-rule` for an automatic decision (`logsstore.IsAutomaticActor`, the one list). Exists because the `UPDATE` on `finding_classes` destroys the value that would say who changed it. Never pruned. |
| `class_decision_asks` | Append-only: one row per Decisions API call about a class — `rules_version`, `model`, `result` (`applied`/`unsure`/`failed`/`late`), the `choice` and `confidence` when the API answered, tokens (input, cached, output) and `cost_micros`. Several rows per class across rules versions and models. It is what "already asked under this rules version and model" reads, the blind record for measuring the API, and the review half of `/cost`. Never read by anything that feeds the prompt. Pruned past `ANALYSIS_RETENTION`. |
| `class_texts` | Fleet-wide, one row per class key: the class's one customer-facing wording. `title`/`summary`/`suggested_action` are the **seed** — the first finding stored in the class, written with `ON CONFLICT DO NOTHING` and never changed; `title_override`/`summary_override`/`suggested_action_override` are the operator's, `NULL` for none. Its own table rather than columns on `finding_classes` because `CREATE TABLE IF NOT EXISTS` is the only schema mechanism, so a new column would never reach an existing database. Read by `ListFindings`, `ListAllFindings` and the review queue, never by `OpenFindings`. Orphan rows are deleted by `PruneClasses`. |
| `class_groups` | One row per grouped class: `anchor_key` (the group's first class; the anchor's own row points at itself with similarity 1), the cosine it joined at, the `threshold` in force then, the `model` the sidecar reported, and the `vector` as a JSON array in `TEXT`. Written only by the grouping pass; never read by anything that feeds the prompt. Orphan rows are deleted by `PruneClasses`. |
| `threat_events` | One sanitized CrowdSec sighting. Unique on `(system_id, attacker_ip, scenario, observed_at)`, which is what makes redelivery safe, and that is its only identity: there is no `id` column (a ULID primary key nobody read cost ~20% of the live size and one more index write per event), so the batched prune deletes by `rowid`. Pruned past `THREAT_EVENT_RETENTION`. |
| `threat_blocklist` | One row per published address, with `first_listed_at`, the refreshing `expires_at`, and the `listing_reason` evidence snapshot. |
| `threat_allowlist` | Hand-maintained CIDRs that must never be promoted. Written only through `internal/ui/threat`'s write routes — there is no separate admin plane or admin API any more. |
| `threat_ingest_daily` | Per day and system ingest accounting — accepted, duplicates, and every drop reason. |
| `threat_feed_downloads_daily` | Per day, feed (`full`, `basic`), client (`nethsecurity`, `crowdsec`, `direct` — from `X-Forwarded-Prefix`, statistics only) and system: feed requests, full-body downloads and `304`s, plus the latest request's `last_seen_at` and the machine's public `last_ip`. The counters **accumulate** — each flush of `blocklist.Downloads` adds what was counted since the previous one — while `last_ip` follows the larger `last_seen_at`. Read on `/stats` (per day and feed) and `/downloads` (per machine). Pruned with `threat_ingest_daily` on `THREAT_INGEST_RETENTION`. |
| `sizing_node_daily` | One node-day of measurements plus the derived `pressure`, its four axis penalties, `pressure_reasons` and `pressure_version`. Keyed `(system_id, node_id, day)` — a `system_id` is a *cluster*, so one report writes N rows. Every measurement column is nullable and `NULL` means **not measured**, never zero. |
| `sizing_module_daily` | One module family per node-day: `instances`, plus a display-only `facts_ok` and `versions` JSON array. Nothing derived reads either. |
| `sizing_module_metric` | The open workload map, **normalised to rows** so the cohort pass groups it in SQL. The pass reads a value only through `sizing.IsPlatform`, which decides whether a family is ignorable when testing "solo" (samba's answer turns on its share count). A JSON blob would force ~1.4M rows through the single-writer connection and a JSON parse each, hourly. |
| `sizing_cluster_daily` | Cluster-wide counters belonging to no single node — the summed `user_domains` totals from `cluster/get-facts`. |
| `sizing_node` | The `(system_id, node_id)` dimension, and the fix for unstable node identity: `hw_changed_at` records when installed capacity last changed under a stable id, which is how the cohort pass excludes a node whose percentiles would straddle two physical machines. |
| `sizing_ingest_daily` | Per day and cluster ingest accounting. The one sizing table that **accumulates**. |
| `sizing_node_monthly` | Monthly rollup, `month TEXT 'YYYY-MM'`, kept indefinitely so history survives `SIZING_RETENTION`. |
| `sizing_node_verdict` | The multi-day verdict per node, plus its cluster's placement answer denormalised onto every node of that cluster so one query renders the page. |
| `sizing_cohort_baseline` | Published baselines per `(cohort_kind, cohort_key)` — absolute bytes and cores, with `censored_nodes` alongside. Two kinds only: `family_solo` (the quotable one — nodes running no other *chosen* workload, so the number includes the platform modules every cluster runs) and `family` (co-tenanted, context). |

`attacker_ip` is stored as a normalized `netip.Addr.String()`, so text equality
is address identity — that is what lets a portable `TEXT` column stand in for
Postgres `INET`.

The two day keys differ on purpose. `threat_ingest_daily` uses `day TEXT
'YYYY-MM-DD'`; every `sizing_*` daily table uses `day INTEGER`, a UTC day index
(`unix_millis / 86400000`). `threat_ingest_daily` is display accounting read
newest first, while the sizing tables are range-queried constantly (a 28-day verdict window, a
90-day UI, a prune below a cutoff) — an integer index does all three with the
arithmetic this codebase already performs, and removes the bug class where a
formatter with the wrong location writes two rows for one day. The monthly
rollup goes back the other way (`month TEXT`) because nothing does arithmetic on
months. The `sizing_*` tables also carry **no surrogate ULID**: the project bans
`AUTOINCREMENT`/`SERIAL` but does not mandate a surrogate, and
`threat_ingest_daily` already uses a bare composite primary key.

Two upsert idioms coexist in the sizing tables and the difference is
load-bearing: the measurement tables **recompute** (a day is an absolute fact,
so a reporter's second and third daily sends are byte-identical restatements)
and `sizing_ingest_daily` **accumulates** (its counters count requests). Each
table's DDL says which it is, because mixing them would be silent.

**SQLite is the only backend, and each pipeline owns one file.** A second
backend was a goal once and is not any more: there is no Postgres store and
none is planned, and the schema-migration tool built for it was discarded
unmerged. Two things settled it. One shared migration directory cannot serve
three independent databases — three `schema_migrations` tables would give one
version number three meanings — and `CREATE TABLE IF NOT EXISTS` in each
pipeline's `store.Init` already does the whole job for a schema that only ever
gains tables. The per-pipeline `Store` interfaces stay, but for a different
reason than portability: each consumer's narrow interface is what lets its
tests run with nothing running.

Four schema conventions survive from the portable era, and new code should
keep following them — the schema already satisfies them and rewriting working
DDL buys nothing:

- IDs generated in Go as ULID, never `AUTOINCREMENT`/`SERIAL`.
- Timestamps as `INTEGER` unix-millis, never a native date type.
- `ON CONFLICT … DO UPDATE`, never `INSERT OR REPLACE`.
- JSON as `TEXT` parsed in Go, never `jsonb` or SQLite `json1`.

Raw `samples` from the bundle are **never** persisted — the database and the
UI can only ever show masked templates. See "Data protection".

### The empty module is a real bucket

Host-level journal records — `sshd`, `systemd`, `runagent` — carry no module,
so their `module_id` is the empty string. That is an ordinary bucket
everywhere: gating, prompt selection and findings all treat `""`
as a module name and never skip or reject it. On a live cluster it is the
stream that dominates the security signal, because `sshd` is where failed
authentication appears.

Two consequences. `PIPELINE_EXCLUDE_MODULES` cannot reach a host record — an
empty `module_id` matches no module name — which is why the service axis
(`PIPELINE_EXCLUDE_SERVICES`, matching `model.ServiceTag` on the masked line)
exists as a second filter. And the host bucket is the reason the security gate
condition has to be novelty-scoped: continuous failed-authentication traffic
means a bucket that is never quiet.

### Node attribution: which machine, and what it is called

A `system_id` is an NS8 **cluster**, not a machine. One collector runs per
cluster — the `ns8-insights` module, which refuses a second enabled instance —
on any node, and reads the cluster's default Loki instance, a stream that
already aggregates every node. Loki labels every record with `node_id`, and the
collector used to discard it — `sum by (module_id, priority)` in the digest,
and `tail()` reading only `module_id` and `category` off each series. So a
finding could say *what* and *when* but not *where*, on a cluster where
"where" is the first thing an administrator needs.

`Template.Nodes` and `Bundle.Nodes` carry it. Reading `node_id` costs **no
extra query** — it is in the same per-series label map the other two labels
come from. Gating stays cluster-wide.

**The FQDN comes from the cluster's inventory, never from log text.** Both
sides still mask every hostname in a log line to `<HOST>` (the collector's
`_mask_hostname`, the server's `replaceHostnames` in `internal/model/canonical.go`,
kept in agreement on purpose). The name is a separate structured field read
from node_exporter's `ns8_node_info{fqdn=...}` metric, which `ns8-core`'s
`refresh-node-info` writes on every node. Both are **core** systemd units, and
node_exporter runs `--network=host` with no `--web.listen-address`, so it binds
`:9100` on every interface including WireGuard — reachable cluster-wide from
whichever node runs Loki, with no module installed, no configuration and no
credential. Prometheus was the obvious alternative and is the wrong one: it
binds `127.0.0.1:9091` inside the metrics module, so it is reachable only from
its own node, and its cluster-wide Traefik route exists only when an
administrator has set `prometheus_path` — and is then behind `forward_auth`.

Four rules hold this together, and none of them is visible from the handlers:

- **Nodes never reach the prompt.** `prompt.Select` carries them — that is how
  `ResolveEvidence` hands the analyzer a cited template's attribution — but
  `prompt.Render` never emits them. The golden files are the executable proof,
  and a model that cannot see a node cannot author one. This is the same
  discipline that keeps model-authored text out of the fingerprint.
- **Nodes are not part of a finding's identity.** `fingerprint.Compute` does
  not take them, and `fingerprint.Version` did not change. A node set moves
  between windows — a condition spreads, or clears on one machine and not
  another — and folding that into the hash would re-raise the same condition
  every time it moved. That is exactly the `v1` failure that hashing the whole
  cited set already caused once. Attribution is what a finding *shows*, never
  what it *is*.
- **Nodes are not a gate input, and novelty stays cluster-scoped.** Keying
  `system_templates` on the node would make every template on a newly added
  node novel at once and re-fire the gate for the whole machine.
- **A finding stores ids; names are joined at read time.** One machine has
  exactly one name in the database, so a rename shows up everywhere at once
  and there is no set of stale copies to migrate. A node with no roster entry
  still resolves, to a bare id — the id is the attribution, the name is a
  convenience on top of it.

Two degradation rules, both of the "cost the detail, never the run" kind the
rest of the collector follows: a roster lookup that fails leaves the previous
roster in place rather than publishing a cluster that appears to have lost its
nodes, and an incoming entry with an empty name never erases a name an earlier
window established (`COALESCE(NULLIF(...))` in `UpsertNodes`), or the UI would
flicker between a name and a number. The roster is recorded **before the
gate**, because it is a fact about the cluster rather than a product of the
analysis: a gated-out window still says what the machines are called.

`model.SanitizeFQDN` is what makes the field safe to store. The charset is the
entire control — a name is accepted only as `[a-z0-9.-]` with DNS label rules
and at least one letter, so a log line, a URL, a credential, a file path or a
masked template cannot be smuggled through it, which is a stronger guarantee
than any list of forbidden substrings somebody has to keep current. It is the
same argument `sizing.Sanitize` makes for accepting only numbers. A name that
fails is dropped while its node id is kept: failing toward less stored data.

### A tagged line need not be a host line

The service axis was built for the host bucket, but `ExcludeServices` reads the
`[service]` tag off **every** masked record and never looks at `module_id`.
That is deliberate, and `alert-proxy` — the second default exclusion — is the
case that needs it.

`alert-proxy` is the process that forwards an NS8 cluster's Alertmanager
notifications. It runs inside the `metrics` module, so its lines arrive both
tagged (`<3> [alert-proxy] ALERT CRITICAL swap:node:<NUM>`) and carrying the
module id of the metrics instance. Excluding it on the module axis is therefore
impossible without excluding the whole `metrics` family, which would also
silence Grafana, Prometheus and node-exporter — real logs about the monitoring
stack itself. Excluding it on the service axis costs exactly the lines it
wrote.

It is excluded because those lines are, by construction, duplicates of a
notification the administrator has already had. Every one of them is an alert a
Prometheus rule fired and Alertmanager delivered; re-deriving it from the log
text produces a second, slower, vaguer copy. Measured on the dev fleet before
the exclusion: 94 stored templates across 4 systems, and roughly 100 findings —
"Swap Memory Alert", "Critical Disk Space Alert", "TLS Certificate Expiry
Alert", "Backup Job Failure" — each the restatement of a rule that had already
alerted. The pipeline exists for the conditions monitoring has no rule for.

A corollary worth stating because it has already been written into a deployed
env file: `PIPELINE_EXCLUDE_MODULES=alert-proxy` excludes nothing. No module id
and no `ModuleFamily` is ever `alert-proxy`, and an entry matching nothing is
silent — the only visible symptom is that the findings keep arriving.

### Scenarios are not interpreted

`threat_events.scenario` holds the CrowdSec scenario name verbatim, and there
is no fixed category set behind it.

An earlier revision mapped scenarios onto four categories (`ssh_bruteforce`,
`http_exploit`, `port_scan`, `sip_probe`) and dropped anything unmapped, per
the design's D3. That was removed. CrowdSec's hub grows continuously, nodes run
third-party collections (`LePresidente/http-generic-401-bf` is a real example
from a live NS8 node) and operators write local rules, so a fixed allowlist
silently discards real evidence until somebody notices and ships a release —
and "silently discards evidence" is the failure this pipeline exists to avoid.

Consequences worth knowing:

- The scenario is free text from the edge. It is trimmed, stripped of control
  and format (Unicode `Cf`) characters and capped at `threat.MaxScenarioLen`
  before storage, because it
  reaches an HTML page and a log line. It is never judged on content.
- It is part of the `threat_events` unique key and of the consensus grouping,
  so two nodes reporting one address under different scenarios are still two
  distinct systems — promotion counts systems, never scenario agreement.
- `threat_blocklist.scenarios` and the daily totals therefore carry whatever
  the fleet actually reported, which is more useful than four buckets.

### Local origin only

`origin` must be `crowdsec` or `cscli` (a CrowdSec instance) or `banip` (a
NethSecurity firewall reporting what its banIP log service blocked) — in every
case a decision the reporting node made from what it observed itself.
Decisions carrying CrowdSec's CAPI, `lists` or console origin are dropped at
ingest. `threat.localOrigins` is the single definition.

The reason is that consensus is the whole product here. CrowdSec's central API
already distributes a community blocklist to every node that subscribes; if a
node re-reported what it received from there, three nodes "agreeing" on an
address could mean nothing more than three nodes having downloaded the same
list. That is manufactured agreement, and consensus over manufactured
agreement measures nothing. Threat Shield's value is that it is the fleet's
own observations, which CAPI does not have: an NS8-specific probe pattern, a
scenario from a local rule, an address hitting this fleet before it reaches
anyone's community list.

This is also why the blocklist is served back to nodes as a plain list rather
than pushed into CrowdSec's own consensus: it is an independent signal, and
merging the two would destroy the independence that makes it worth having.

### The two consensus rules are not symmetric

Both the blocklist and the allowlist queue count distinct systems, and the
resemblance is misleading. **No number of requests ever creates an allowlist
entry.**

| | blocklist promotion | allowlist request |
|---|---|---|
| What a report is | a node saying what it observed | a customer stating an opinion |
| What N of them creates | a published listing | a queue entry, ranked |
| Who acts on it | the consensus pass, automatically | an operator, explicitly |
| A wrong outcome | blocks a legitimate address loudly, and expires at `BLOCKLIST_TTL` | exempts an attacker silently, and never expires |

The asymmetry is the failure modes, not the evidence. A wrong blocklist entry
announces itself — somebody's traffic stops — and repairs itself when the TTL
lapses. A wrong allowlist entry produces no symptom at all: the address simply
never appears, and nothing anywhere reports that it was excluded. So the
blocklist can afford an automatic rule and the allowlist cannot, however
similar the counting looks. Never add a consensus threshold that promotes a
request.

### The allowlist write routes

Two surfaces write to `threat_allowlist`, and exactly one thing is true of
both: **no path promotes a customer request automatically.** A client's
`POST /v1/allowlist-requests` is a ranked queue entry, nothing more; only an
explicit approval creates an entry. `TestClientRequestsNeverAutoPromoteToTheAllowlist`
and `TestAllowlistRequestsNeverAutoPromote` are the executable form of that
rule.

Being a queue only a human empties is also why the request table is bounded
on both sides. One system may hold at most
`THREAT_MAX_ALLOWLIST_REQUESTS_PER_SYSTEM` distinct pending CIDRs, refused at
ingest with `429` — refused rather than truncated, unlike the threat-events
cap, because a request is a permanent row rather than expiring evidence; the
check runs inside the store's write lock, so concurrent asks from one
reporter cannot race past it, and a re-ask for a CIDR the system already
raised is always accepted since it adds no row. The consensus pass then
prunes anything unreviewed past `THREAT_ALLOWLIST_REQUEST_RETENTION`.
`PendingAllowlistRequests` reads the queue with two bounded queries — one
ranking and limiting the CIDRs in SQL, one fetching the reasons for just
those — because a client-fed table must never be read whole.

**The separate admin plane is gone.** `internal/admin`, `ADMIN_LISTEN_ADDR` and
the `X-Admin-Actor` header no longer exist. `internal/ui/threat`'s four write
routes (`writableRoutes` — add/update an entry, delete one, approve a request,
reject one) are now threatd's only writer, gated behind
`ADMIN_API_KEY` and HTTP Basic (`chrome.AuthenticateWrite`); the Basic username
becomes the actor recorded on every write, exactly as `X-Admin-Actor` used to
be. With `ADMIN_API_KEY` unset `s.canWrite()` is false and every one of those
routes answers `405` (`internal/ui/threat/ui.go`'s `route()`, which is also
the one place that admits `POST` and refuses every other non-`GET` method) —
not "reachable but unauthorized", and not a guessable credential either. In the deployed
shape Traefik additionally
BasicAuths the whole `/blocklist` subtree with the same key value as the
htpasswd password; that layer is additive, not a replacement — see "Operator
UI" above for why the app-level check has to stay regardless.

**A prefix wider than `/24` (v4) or `/48` (v6) is refused, and there is no
override.** `0.0.0.0/0` on the allowlist disables the whole feed, silently:
nothing anywhere reports that promotion had quietly stopped. The `force` flag
that used to override the floor is gone from `threat.ParseAllowlistEntry`,
from the operator UI form and from `POST /v1/allowlist-requests` — which now
applies the floor at request time too, since nothing downstream could ever
approve a wider prefix and queueing one only puts an undecidable row in front
of an admin. An exemption that broad is never what was meant; the rare time it
is, it costs a handful of narrower entries. The floor also guards *adding* an
exemption and nothing else, so the two routes that merely name one — deleting
an entry, recording a decision on a request — call
`threat.NormalizeAllowlistCIDR`, which canonicalises identically but skips the
floor, because a caller has to be able to name whatever is actually stored.

Canonicalisation is part of the same rule. `attacker_ip` is stored unmapped
and unzoned, so an entry stored as `::ffff:203.0.113.0/120` or with a `%eth0`
suffix would be an exemption that matches nothing — fail-open, the same
direction as a row that was quietly dropped. A v4-mapped prefix therefore
reduces to its v4 form, which also weighs it against the right floor:
`::ffff:0.0.0.0/96` *is* `0.0.0.0/0`, and measuring it against the v6 `/48`
used to let the widest possible exemption through the guardrail.

Three tables sit behind it, and `/audit` is the only reader of the third.
`threat_allowlist_requests` is keyed
`(cidr, system_id)` so one system counts once, mirroring the blocklist's
distinct-system rule; `threat_allowlist_reviews` records the latest human
verdict; `threat_allowlist_audit` is append-only and exists because `DELETE`
destroys the row that would otherwise hold the trail.

**An action and its audit row are one transaction.** The store exposes one
method per operator action — `AddAllowlistEntry`, `RemoveAllowlistEntry`,
`ApproveAllowlistRequest`, `RejectAllowlistRequest` — never one per table,
and each writes its change, its review row where there is one, its audit row
and the retirement of the asks together or not at all. When these were
separate calls the UI logged a failed audit insert and carried on, so an
exemption could be added or removed with no record of who did it — the one
question the table exists to answer. A failed action is now an error page and
leaves every table as it was.
`TestAnAllowlistActionWhoseAuditFailsChangesNothing` forces the audit insert
to fail and asserts exactly that.

**A handled request is deleted, not masked.** Approving or rejecting records
the verdict, appends the audit row and drops every ask for that CIDR, in the
same transaction. `PendingAllowlistRequests` therefore means exactly "a
request row exists" and does not consult `threat_allowlist_reviews` at all.

The reason is not tidiness. Masking the queue on a per-CIDR review row — the
earlier design — made a decision permanent in the wrong direction: an address
rejected once on thin evidence could never be raised again, however many
systems went on to ask for it, and nobody was told it was being swallowed.
Deleting the asks instead loses nothing, because the verdict is in
`threat_allowlist_reviews` and the append-only audit trail holds who decided
what with their note, while a later ask is reviewed on its own merits.
`TestAFreshAskAfterADecisionReturnsToTheQueue` is the executable form of that.
A consequence to keep in mind: re-approving an address that is already
allowlisted is an idempotent no-op, so a fresh ask for one is harmless noise in
the queue rather than a problem.

**The operator UI's GET-only invariant has changed.** It used to be "every
route answers GET, anything else is 405, enforced once, centrally" — the reason
an unauthenticated fleet-wide page was safe to run. It is now:

> Every route answers GET. A small, explicit, enumerated set of routes also
> answers POST — POST specifically, not "any method that is not GET" — and
> every one of those authenticates before doing anything. Every other method
> is `405`.

The enumeration (`writableRoutes`) lives next to the central check in
`route()`, so "which routes can write" is answerable by reading one function.
Writes are registered only when `ADMIN_API_KEY` is set.

**"POST specifically" is load-bearing, not tidiness.** A handler reached by
another method would still act: `net/http` runs a handler in full for `HEAD`
and merely discards the body it writes, `http.ServeMux` applies no method
filter of its own, and `Request.ParseForm` merges the query string into
`r.Form` whatever the method is — so a `HEAD` carrying every parameter in the
URL performs the whole write. It also evades the cross-site check below,
because a browser attaches `Origin` only to a request whose method is neither
`GET` nor `HEAD`, and the `Sec-Fetch-*` headers only for a potentially
trustworthy URL: a cross-site `no-cors` `HEAD` to a dashboard served over
plain HTTP on a routable address arrives with neither, which is the shape
`sameOriginWrite` has to allow for non-browser clients, while the browser
replays the operator's cached Basic credential. Narrowing the gate to `POST`
is what makes that allowance unreachable from a browser.

Write routes additionally refuse cross-site requests. This is not boilerplate
CSRF hygiene: the routes authenticate with HTTP Basic, and a browser replays a
cached Basic credential automatically on every later same-origin request,
including a form POST from an unrelated page the operator visits afterwards.
Without the check any site could add an attacker's address to the fleet
allowlist silently and permanently — the exact harm the no-automatic-promotion
rule exists to prevent. `sameOriginWrite` checks three headers in decreasing
order of what they guarantee: `Sec-Fetch-Site` must be `same-origin` or
`none`; `Origin`, when present, must match the host; `Referer`, when present
and the other two are absent, must match the host too — a hint rather than a
guarantee, since a page can suppress it, but a mismatching one is still worth
refusing on. A request carrying none of the three is allowed, which is a
non-browser client with no ambient credential to abuse; that allowance is safe
only in combination with the POST-only gate above, so neither rule may be
relaxed on its own.

## Data protection

Customer log lines and third-party IP addresses both leave the premises they
originated on, so what the server is allowed to keep is bounded in code, not
by policy.

**The masking happens at the edge, before anything ships.** The collector
scrubs and reduces each line to a template. The server never receives a raw
log line except as a `samples` entry attached to a template, and those exist
only in the bundle in flight — held in memory for one queue-and-analyse cycle
and never written to the database or anywhere else durable. What persists from
a bundle is template text, counts and findings.

**Every pure package that touches third-party or customer data is pure for
that reason.** `internal/threat` and `internal/sizing` hold no I/O and no
clock, so every drop rule is a table-driven test with no fixtures. A bug in
either is a data-protection incident rather than a wrong answer, which is why
they are separated from the code that stores what they return.

What each pipeline keeps:

| Pipeline | Persisted | Never persisted |
|---|---|---|
| logs | masked template text, counts, findings, and the cluster's node roster (`node_id` + `fqdn`) | raw `samples`, unmasked lines, any hostname appearing *inside* a line |
| Threat Shield | public attacker address, scenario name, ban duration | usernames, URIs, user agents, any other CrowdSec metadata field |
| fleet sizing | numeric measurements, module family names, instance counts | anything non-numeric in the workload map |

The logs row is the one that changed, and deliberately: the node `fqdn` is the
only customer-identifying string this pipeline stores. Hostname masking is
unchanged — a name appearing inside a log line is still collapsed to `<HOST>`
on both sides. What is stored is a separate structured field read from the
cluster's own inventory (node_exporter's `ns8_node_info`), validated by
`model.SanitizeFQDN` against a charset no log line, URL or credential can
satisfy, held in one table (`system_nodes`) rather than copied onto every
finding, and never shown to the LLM. It exists because a finding that cannot
name the machine it concerns is not actionable on a multi-node cluster. See
"Node attribution" for the four rules that keep it narrow.

Three rules do the work:

- **Non-public addresses are dropped at ingest, not at read.** Private,
  loopback, CGNAT, link-local, multicast, ULA, deprecated IPv6 site-local
  (`fec0::/10`), IMDS, benchmark, unspecified, IPv4-mapped, `0.0.0.0/8`,
  `192.0.0.0/24`, `240.0.0.0/4` (broadcast included), `192.88.99.0/24`, the
  IPv6 benchmark range (`2001:2::/48`), the discard-only prefix (`100::/64`),
  Teredo (`2001::/32`) and the four IPv4-embedding prefixes — 6to4
  (`2002::/16`), NAT64 (`64:ff9b::/96` and RFC 8215's `64:ff9b:1::/48`) and
  IPv4-compatible (`::/96`) — never reach the database, so no later query, no
  export and no bug in a read path can publish one. The embedding prefixes
  matter because they carry a v4 address verbatim in their low bits:
  `2002:c0a8:0101::1` and `::192.168.1.1` both *are* `192.168.1.1`, and
  `::169.254.169.254` is the IMDS address that `IsLinkLocalUnicast` says
  nothing about. They are rejected wholesale rather than unwrapped and
  re-tested, because a v6 address whose only meaning is the v4 inside it is
  useless to a feed consumer's firewall, and unwrapping would be a second
  route into the store for the addresses the rule exists to keep out.
  Documentation ranges are deliberately kept — they are valid public space
  for this purpose and a live fleet reports them, and `2001:db8::/32` sits
  outside Teredo's `2001::/32` so keeping it needs no exception.

  **No width rule substitutes for this list.** Every address above is a
  single address, and `scope: Ip` already refuses a CIDR at ingest, so
  capping how broad a reported or exempted prefix may be leaves all of them
  untouched. The classification is the entire control, which is why an
  omission from `nonPublicPrefixes` is a data-protection bug: `::/96` was
  missing until 2026-09-10, and one reporter could store RFC1918 and the IMDS
  address by wrapping them.

  **A zoned address is refused before any of that, and the order is the
  point.** `netip.Prefix.Contains` is false for an address carrying an IPv6
  zone, because a prefix has no zone to compare, and `Addr.IsUnspecified` is
  an equality test against the zone-less `::` — so every class caught through
  `nonPublicPrefixes` or `IsUnspecified`, which is exactly every prefix
  listed above, used to sail through on a `%eth0` suffix
  and reach the published feed, while `IsPrivate`, `IsLoopback`,
  `IsLinkLocalUnicast` and `IsMulticast` (all zone-agnostic) kept working. A
  zone names a local interface scope, so it cannot describe a remote
  attacker: refusing it costs nothing and no reporter has business sending
  one. `Allowlist.Contains` and `blocklist.promote` normalise the zone away
  as well — the second lock, on the side that reads addresses back out of the
  store, where a false negative means publishing an address someone
  explicitly exempted.
- **The threat metadata allowlist is a fixed, typed set of one field.**
  `threat.metadata` returns `duration_seconds` and nothing else. No
  free-text field but the scenario itself reaches the store: no usernames (a
  hash of `root` is trivially reversible and carries no analytic value), no
  URIs, no user agents.
- **"Number" is the whole privacy control on the sizing workload map.** The
  map is an open `string → number` vocabulary, and the value type is what
  protects it: an FQDN, an IP address, a hostname or a DMI serial cannot be
  encoded in a float. That is stronger than a field blocklist somebody has to
  maintain, and it is why the vocabulary can stay open. Caps bound shape,
  never vocabulary, and truncate rather than reject.

Free text that does survive — the scenario name, an allowlist reason —
goes through `threat.CleanText`, which strips control and format (`Cf`)
characters and caps the length, because it reaches an HTML page and a log line
— a bidi override would otherwise display a reason reversed to the admin
deciding on it.

**Secrets live in the environment and nowhere else.** `LLM_API_KEY`,
`AUTH_PEPPER` and `ADMIN_API_KEY` are never written to a database and never
logged. The request logger never reads the `Authorization` header — it records
only whether one was present. An authentication failure names the presented
`system_id` and never the secret. `LLM_API_KEY` appears in a log line only as
`llm_api_key_set=true`, and each operator UI status page builds its
configuration table from an explicit field list rather than iterating
`os.Environ()`, so a secret added to the process environment later cannot
appear on an unauthenticated page by accident.

**The auth cache holds credential HMACs, never credentials.** Entries are
keyed by `HMAC(AUTH_PEPPER, "system_id:secret")`, so the in-memory cache
cannot be turned back into a list of working credentials.

**What reaches the LLM provider** is the rendered prompt: masked templates,
counts, module names, and the summaries of currently-open findings. No raw
line, no address, no credential.

**What reaches the Decisions API** (only with `DECISIONS_API_KEY` set) is
the class being decided and up to 15 precedents, each as its module names,
the class's customer wording (title and summary) and at most 6 evidence lines
of its latest finding, each cut to 400 characters — the same masked
templates the LLM provider already saw — plus the review rules. No
`system_id`, no node name, no count.

## Finding identity: the fingerprint

`fingerprint.Compute(systemID, modules, evidence, category)` hashes
length-prefixed, sorted, deduplicated fields with sha256 and a version
prefix. A `strings.Join` is deliberately avoided — an unprefixed separator is
forgeable (`"ab"+"c"` could collide with `"a"+"bc"`).

The critical invariant: **no model-authored string ever reaches the
fingerprint**. The LLM cites templates by identifier only (`T1`, `T2`, …,
assigned by `prompt.TemplateID` in the exact order `prompt.Select`
renders them); `prompt.ResolveEvidence` maps those IDs back to the server's
own template records, and the server derives the evidence text, module set
and category from that — never from the model's prose. This is what makes
the same recurring problem collapse onto the same finding even when the model
words its restatement differently each time.

Refusing model-authored *text* is not enough on its own, because the model
still chooses *which* templates to cite. `v1` hashed the whole cited set, so
the same SSH brute-force condition cited as `(BG/…) (DE/…) (NL/…)` in one
window and `(CA/…) (HK/…)` in the next produced two different fingerprints and
two findings, each stuck at `occurrence_count=1`.

`fingerprint.EvidenceKey` therefore hashes a single derived key, in two
steps (`v4` widened the collapse in step 1, see below; `v5` removed a layer
between the two, see after the list):

1. `fingerprint.Normalize` collapses the fields the collector's masking leaves
   literal. It is `model.CanonicalTemplate`, the same collapse the gate's
   novelty check and the `system_templates` key use, and the module set hashed
   alongside it is folded to families by `model.ModuleFamily` for the same
   reason — one definition, because
   if novelty and identity disagreed about whether two lines are the same
   condition, a window could pay for a template the store already knew and the
   finding would land on a fresh fingerprint each time. Fixing the masking
   belongs in the collector; this exists so a leak there cannot silently split
   identity here. The stored evidence text shown to the operator is never
   rewritten — only the identity path.

   `v4` made the collapse depend on the line's module:
   `model.CanonicalTemplate(moduleID, template)` rewrites the emitting
   module's **own** instance id to its family wherever the message spells it
   out (`should not be used by nethvoice43` → `… by nethvoice`). NS8 writes
   the instance into the text of many of its lines, and under `v3` one such
   warning was one finding and one review class per instance number — 78
   classes for a single nethvoice line on the dev fleet on 2026-10-09, each
   needing its own decision. It is keyed on the module rather than on the
   word's shape because a generic "letters then digits" rule folds `php7`
   into `php8` and `rfc4733` into `rfc2833`, and such words outnumbered
   instance ids on the same data. The cost: **another** module's instance
   named in a line (the host bucket's `Module instance "nethvoice12" update
   failed`) still splits per instance, because recognising every module name
   would need a list of NS8 applications that goes stale with each new one.
   Because the collapse needs the module, the prompt's ALREADY KNOWN lookup
   tries each of the finding's modules against a stored evidence line, which
   does not record which one it came from.

   The collapse also rewrites a **SIP Call-ID** the collector left partly
   literal. Some user agents mint a Call-ID as `<hex>-<random letters>` and
   the edge masks only the hex, so a `nethvoice-proxy` auth failure arrived
   as `[SECURITY-AUTHFAIL] <HEX>-dseadsfjqujt INVITE-<NUM> … callid=<HEX>-dseadsfjqujt`
   — a new template on every call. Being a security line, it is never matched
   as near-known, and the tail is letters only, so it would read as a plain
   word anyway: each one fired `security_new` and could land on a fresh
   class.

   `v6` rewrites **every** Call-ID, the collector's own placeholders
   included, by position: the value of a `callid=` field
   (`(?i)\bcall-?id=`), and the token Kamailio's script logs before
   `<METHOD>-<CSeq>` (`$ci $rm-$cs`, for the SIP request methods only), whose
   CSeq becomes `<NUM>` because the collector masks a large one as `<HEX>`.
   `v4`–`v5` rewrote only a value still holding literal text, to keep
   correctly masked lines on their key — and that key was the problem: each
   user agent mints Call-IDs in its own shape, the collector masks each shape
   to a different placeholder (`<ID>@<IP>`, `<HEX>-<HEX>@<IP>`, `<UUID>`,
   `<NUM>`, `<redacted-blob>`), so one SIP auth failure arrived as up to
   seven templates and the same condition on four systems landed on four
   classes. `v7` adds a third position, rtpengine's `[<call-id> port <N>]`
   prefix (`\[[^\s\[\]]+ port (?:<NUM>|<PORT>|\d+)\]` →
   `[<ID> port <NUM>]`): its SRTP and SRTCP errors arrived as
   `[<HEX>-<HEX>@<IP> port <NUM>]`, `[<ID>@<IP> port <NUM>]` and
   `[<UUID> port <NUM>]`, one template per user agent, and one condition
   landed on three classes on three systems. Every rule is keyed on
   position, never on a value's shape: a "word after `<HEX>-`" rule would
   also take stable suffixes such as `<HEX>-infra`, the method list is what
   makes the second position a Call-ID, and the single token directly
   before ` port <N>]` inside one bracket the third. A Call-ID in any other
   position is not caught; the collector's masking is the place for it.
2. The key is the canonical primary template: among the distinct normalized
   lines in `model.LessTemplate` order (`fingerprint.EvidenceCandidates`),
   the first that is **already the primary of a stored class**, else the
   first of them (`fingerprint.EvidenceKey`). See "Joining a class the
   finding cites" below.

**Never key on the `(module_id, priority)` bucket.** `v2`–`v4` did, when the
cited templates were several distinct ones sharing a bucket, on the theory
that text variance within a bucket the model cited as one condition was
noise. It was not: every multi-line finding of a module landed in one class.
On the dev fleet the class `bucket:nethvoice-proxy/3` held six unrelated
problems — media relay unavailable, SRTP negotiation, malformed SIP, a
missing From header, debug logging, Redis, SIP auth failures — so one review
decision covered all of them, the same finding's title changed with every
re-report, and once a class carried one customer wording every customer of
that class read "NethVoice proxy Redis connectivity failure". `v5` dropped
the layer. What it bought — stability when the model cites another subset of
a continuing problem's lines — is now kept by `RefreshFindings` (see
"Findings live as long as their lines"): a continuing problem stays open and
listed as ALREADY KNOWN, so the model is not asked to cite it again. A first
report that cites `{B, C}` where an earlier one cited `{A, B}` still lands on
another class — the class is keyed on `A`, which `{B, C}` does not cite;
that is the accepted cost, and far rarer than the merge was.

**Joining a class the finding cites.** `RefreshFindings` is per system, so
it does nothing for the same wobble across systems: the model on one system
cites `{X}`, on another `{W, X}` with `W` sorting first, and one condition
used to land on two classes. On the dev fleet, Kamailio connection failures
cited `tcpconn_main_timeout()` on some systems and also
`handle_tcpconn_ev()`, which sorts first, on others; a SIP auth failure was
cited as the `REGISTER` line alone on one system and `INVITE`+`REGISTER` on
the rest. So the analyzer computes `fingerprint.Class` for each candidate
from `EvidenceCandidates`, asks the store which exist
(`ExistingClasses`, one `SELECT … WHERE class_key IN (…)`, skipped for a
single candidate), and keys the finding on the first that does — else on the
first candidate, which is `EvidenceKey`. The fingerprint and the class are
computed over that one chosen key, so they cannot disagree. `fingerprint`
stays pure: it lists the candidates, the analyzer makes the choice.

This makes identity **depend on what was stored first**: the same citation
keys on `X` when `X`'s class exists and on `W` when it does not. That is
accepted because it only ever joins a class whose primary line the finding
itself cites, under the same module set and category (both are hashed into
the class key), and it never invents a line. A system's own finding is
rarely re-keyed: `RefreshFindings` keeps it open and listed as ALREADY
KNOWN while its lines keep arriving, so the model is not asked to cite it
again, and its own class is itself a candidate whenever its line is cited.
Any visibility attracts, **dismissed included**: a new finding citing a
dismissed class's primary line joins that class and is hidden with it.
This narrows the wobble without removing it: once both `W`'s and `X`'s
classes exist (a system that cited `W` alone, say), `{W, X}` joins `W` and
`{X}` joins `X`.

`model.LessTemplate` is the single definition of template order, used by both
`prompt.Select` (to number the identifiers the model cites) and
`EvidenceKey` (to pick the primary). If those two ever disagreed, a finding's
identity would stop matching the evidence the operator is shown for it.

Changing the fingerprint formula changes every existing finding's identity
fleet-wide — that must be a deliberate versioned migration (bump the
`fingerprint.Version` prefix), never a silent behavior change.

**The class is the fingerprint minus the system.**
`fingerprint.Class(modules, evidence, category)` hashes the same fields the
same way, with the same `Version`, but no `system_id`, and returns
`Version + ":" + hex`. The analyzer chooses the evidence key once per
finding (see "Joining a class the finding cites") and passes it to both, so
the two cannot drift. Module ids are already
families on that path, so "database connection timeout" on thirty NethVoice
clusters is thirty findings and **one** class. A class inherits every
property above: derived from cited templates only, never from model text,
and renamed visibly by a `Version` bump. A finding's class never changes. It
is what an operator reviews; see "Review: per finding class".

## Cost control: the gate

`gate.Evaluate` is the only thing standing between this design and the ~$16k/
month it would cost to send every window to an LLM (`gpt-4o-mini` pricing).
It fires (returns `Call: true`) if either:

- at least `GATE_MIN_NEW_TEMPLATES` (default 3) templates are new for this
  system. Novelty is counted over `model.CanonicalKey`, so the many spellings
  the collector's masking leaks produce for one line count once, and a quorum
  is required because a real new condition arrives as a cluster of lines, not
  as one Postgres checkpoint line with a different percentage;
- a **new** security-category template appears (`security_new`). The category
  is assigned by the edge, never computed server-side. Mere presence does not
  fire: `sshd` auth failures arrive continuously on any internet-facing node,
  so the earlier unconditional form made the gate a no-op — 352 LLM calls out
  of 352 windows on a live node — and made the spend-cap degrade path
  (`SystemState.SecurityOnly`) cost exactly as much as not degrading.

"New" is refined twice, both in `gate.Evaluate` and both pure:

- **Near-known is known** (`GATE_SIMILARITY`, default 0.9). An unknown
  template counts as known when a known one of the same module family has the
  same number of tokens and agrees on at least that share of them, position
  by position, **and every token that differs looks like an identifier**
  (digits, or a lower-to-upper change inside it) rather than a word. The
  masking leaves SIP call-ids, SRS hashes, session ids and attacker-chosen
  usernames literal, and each made a known line look new every window: over
  seven days of the dev fleet this skipped 28% of spend, more than twice what
  per-module canonicalization rules recovered (12%), and it needs no rule per
  leak. The word rule is what keeps it safe: of 15,843 new templates that
  matched a known one at 0.9, 567 differed in a plain word, a few of them
  meaningfully (`Failed to reconnect` / `Failed to ping`, `ham` / `spam`);
  those stay novel. Security-classified templates and anything at priority
  critical or above (0-2) are never matched, and the fixed mismatch budget
  means a line shorter than ten tokens is matched exactly or not at all. It
  decides novelty only: a near-known template is still recorded under its own
  canonical key, and fingerprint identity is untouched.
- **Back after silence is new** (`GATE_SILENCE`, default 8 days). A known
  template whose `last_seen` is older than that before the window starts
  counts as novel again, so a failure whose lines the system already knows —
  a backup that failed in March and again in May — is paid for when it
  returns. Just over a week, so a weekly job's lines are not "new" every
  week. A silent template is also left out of the similarity index, so a
  variant of it cannot slip past both rules.

**There is no volume condition, and it must not come back in this form.** A
`deviation` reason used to fire when a `(module, priority)` bucket's count
exceeded `GATE_TOLERANCE` times an expected rate — the edge's `expected`, else
a per-bucket EWMA in `module_baselines` — with `security_surge` and
`truncated_deviating` built on top. With `EWMA_ALPHA=0.3` over 15-minute
windows the average remembered about an hour, so a quiet night made every
morning a surge and nightly jobs a surge every night: it fired in 42% of the
dev fleet's windows, the same buckets on 14 days out of 14. Volume-only calls
were 11% of paid calls and raised 8% of new findings, most of them noise the
silence rule or Threat Shield already covers. It was removed with its table,
its five settings and the trigger memory that existed mostly to suppress it
(every one of the trigger memory's 1,208 reused windows on the dev host was a
volume-only window). A future volume signal needs a baseline keyed on time of
day, not a running average.

A **new security-category template always fires on its own**, before and
independent of the novelty quorum: one is the entire signal that condition
exists for. A returning security template counts as new, so it fires too.

**A bundle is sent to the LLM if and only if `gate.Evaluate` returns
`Call: true`** — i.e. at least one condition above holds. Otherwise the
window is *gated out*: `analyzer.Process` step 6 records it and returns
without ever calling `llm.Client.Complete`.

Every window — gated out or sent to the LLM — gets exactly one row in the
`analyses` table (`store.Analysis`), with `gated` (bool) and `gate_reasons`
(the sorted reason list) always populated, and `llm_called`/`input_tokens`/
`output_tokens`/`cost_micros` populated only when the LLM was actually
called. This row is where a gated analysis "lives" — there is no separate
gated-vs-analyzed table, only this one flag. So both "why did this cost
money" and "why was this potentially missed" are answerable from stored data
alone — see the `/gate` and `/analyses` routes in the operator UI.

A third state exists alongside "gated out" and "called": a window the budget
refused. It is stored with `gated = 1`, `suppressed_by` naming the limit, and
**no** gate reasons — see "Cost control: the ceiling" below.

Two consequences for anything that reads `gate_reasons` back:

- **`llm_called` is derivable from the reason set, and `cost_micros` is not
  derivable from `llm_called`.** `Call == len(Reasons) > 0` is a
  `gate.Evaluate` invariant, so a non-empty reason set always means a call —
  never present windows and calls as independent columns. A budget-refused
  window carries no reasons and says so in `suppressed_by`
  (`store.GateRow.Suppressed`; `/gate` shows it as its own column). `llm_called` counts *attempts*: the
  transient-error, permanent-error and response-parse paths all set it with
  `cost_micros = 0`, so "called and paid" needs a separate count
  (`store.GateRow.PaidCalls`).
- **Any rollup over `gate_reasons` must be time-bounded.** Reasons are stored as
  the formula that produced them spelled them, and a rule change is a deliberate
  visible break with no backfill (the same principle as `fingerprint.Version`).
  `store.GateRollup(ctx, since)` takes an explicit bound and `/gate` defaults to
  7 days; unbounded, the page groups two gates at once and is dominated by
  whichever era has more rows.

### What the prompt carries

The gate decides *whether* to pay; `prompt.Select` decides *how much*.

A bundle from a real multi-module node carries 160-190 templates and rendered a
32 KB prompt, of which roughly 70% was template text — almost none of it the
reason the call happened. `Select` therefore shows: every novel template, every
security-classified one, and then the top `PROMPT_MAX_AMBIENT` (default 20) of
the remainder by count as context. The default was 60: at ~175 characters a
line, that context was up to ~3,500 of the ~8,200 input tokens of an average
dev-fleet call, and none of it is evidence.

Before selecting, it **collapses**: templates sharing a canonical key within
one `(module family, priority)` become one line carrying the summed count, the
number of variants folded, and the text of the busiest variant. Showing a model
65 spellings of one Prometheus message invites 65 findings, and showing it the
same line once per module instance invites 82.

`prompt.TemplateID` numbers whatever `Select` returns, so `Render` and
`ResolveEvidence` must be given the **same** `Selection` — otherwise the
identifiers the model cites resolve to different templates than the ones it was
shown. `analyzer.Process` builds it once, from `gate.Decision.Novel`, and
passes that one value to both.

**One module per finding, unless one causes the other.** The server never
takes identity from the model's text, but it does take the model's grouping:
a finding's modules and its evidence key — and therefore its class — come from
the templates it cites together. A finding that mixes modules makes a class
that mixes conclusions. On the dev fleet one finding titled "NethVoice Problem
with Self-Signed Certificate" cited one `nethvoice` certificate warning and
five `nethvoice-proxy` kamailio TCP errors, which the same window had already
reported on their own; the class it produced could only be delivered or kept
internal as a whole. Since `prompt.Version` `v4` the system prompt asks for
one module per finding, except when one module's lines are the direct cause of
another's failure, and then for the summary to say which causes which. It is
an instruction, not a check: the server does not split a mixed finding, because
both halves would carry one title and summary that fits only one of them, and a
genuine cross-module cause would be cut in two. `/review/stats` per
`first_prompt_version` is where to see whether it holds.

## Cost control: the ceiling

The gate is a per-window judgement and cannot answer the fleet-level question:
what is the most this can cost if the judgement is wrong, or if a collector
upgrade changes the masking rules and every node's templates go novel in the
same window (spec §9.3). `internal/budget` answers it with three limits, each
counted off the `analyses` ledger for the current UTC day — never an
in-process counter, which a crash loop would reset:

| Limit | Effect on breach |
|---|---|
| `LLM_MAX_CONCURRENCY` (default 4) | calls wait for a slot; the bounded queue absorbs the rest and ingest answers 503 when it fills |
| `LLM_MAX_CALLS_PER_SYSTEM_PER_DAY` (default 100) | the window is recorded `gated = 1`, `suppressed_by = "system_call_cap"`, no reasons, no cost |
| `LLM_DAILY_SPEND_CAP_USD` (default 0 = off) | `gate.SystemState.SecurityOnly` is set: novel security templates still fire, everything else declines |

The per-system cap makes the worst case arithmetic rather than emergent: one
system cannot cost more than its cap however the gate votes. **At the default
of 100 it no longer binds normal operation** — a node ships one bundle per
15-minute window, so 96 windows is all a UTC day holds. What it still bounds
is a window attempted repeatedly: `llm_called` counts *attempts*, and a
transient provider error deliberately leaves the window claimable, so a
retry loop is the way one system can exceed one call per window. Lower it if
a per-system daily ceiling below the window count is wanted; `LLM_DAILY_SPEND_CAP_USD`
is what bounds a day's spend.

The spend cap deliberately degrades rather than stops: a cap that blinded the
fleet to a break-in would be worse than the invoice it prevents.

**The automatic review decisions' spend is outside all three limits.** Its
calls are not analyses, are recorded in `class_decision_asks` rather than
`analyses`, and `internal/budget` never reads that table: counted toward
`LLM_DAILY_SPEND_CAP_USD`, review traffic would narrow the gate, and deciding
what customers see must never be what makes the server stop looking. It has
no cap of its own because it does not need one — a call costs about $0.0002,
and `DECISIONS_BATCH` per `DECISIONS_INTERVAL`, over a queue that gains about
100 classes a week, bounds it. `/cost` shows it beside the analyses.

A suppressed window still records its templates. Skipping that
would leave the system never learning what it saw, so every later window would
look novel — the cap would make the next day more expensive, not less.

## Review: per finding class

The operator reviews **finding classes**, once each, fleet-wide, on
`ui/logs`' `/review`. A class is a finding's fingerprint without its system
(`fingerprint.Class`, see "Finding identity"), so the same conclusion on
every cluster that reaches it is one row to decide.

It is the class and not the window or the gate condition because those name
*why the LLM was called*, not *what it found*: one call routinely raises
several unrelated conclusions, and a decision over all of them at once is
one an operator cannot judge. The split is therefore: **the system alone
decides when to pay** (the gate above), **the operator decides what the
customer sees**, per class — directly, or through the written review rules
the automatic decisions apply (see "Automatic decisions").

**Decisions never reach the prompt**, an operator's or an automatic one. The prompt is rendered from
the bundle and `OpenFindings` only, whatever a finding's class or its
visibility. `OpenFindings` deliberately does not join `finding_classes`, so
no decision can ride along on the findings it returns.
`TestDecisionsNeverReachThePrompt` renders the same window with and without
an internal visibility, a security tag, a severity override, a `doc_ref`
and a reworded title, summary and suggested action on the class behind an
open finding and requires byte-identical prompts.

Every decision route is one `logsstore.Store` method, one transaction that refuses
an unknown class (`ErrUnknownClass`, a `404` on the route, no audit row),
applies the change and appends a `class_decisions` row (`Store.classDecision`),
so a class never changes without the record of who changed it. **A decision
applies to the whole class** — every finding in it, on every system,
including recurrences and systems that raise it for the first time later —
because decisions live on `finding_classes` and are joined at read time;
nothing is copied onto `findings`.

| Route | Store method | Effect |
|---|---|---|
| `/review/decide` | `UpdateClass` | the class dialog's one form, posting the class's whole state: `visibility` (`customer`/`operator`/`dismissed`, or `pending` to leave an undecided class undecided — never back to `pending`, `ErrInvalidVisibility`), `security` (a checkbox: `on` or absent), `severity` (`severity_override`, `""` clears), `doc_ref` (`""` clears; only an absolute `http(s)` URL is accepted) and the class wording, `title`, `summary` and `suggested_action` (the `class_texts` overrides; `""` or the seed itself, trimmed, means no override, so an emptied box restores the seed; at most 500 / 5000 / 5000 characters, refused rather than cut). Compared against the stored row in the same transaction: only the fields that differ change, each with its own `class_decisions` row under the single-field action (`deliver`/`internal`/`dismiss`, `security`, `severity`, `doc_ref`, `title`, `summary`, `suggested_action`), in that order; an unchanged form records nothing. A class with no `class_texts` row yet is seeded first, from its latest retained finding (the one the dialog shows). The suggested visibility is marked on its radio, never pre-selected. `then=next` with `next` (the row after it on the page) redirects with `?open=<next>`, which renders that class's dialog already open — the UI has no script to open one |
| `/review/group` | `SetGroupVisibility` | one visibility applied to the `member` keys the form posted (the pending rows the page showed) that are still `pending` in that group, one `class_decisions` row each (detail `group <anchor>`); 1 to 200 members, a member not in the group or already decided is skipped |
| `/review/bulk` | `SetClassesVisibility` | one visibility applied to each checked class (`member` keys, 1 to 200) whatever it was decided before, one `class_decisions` row per class that changed (detail `bulk`); an unknown key or a class already at that visibility is skipped. The checkboxes sit in the queue table and tie to one form outside it by the HTML `form` attribute (forms cannot nest); no select-all, since that needs JavaScript |

The routes follow `internal/ui/threat`'s discipline exactly — enumerated in
`writableRoutes`, `POST` only, `chrome.AuthenticateWrite` (admin key, then the
cross-site refusal), parameters from the body only, registered only with
`ADMIN_API_KEY` — and `/review/audit` reads the trail back. There is no
ignore and no merge: a class has no cost to silence (paying is the gate's
business) and no second name to fold into (it is derived, not chosen).
Dismiss only stops *showing* a class; nothing an operator decides changes
what is paid for (see below).

`ListClasses` (`internal/store/logs/review.go`) orders the queue **pending
first** — a bound parameter compared against `VisibilityPending`, not a
literal, so it can never drift from the constant — then by systems, then
findings, then `last_seen`: an operator switching to the "all" view must not
have to scroll past already-decided classes to find the one still waiting.
That is the *default* order only. A column header on `/review` asks for
`ClassFilter.Sort`/`Dir`, and then the order is that one column alone, with
`class_key` breaking ties — pending-first included, since the operator asked
for that column. The sort is SQL, before the `LIMIT`: the page is capped at
200 rows, and sorting in Go would only reorder the default top 200. Each key
maps to a fixed expression in `classSortSQL`, the whole whitelist — nothing
from the request reaches the SQL, and an unknown key or direction leaves the
default order. Every expression grows in its column's "more" direction, so
descending is always "most first"; severity is therefore a *weight*
(critical highest) rather than the rank `severityRankSQL` returns. Title and
module sort on the latest finding (the module on its stored JSON text, whose
first element is the module the row shows), severity on the whole class's
most severe finding — each a correlated subquery over `idx_findings_class`,
evaluated only when that column is chosen. A decided class whose findings were all
pruned has no title and no module; `NULLS LAST` keeps it at the bottom in
both directions instead of heading an A-to-Z sort.
Each row's `Severity` is the *most severe stored severity across the whole
class*, not the latest finding's own — computed by a SQL `CASE` built from
`model.Severities` (`severityRankSQL`) so the SQL ranking can never disagree
with `model.SeverityRank`. `attachClassDetails` fills `Titles` and `Severity`
in two bounded, aggregated queries (one row per distinct title, one row per
class via a window function) rather than one row per finding — at fleet
scale that was ~100k rows for 200 classes.

Rules that are not visible from the code:

- **Pending is withheld, security included.** `UpsertFinding` creates a
  class `pending` on first sight, in the same transaction as the finding,
  and `ListFindings` requires `customer`, so every new class waits for
  review. A finding with no class key is never delivered, and never mints a
  `finding_classes` row with an empty key. With no `ADMIN_API_KEY` nothing
  can be delivered at all. This was chosen over "deliver unless hidden":
  review is the point, and an unreviewed AI finding reaching a customer is
  the failure it exists to prevent. The automatic decisions (below) do not
  change the default; they are a reviewer, and one that leaves every class
  it is unsure of pending.
- **Security is a tag, not a bypass.** A security class waits in `pending`
  like any other and can be kept internal. The gate's security condition
  (`security_new`) is untouched — they decide *cost*,
  which is not the same question as *visibility*. With the automatic
  decisions on, a pending class with the tag is delivered by the security
  rule within a pass (see "Automatic decisions"); that is a written review
  rule applied in code, not the tag becoming a bypass of review — the
  delivery is a recorded decision an operator can change like any other,
  and with `DECISIONS_API_KEY` unset a security class waits exactly as before.
- **The tag is the edge's on first sight and the operator's after.** The
  upsert seeds `security` from the edge's category and never resets it on
  conflict, so an operator's `off` survives the next recurrence. It is
  returned to the customer as `Finding.security`; the fingerprint and class
  still hash the edge's category, so the tag never changes identity.
- **Dismissed is hidden, not dropped.** The fourth visibility removes a
  noise class from every view — the customer's, `ListAllFindings`, the
  systems page's open count, the queue's pending and "all" views — but its
  findings still upsert on recurrence and `OpenFindings` still returns them.
  So the prompt keeps listing them as already known and the model does not
  re-raise them on every paid call; dropping them would let a decision reach
  the prompt and would delete the only trace of a new problem landing in a
  dismissed class. It saves no money, by construction: the class is
  known only after the call, so it cannot decide whether to pay. A
  dismissed class is still found
  by `?key=` and on the queue's `dismissed` view; it is undone by delivering
  it or keeping it internal, and `PruneClasses` spares it like any decided
  class, so the dismissal applies again when the class recurs after its
  findings were pruned. **Security classes can be dismissed too**, and keep
  their tag: security is a tag, not a visibility, and a new line the edge
  classifies as security hashes to a different class (`category` is in
  `fingerprint.Class`), so it can never recur inside a dismissed
  non-security class.
- **A decision changes what the customer reads, never the finding row.**
  The severity override replaces `severity` in `ListFindings` only, and the
  class wording replaces `title`, `summary` and `suggested_action` there
  only; the stored values are what `prompt.Render` prints, and
  `OpenFindings` joins nothing.
- **One class, one wording.** The model words every finding afresh, so one
  class raised on two systems read two ways ("SIP authentication failures"
  on one, "NethVoice proxy is seeing SIP authentication failures" on
  another) although the operator reviewed it once. `class_texts` gives each
  class one wording: `UpsertFinding` seeds it from the class's first finding,
  in the same transaction, first writer wins, and a recurrence never
  reseeds it; the operator may override each field on the class dialog.
  Read time takes the override, else the seed, else — no row yet, a class
  from before the table existed until its next finding — the finding's own
  text, **field by field**, so an empty stored value can never blank what
  the customer reads. An emptied box clears the override and restores the
  seed for the same reason. The operator UI keeps showing each finding's
  own text and shows the class wording beside it where it differs. The
  wording never reaches the fingerprint, the gate, the prompt or the
  grouping text (`grouping.Text` embeds evidence only).
- **`/review/stats` partitions by `first_prompt_version`**: pending,
  delivered, internal and dismissed partition a version's classes, and "security"
  overlaps them, counting tagged classes whatever their visibility. It is the
  number to watch when the prompt changes. It counts retained classes only,
  and an undecided class is pruned once its findings are (see "Maintenance
  pass"), so an old version's pending count shrinks.

### Grouping and suggested decisions

Roughly half of the pending classes on the dev fleet restate an earlier one
(1,259 classes measured), so the queue asks the operator the same question
repeatedly. Review grouping clusters similar classes on `/review` and shows
the decision the group already carries. It is **advice to the operator and
nothing else**; no part of it reaches the gate, the prompt, a fingerprint or
`OpenFindings`, and `TestDecisionsNeverReachThePrompt` keeps passing unchanged.

The pieces: `internal/grouping` (pure), `internal/embed` (client for
llama-server's `/v1/embeddings`), `internal/classgroup` (the pass),
`internal/store/logs/groups.go` (`class_groups`, `UngroupedClasses`,
`GroupAnchors`, `SetClassGroup`, `SetGroupVisibility`, `attachGroups`), and
the `deploy/quadlet/embedder.container` sidecar (bge-small, 384-d, port
9597 in the pod's namespace).

Rules that are not visible from the code:

- **Embed the evidence, never the model's prose.** `grouping.Text` is
  `modules: <m1>,<m2>` plus the cited evidence lines, cut to `MaxChars` =
  1500 **bytes** on a UTF-8 rune boundary (llama-server answers an over-long
  input with HTTP 500 rather than truncating; `embed` additionally retries a
  non-2xx at 1000, then 600, then 300 bytes, skipping a cut that would not
  shorten, and never retries any other error; if all four sizes are refused it
  returns `embed.ErrRejected`, naming the status and the sizes tried). Embedding the evidence beat
  embedding the title and summary for every embedder tried (AUC 0.92 vs
  0.82-0.87), and the model's prose can mislabel a finding the evidence does
  not. bge-small was as good as the larger models and the sidecar peaked at
  83 MB, about 40 ms a class on two CPUs. The empty module is kept: it is a
  real bucket.
- **Group by anchor, not by nearest member.** A class joins the group whose
  *anchor* (its first class) has the highest cosine at or above
  `REVIEW_GROUP_SIMILARITY`; otherwise it becomes a new anchor. Joining the
  nearest member chains: A resembles B, B resembles C, and a group drifts
  until its ends have nothing in common. Anchors never move, so a group's
  extent is fixed by one vector. Ties go to the earlier anchor.
- **Suggestion rule.** Among a group's classes, take the set of decided
  visibilities (`customer`, `operator`, `dismissed`). Exactly one distinct
  value is suggested to the group's `pending` classes, with the count of
  classes that carry it; none or several suggest nothing. A conflicting group
  is a signal, not a vote to be settled by majority. **Only a person's
  decision votes**: a class whose newest visibility decision has an
  automatic actor still counts toward "group of N" but not toward the
  suggestion (`attachGroups`, `TestGroupSuggestionIgnoresAutomaticDecisions`).
  Otherwise a class the Decisions API left unsure would show the API's
  answer through its group — no longer blind — and an operator accepting it
  would turn the API's answer into a person's precedent: the feedback loop
  "Automatic decisions" forbids, routed through the operator.
- **A grouping suggestion is never applied without a POST.** This holds for
  grouping only; the automatic decisions below are the deliberate exception,
  and live in a different pass. The grouping pass writes only `class_groups`; it
  never calls a `SetClass*` or `UpdateClass` method and never touches `finding_classes` or
  `class_decisions`. `POST /review/group` (in `writableRoutes`, authenticated
  and cross-site-checked like every write) applies one visibility to the
  classes **the operator was shown**: the form posts the keys of the pending
  rows it displays as repeated `member` fields (capped at `reviewLimit`), and
  the store changes only those that are in the group and still `pending`, in
  one transaction, one `class_decisions` row per class with detail `group
  <anchor>`. Deciding "every pending class of the group" at POST time would
  decide classes that joined after the page rendered (the pass runs every
  minute, and a security class could be delivered unseen) or that the view
  hid, so it does not. Already-decided or foreign members are skipped
  silently.
- **Models are never mixed.** Every stored vector records the model name the
  sidecar *reports* (the `--alias` in the unit), not one configured on this
  side. Anchors are read for the current model only, a class whose row has
  another model counts as ungrouped and is re-embedded (upsert), and a pass
  that sees the model change underneath it stops. Cosine between two models'
  vectors means nothing.
- **The threshold is recorded per row and not re-applied.** Each row keeps the
  threshold it was grouped under; changing `REVIEW_GROUP_SIMILARITY` affects
  classes grouped afterwards only, so an existing group never reshuffles
  under an operator who has partly decided it.
- **Degrades, never fails.** Off when `EMBED_URL` is empty. The pass probes the
  sidecar first; if it is down, or fails mid-pass, it logs and ends, and
  analysis, ingest and every page carry on. A class the sidecar refuses at
  every size (`ErrRejected`; 25 of 1,259 in the trial needed a cut) is the
  exception: the pass logs a warning, skips it and carries on, because
  `UngroupedClasses` orders oldest first and ending the pass would make one
  such class block every later one forever. It stays ungrouped and is retried
  next pass. A cancelled context ends the pass without a warning. Every routing decision is logged
  with its signals (best anchor, similarity, threshold, model, text length).
- **The measured limit.** At 0.98 the offline trial saved about 38% of review
  decisions, with about 8% of inherited suggestions a near-miss: a related
  condition in the same component, never an unrelated one. That was judged by
  an LLM proxy, not by operators' own labels, which is why the suggestion is
  shown and never applied.
- **Embeddings are not used for the gate's line similarity, and must not be.**
  On 129k real template pairs differing in one or two tokens, 60% of the pairs
  differing by a real word scored 0.98 or higher; nethcti `authorization … in`
  against `… out` scored 1.000. One changed word barely moves a long line's
  vector, whereas the gate's rule is exactly "only identifier-shaped tokens
  may differ" and never a plain word. A wrong merge here costs a review
  decision; in the gate it would silently swallow a novel line.

### Automatic decisions

About 100 new classes reach `/review` a week, and each one's findings are
withheld from customers until it is decided. insightsd's **class decision
pass** decides most of them without the operator and leaves the ones it is
unsure of `pending`. It runs only with `DECISIONS_API_KEY` set, every
`DECISIONS_INTERVAL`, in the same `svc.RunPassLoop` shape as the grouping
pass, and has two deciders:

1. **The security rule.** Every `pending` class with the `security` tag is
   delivered to the customer in code, with no call and no confidence bar:
   actor `security-rule`, detail `security tag`.
2. **The Decisions API.** Up to `DECISIONS_BATCH` other `pending` classes,
   oldest `first_seen` first, that have no ask recorded under the current
   `decide.RulesVersion` and `DECISIONS_MODEL`, each get one
   `POST {DECISIONS_BASE_URL}/decisions`: one `choice` question
   (`customer`/`operator`/`dismissed`) with the review rules in its
   instructions, the class, and up to 15 precedents. An answer whose
   confidence reaches `DECISIONS_MIN_CONFIDENCE` (default `0.9`) is applied
   through the same kind of transaction an operator decision uses, writing
   `finding_classes` and one `class_decisions` row: actor `decisions-api`,
   detail `rules <version>, <model>, confidence <c>`.

The pieces: `internal/decide` (pure), `internal/decisions` (the client),
`internal/classdecide` (the pass), `internal/store/logs/decisions.go` and the
`class_decision_asks` table.

**Why it ships on a failed measurement.** The OpenAI Decisions API, given the
review rules then in force plus the 15 most similar decided classes, was
tested blind on 76 operator decisions (2026-11-10). At confidence 0.9 or more
it answered 41% of classes, 84% of them right and 6% wrong on
customer-versus-not, against a bar of 90% right and 2% wrong: it failed.
All five confident errors were classes where the operator's decision
contradicted the rules as written, so the rules were rewritten
(`internal/decide/rules.md`, `RulesVersion` `r5`), and the operator chose to
ship knowing there is **no blind result for the rewritten rules**. Draft 6
(`r6`, 2026-11-12) was then written from the operator's decisions on the
classes the API had left pending: it settles where timeouts and refused
connections go (a single timeout is dismissed, one of our components down
is internal), widens the NethVoice proxy and Nextcloud/OnlyOffice dismissal
rules and keeps a SIP header carrying an attack payload an attack. Draft 7 (`r7`, the same day) adds D14:
a program describing its own internals without reporting an error, or
warning about something that does not change how it behaves, is
dismissed. Draft 8 (`r8`, 2026-12-15) adds operator rulings, all dismissals: TLS
failures on incoming mail (Postfix, rspamd) are spammers or broken senders
(D15); a warning at priority 4 or lower the administrator can do nothing
about, such as a VDO kernel notice (D17); every Loki query that timed out
(D13), which I2 used to keep internal; a Mattermost search failing on what
the user typed (D2); a transient rspamd error such as a lost worker
heartbeat (D19); a program falling back to a default for an optional
setting that is not set (D20); and kamailio's protocol/port mismatch
warnings as proxy noise (D10). Draft 9 (`r9`, the same day) takes back two
of draft 8's dismissals: every rclone-gateway error and every Webtop Smack
error or warning are internal (I2, I1), explicitly, so the timeout and
temporary-fault rules do not catch them; D16 and D18 are gone. Draft 10
(`r10`, 2026-12-16) dismisses what the product teams closed as not
fixable on their side: rtpengine's reports about the calls' own media
(D21), Asterisk's own assertions (D22), tokens renewed on their own
(D23), kamailio dispatcher failures (D10), the proxy losing Redis or
rtpengine while they restart and NethVoice timers failing while FreePBX
restarts (D7), Redis's memory-overcommit warning and rspamd's action
override notices (D3); I3 keeps only the proxy not starting. Draft 11
(`r11`, the same day) dismisses Loki queries too large for Loki's own
limits ("received message larger than max", D24). Draft 12 (`r12`, the
same day) comes from a review of the whole queue: it dismisses podman
scopes whose process already exited (D25), phones that do not answer a
reload request (D26), satellite reading a variable of a call that already
ended (D27) and actions refused by their own input check (D28); sends a
phonebook source the administrator configured and an AI key they entered
that is rejected to the customer (C2, C4); keeps dropped NethVoice push
notifications (I5), the satellite AI model failing (I4) and the
Falconieri RPS gateway (I2) internal; and adds examples to D2, D10, D13,
D14 and D19. Each bump re-asks every pending class once. Asked
with no precedents (zero-shot) it was worse: 12% wrong instead of 6%. Most of
the rules below exist so that every automatic decision stays undoable and
the rewritten rules still get measured.

Rules that are not visible from the code:

- **Applied without a POST, on purpose.** The operator decided that a
  confident answer takes effect immediately, with no confirmation step — the
  deliberate exception to grouping's "never applied without a POST", which
  keeps holding there. Undoing one is an ordinary operator decision on the
  class. insightsd refuses to start with `DECISIONS_API_KEY` set and
  `ADMIN_API_KEY` empty: without the write routes nobody could undo an
  automatic delivery.
- **Unsure means pending, and stays blind.** Below the bar the class stays
  `pending` exactly as it would with the feature off. The API's guess is
  stored on its `class_decision_asks` row and **never shown on `/review`**,
  so the operator's eventual decision on that class is a free blind sample
  (the stored ask against the operator's answer). Showing the guess would
  anchor the operator and spoil the only measurement the rewritten rules
  will ever get.
- **Asked once per rules version and model.** Any recorded ask under
  `(RulesVersion, DECISIONS_MODEL)` excludes the class from later passes:
  asking again gets the same answer at the same price. A bump of either puts
  every class still pending to the API again; a class already decided, by
  anyone, is never re-decided, including one that contradicts new rules.
  `/review/stats` splits its table by both.
- **The rules live in the code.** `rules.md` is embedded verbatim and
  `RulesVersion` is a constant next to it, bumped by hand — the same
  discipline as `prompt.Version`: never configuration, so it cannot drift
  from the text it stamps. `TestRulesFileChangeNeedsVersionBump` pins the
  file's sha256, so changing the rules without the bump fails the build.
  The question's instructions and the three choice descriptions are
  byte-for-byte what was measured; change them only deliberately.
- **Precedents and hints come from people only.** The precedents are the
  decided classes nearest by cosine over the vectors the grouping pass
  already stores (`class_groups`, current embedding model only) whose newest
  visibility decision was **not** made by an automatic actor
  (`logsstore.IsAutomaticActor`; any other actor, including the labels
  imported earlier as `claude`, which an operator approved, counts as a
  person). The API never learns from its own answers: if it did, one
  confident mistake would become the precedent for the next similar class
  and the error would compound with nobody in the loop. Group suggestions
  apply the same test (see "Suggestion rule" above), and the operator UI
  refuses every write (`403`) from the usernames `decisions-api` and
  `security-rule`: the actor is self-declared, and a person signing in under
  one would make their own decisions look automatic in the audit and drop
  them from the precedents. A consequence: agreeing with an automatic
  decision records nothing (an unchanged form, and a bulk or group decision
  to the same visibility, write no row), so such a class stays the API's,
  outside the precedent pool, until an operator changes it.
- **The operator wins the race.** The apply changes a class only while it is
  still `pending`, in the same transaction as the check (`decidePending`).
  An answer for a class an operator decided while the call was in flight is
  stored as `late` and changes nothing. The security rule is guarded the
  same way.
- **Waits for its vector.** With `EMBED_URL` set, only classes already
  embedded under the current embedding model (the model of the newest
  `class_groups` row) are candidates, filtered before the batch limit, so a
  class the embedder never manages to embed cannot fill the batch or hold up
  the queue; the grouping pass embeds a new class within about a minute.
  With `EMBED_URL` empty the pass asks zero-shot. That works but was
  measured worse, which is why grouping is recommended alongside it.
- **The security rule is code, not a question.** Rule G1 sends security
  findings to the customer, and the pass applies it to the tag directly
  rather than paying to be told so. On the dev host it would have delivered
  13 classes the operator had kept back (4 successful root SSH logins, 7
  probes, API access without 2FA, Redis authentication failures), which is
  what the rewritten rules intend. **Known gap**: the code cannot see rule
  D5, so a Dovecot master-user login class (support access, dismissed by the
  rules) that the edge tagged security would be delivered. None of the four
  on the dev host was tagged; if one ever is, the operator dismisses it or keeps it
  internal (the security rule delivers a tagged pending class within one
  `DECISIONS_INTERVAL`, so clearing the tag afterwards does not withdraw it). An untagged class goes to the API, where G1 still
  applies to what its text describes.
- **Visibility only.** The API never sets severity, the security tag, the
  doc reference or the wording. On ~730 classes severity had been overridden
  31 times (4 on customer classes) and the security tag 17 times, and
  neither was ever measured; a wrong security tag would also cascade into a
  wrong delivery through the security rule.
- **Errors are not answers.** A `401`, `403` or `404` means the key, the
  base URL or the model is wrong and every class would fail the same way; a
  `429`, a `5xx` or a transport error may pass. Both end the pass with a
  warning and record nothing, so the class is asked again next pass. Any
  other `4xx`, an unparseable answer or a refusal is recorded as `failed`,
  with the reason in the log, so that one class neither blocks the queue
  (which is oldest first) nor takes a batch slot forever; it is asked again
  only when the rules version or the model changes. The class stays
  `pending` in every case. The pass returns an error only for a store
  failure: like grouping, it degrades and never fails, and analysis, ingest
  and every page carry on.
- **Spend is recorded, never capped.** Every ask stores its tokens (input,
  cached, output) and `cost_micros`, priced like the analyses ledger from
  `DECISIONS_PRICE_*` (each defaulting to its `LLM_PRICE_*`). `/cost` shows
  it as `review` rows next to the analyses, inside the day and grand totals,
  and `insightsd_review_decision_cost_micros_total` adds it up. It is outside
  `LLM_DAILY_SPEND_CAP_USD` — see "Cost control: the ceiling".
- **None of it reaches the gate, the prompt, a fingerprint or
  `OpenFindings`.** The pass writes `finding_classes.visibility`,
  `class_decisions` and `class_decision_asks` and nothing else;
  `TestDecisionsNeverReachThePrompt` passes unchanged.

**Measuring it.** `/review/stats` has one table per rules version and
model: classes asked, applied, unsure, failed, late, **changed later**
(applied asks whose class's newest visibility decision is now a person's,
which is the visible error rate of the confident answers) and cost, plus the
count of classes the security rule delivered. The unsure answers' blind
samples are the `class_decision_asks` rows set against the operator's later
`class_decisions`.

## Degradation and failure modes

Every dependency failure is designed to cost one capability rather than the
run.

| Failure | Consequence |
|---|---|
| validator (`AUTH_VALIDATE_URL`) unreachable | `authd` answers `503`, not `401`, and prefers a stale cache entry if it has one; the edge retries inside its 6-hour window. A stale entry replays as the verdict it was, so an unentitled node stays `403` rather than being promoted by an outage |
| subscriber without the Threat Shield entitlement | `403` on the feed and `allowlist-requests` of the base URL whose entitlement it lacks (`/blocklist/v1/`: `ng-blacklist`; `/blocklist/crowdsec/v1/`: `crowdsec-advanced-threat-shield`), never `401`; `events` and `basic-feed` are unaffected on either, so the node keeps contributing to consensus and still consumes the list, only with each new address `BLOCKLIST_BASIC_DELAY` late |
| `authd` itself down | Traefik's `forwardAuth` fails and every API request becomes a Traefik-generated `500`. Indistinguishable from a backend fault at the HTTP layer — `Wants=authd.service` on the other units makes it visible in `systemctl status`, not in the response |
| LLM provider down | bundles accumulate in the bounded queue and are analysed on recovery; a transient error leaves the window claimable so the edge's retry is not rejected as a duplicate. Once the queue fills, ingest answers `503` until it drains |
| `LLM_SERVICE_TIER` capacity unavailable (a `429` from the provider) | the call is repeated once without the tier, at the standard price (and the cost ledger prices it so, from the answer's `service_tier`), rather than handed back as a transient error: a failed window is analysed again only if the edge happens to resend it |
| LLM provider returns a permanent error | the window is finalized and closed — retrying would hit the same wall forever |
| spend cap reached | the gate narrows to security-only. Genuinely cheap, because the security condition is novelty-scoped |
| per-system call cap reached | the window is recorded `gated = 1`, `suppressed_by` naming the limit, no reasons, no cost — and its templates are still recorded |
| consensus or cohort pass fails | the previous snapshot keeps being served with its original `generated_at`; the feed never serves an empty body |
| threat store write fails after the `202` | that batch is lost with no compensation; promotion needs three distinct systems and a live attacker keeps re-alerting |
| embedding sidecar (`EMBED_URL`) down, slow or on a changed model | the grouping pass logs and ends; no new groups form and nothing else changes — existing groups and suggestions still show, and analysis, ingest and every page are unaffected. A changed model does not unlist old rows: they keep displaying their group and voting until re-embedded under the new model, and a decided class whose findings were all pruned cannot be re-embedded, so its old-model row stays and may still vote. This arises only after a deliberate model change, and suggestions are confirm-only. A class the sidecar rejects at every size is skipped and retried next pass |
| Decisions API (`DECISIONS_API_KEY`) down, rate-limited, or the key, URL or model wrong | the class decision pass logs a warning and ends with nothing recorded; the classes it did not reach stay `pending` for the operator and are asked on a later pass. The security rule runs before any call, so security classes are still delivered. Analysis, ingest, grouping and every page are unaffected |
| process crash or restart | whatever the queue held is lost. The edge's next 15-minute bundle fills the gap if the condition persists |

**The thundering herd is the one failure that is fleet-wide by construction.**
Two events can make every node's templates novel in the same window: a
fleet-wide collector upgrade that changes the masking rules, and a change to
the prompt or fingerprint formula. Either puts every bundle of one window
through a gate whose novelty condition is satisfied for all of them.

Three defences carry it, and all three are required:

- `LLM_MAX_CONCURRENCY` bounds calls in flight; the excess waits in the queue,
  and once `QUEUE_SIZE` is full ingest answers `503` and the edge backs off
  rather than the queue growing without limit.
- `LLM_DAILY_SPEND_CAP_USD` degrades the gate to security-only on breach.
- `LLM_MAX_CALLS_PER_SYSTEM_PER_DAY` makes the worst case arithmetic rather
  than emergent: whatever the gate concludes, one system cannot exceed its own
  cap. At the default of 100 that ceiling sits above the 96 windows a day
  holds, so on this path the spend cap is the binding one.

Every ledger-derived limit counts from the start of the UTC day and is read
back from the `analyses` table, never from an in-process counter — a counter
resets on restart, which would make a crash loop a way to spend without limit.

A fourth defence the design calls for is **not built**: there is no
per-system ingest rate limit, so nothing but `QUEUE_SIZE` stops one
misbehaving node from filling the queue on its own. See "Known limits".

## Determinism

Identical bundle input must produce byte-identical prompts and stable gate
reasons, because the whole cost/identity model depends on it:

- `prompt.Select` sorts `(module_id, priority, template)`, and breaks ties in
  the ambient ranking on the same order so equal counts cannot depend on input
  order.
- Gate reasons are appended in a fixed order (`security_new`, then
  `new_templates`).
- Gate reasons carry no computed values. `new_templates` has no count,
  because the operator UI's `/gate` rollup groups on the stored
  `gate_reasons` string: with a number embedded, every window became a group
  of one and the page that exists to answer "why are we paying" answered
  nothing.
- `fingerprint.writeList` sorts and dedups before hashing.

`prompt` has golden-file tests asserting byte-identical output for identical
input; `gate` and `fingerprint` are table-driven over every condition alone
and in combination.

## LLM integration

`internal/llm` is a small interface (`Complete(ctx, Request) (Response,
error)`) with one real implementation (`openai.go`, any OpenAI-compatible
`chat/completions`-style endpoint) and one stub (`stub.go`) used by
`analyzer_test.go`. Requests use `response_format: json_schema` with
`strict: true` against `prompt.Schema`, and **never** send a `temperature`
field — some providers reject any non-default value outright.

`llm.HTTPError.Permanent()` distinguishes errors the analyzer should finalize
(4xx-shaped, schema rejections) from transient ones it should leave
retryable (timeouts, 5xx, connection failures).

`LLM_SERVICE_TIER`, when set, is sent as `service_tier`; `flex` halves
OpenAI's price for slower answers and occasional `429`s when capacity is
short. Analysis is asynchronous, so the latency costs nothing, but
`LLM_TIMEOUT` and `ANALYSIS_TIMEOUT` should be raised with it. A `429` under
a configured tier is repeated once without it (see "Degradation and failure
modes"). An empty tier sends no field at all, since some providers reject
fields they do not know.

**`cost_micros` is the provider's bill when the provider states one, and an
estimate only when it does not** (`Analyzer.costUSD`). OpenRouter reports
what it charged in `usage.cost` on every answer; with the account's own
provider key (BYOK) that is only OpenRouter's fee, and the provider's charge
is `usage.cost_details.upstream_inference_cost`, so the two are added. That
figure is stored as-is and the `LLM_PRICE_*` settings are ignored for the
call; a free model's reported `0` is a cost, not a missing one, hence
`Response.CostUSD` is a pointer. OpenAI reports no cost, so the call is
priced from its tokens at the configured **list** prices, and the whole bill
is halved when the answer's `service_tier` says `flex`. The answer's tier,
not the configured one, decides: a flex `429` is retried at the default tier
and billed in full, and pricing by configuration made those calls invisible.

`Response.CachedTokens` carries `usage.prompt_tokens_details.cached_tokens`
where the provider reports it. Cached input is billed at its own rate,
`LLM_PRICE_CACHED_INPUT_PER_MTOK` (default: half the input price, which is
`gpt-4o-mini`'s discount; `gpt-6-luna`'s is a tenth), and the estimate
prices it that way; a provider that reports nothing leaves
it zero, which prices the call as if nothing was cached — the safe direction
for a cost figure. Earning those hits is why `prompt.Render` opens with an
invariant header and ends with the per-window one: a provider caches the
longest shared prefix of a request, and a prompt starting with
`start_ms=1788269400000` shares nothing beyond the system message.

## Authentication

Authentication moved to the proxy. `cmd/authd` is a thin HTTP shell over
`internal/platform/auth.ForwardAuth`, which forwards the edge's
`Authorization: Basic` header verbatim to `AUTH_VALIDATE_URL` (default
`https://my.nethesis.it/auth`) and caches the outcome, keyed by
`HMAC(AUTH_PEPPER, "service\x00system_id:secret")` so the in-memory cache
cannot be reverse-engineered into a credential list. Positive and negative TTLs are
independently configurable (`AUTH_CACHE_TTL`/`AUTH_NEG_CACHE_TTL`), and so
are the two size caps.

**The cache is bounded, and positives and negatives are counted
separately.** Any wrong credential mints a negative entry, and an entry is
never dropped at expiry — a stale one is the outage fallback below — so
without a cap every distinct wrong credential is a permanent entry and
anyone who can reach the proxy can grow the process until the host kills it.
Counting the two tiers separately is what makes the cap safe rather than
merely finite: under one shared cap a flood of wrong credentials evicts the
fleet's cached-valid entries, emptying the outage fallback at a moment the
attacker picks. Each tier discards its own least recently used entry
(`AUTH_CACHE_MAX_ENTRIES`/`AUTH_NEG_CACHE_MAX_ENTRIES`, default
`8192`/`4096`). `authd`
exists rather than pointing Traefik's `forwardAuth` straight at
`my.nethesis.it` because Traefik has no cache of its own — at ~2700 nodes an
uncached forward-auth call is roughly one upstream request per bundle — and
because a cache-less proxy call would collapse the validator-unreachable case
into a plain `500`, losing the distinction below. One `authd` now serves all
three pipelines instead of each running its own cache.

The validator being unreachable is a distinct case from it rejecting
credentials: `ErrUnavailable` maps to `503` (fail closed — an edge retries a
gap, but a false `401` is a customer-visible outage), while
`ErrInvalidCredentials` maps to `401`. Only `200`, `401` and `403` are
verdicts; any other status is `ErrUnavailable`, and that includes a `3xx`,
which the validator client never follows. Followed, a redirect is scored by
whatever its target answers, and a login or maintenance page's `200` would
validate every credential and cache it. So `AUTH_VALIDATE_URL` configured as
`http://` where upstream redirects to `https://`, or with a trailing-slash
mismatch, is also a `503` — and the `authd: validator unavailable` log line
names the upstream status (or that there was none, for a transport error)
and, for a `3xx`, the `Location` target's scheme/host/path, so that
misconfiguration does not read exactly like a genuine outage. A stale cache
entry is preferred over `ErrUnavailable` when the validator is down and
something was cached before.
Traefik's `forwardAuth` middleware calls `GET /auth` on `authd` and passes its
status straight back to the client on anything but `2xx`, which is what keeps
this `401`/`403`/`503` distinction visible at the edge instead of being
collapsed.

### Entitlements: a second route, one cache

A subscription is not always enough. `GET /auth/service/{service}` is the same
check plus a named entitlement: `authd` calls
`AUTH_VALIDATE_URL/service/<name>` instead of `AUTH_VALIDATE_URL`, and a `403`
from there becomes `auth.ErrForbidden` and a `403` to the node. Threat Shield
is the only user today, with two entitlements, one per client (next
paragraph) — every subscriber posts ban decisions through the events route,
but the feed and allowlist-requests routes go through a second `forwardAuth`
middleware pointing at `/auth/service/ng-blacklist` (NethSecurity) or
`/auth/service/crowdsec-advanced-threat-shield` (NS8 CrowdSec). Reporting
and consuming the live list are different privileges: narrowing the reporting pool to
entitled nodes would shrink the evidence base that promotion's
three-distinct-systems rule is measured against, while leaving the live feed
open would give away the thing being sold. What is sold is freshness, not
access: `GET /blocklist/v1/basic-feed` stays on the subscription check and
serves the same list with each new address two days late (see "Basic feed"
under Request flow). The right to ask for an exemption is sold too:
`allowlist-requests` stays entitled, so a basic-feed node with a false
positive asks out of band.

**Two clients, two entitlements, two base URLs.** NethSecurity firewalls carry
`ng-blacklist` and call `/blocklist/v1/`; NS8 CrowdSec nodes carry
`crowdsec-advanced-threat-shield` and call `/blocklist/crowdsec/v1/`. A
`forwardAuth` middleware takes one address, so one route cannot accept either
entitlement, and NethSecurity's client is not ours to change: the NS8 nodes
got their own path, with its own middleware, instead. Both paths reach the same
`threatd` handlers and the same two snapshots. In `deploy/traefik/dynamic.yaml.tmpl`:

| router | match | check | priority |
|---|---|---|---|
| `blocklist-entitled` | `Path` `/blocklist/v1/feed`, `/blocklist/v1/allowlist-requests` | `ng-blacklist` | 250 |
| `blocklist-crowdsec-entitled` | `Path` `/blocklist/crowdsec/v1/feed`, `/blocklist/crowdsec/v1/allowlist-requests` | `crowdsec-advanced-threat-shield` | 250 |
| `blocklist-crowdsec-api` | `PathPrefix` `/blocklist/crowdsec/v1/` (events, basic-feed) | subscription | 200 |
| `blocklist-api` | `PathPrefix` `/blocklist/v1/` (events, basic-feed) | subscription | 200 |
| `blocklist-crowdsec-fence` | rest of `/blocklist/crowdsec` | subscription | 150 |
| `blocklist-ui` | `PathPrefix` `/blocklist` | operator BasicAuth | 100 |

The CrowdSec routes strip `/blocklist/crowdsec`, so `threatd` sees `/v1/...`
from either client. That full strip is why `blocklist-crowdsec-api` stops at
`/v1/`: over the whole `/blocklist/crowdsec/` namespace it would turn
`/blocklist/crowdsec/metrics` into `threatd`'s own `/metrics`, which answers
the `METRICS_SCRAPER` allowlist only. The fence covers what is left, so nothing under
`/blocklist/crowdsec` falls through to `blocklist-ui`, where a node's system
credential would meet the operator BasicAuth. It strips only `/blocklist`, so
`threatd` sees `/crowdsec/...` and answers `404`. The entitled routers are
exact `Path` matches on purpose: `basic-feed` reaches the subscription-only
`PathPrefix` routers precisely because nothing at priority 250 matches it,
which a prefix there would break.

Three properties of the entitlement route itself are load-bearing, and they
hold the same for either entitlement:

- **The service is part of the cache key.** A node posts threat events minutes
  before it polls the feed. Keyed on the credential alone, the subscription
  positive would answer the entitlement check out of cache and the entitlement
  would never be checked for any node that also reports — the feature would
  silently no-op for precisely the population it applies to. The mirror holds
  too: one service's entitlement must not unlock the next one. The service goes
  in first, NUL-separated, and the separator is unforgeable rather than merely
  unlikely because `cmd/authd` admits only `[a-z0-9-]` service names.
- **`403` is kept apart from `401` all the way to the node.** They send an
  administrator to opposite places — buy the entitlement, or fix a credential
  that is in fact working — so collapsing them into one `401` turns a
  commercial answer into a support ticket. `auth.ErrForbidden` is a distinct
  sentinel, the cached negative entry records which negative it was, and the
  outage fallback replays it as `403` rather than promoting or demoting it.
- **The service name is a closed charset, not a list of known entitlements.**
  It becomes a path component of an outbound URL, so `cmd/authd` rejects
  anything outside `[a-z0-9-]` (no leading or trailing dash, 64 characters) with
  a `404` and no upstream call — a name this handler will not accept is our own
  proxy configuration being wrong, not a verdict on the caller's credential.
  It is deliberately not an allowlist of services: adding an entitlement
  upstream should be one line of Traefik config, not a release of this binary,
  and an unknown name simply fails upstream, which is the right place for that
  verdict.

One cache and one upstream serve both; only the URL and the key differ. No
pipeline learns anything about entitlements — `threatd` still reads `system_id`
off the forwarded Basic username and knows only that the request arrived, which
keeps the whole split in the proxy layer where it can be changed without a
schema or a handler.

**The validator only ever answered yes/no; it never returned an identity.**
Traefik forwards the original `Authorization` header through to the pipeline
unchanged, so each pipeline still parses it itself — `httpx.SystemID` reads the
Basic username as the `system_id`, without re-checking the secret, because
`authd` already did that. This is why every `/v1/*` request must arrive from a
trusted proxy address: `SystemID` returns `ErrUntrustedProxy` unless
`r.RemoteAddr` is inside `TRUSTED_PROXY_CIDRS` (default `127.0.0.0/8`), and a
request that reaches a pipeline directly — bypassing Traefik and `authd` — is
refused rather than trusted on an unverified credential.

The same trusted-proxy set gates `httpx.ClientIP`, which Threat Shield's
reporter-own-address check depends on (see "Threat ingest" above): the header
is client-controlled, so `X-Forwarded-For` is believed only from a configured
proxy, and only its rightmost value. In the deployed shape all six containers
— Traefik, `authd`, the three pipelines and the `embedder` sidecar — share one
podman pod and therefore one network namespace, so Traefik's connection to a backend never
crosses a NAT boundary and `RemoteAddr` really is `127.0.0.1` by construction,
which is what makes the default `TRUSTED_PROXY_CIDRS=127.0.0.0/8` correct
without a per-deployment value.
Every pod member, the `embedder` included, connects from `127.0.0.0/8` and is
therefore inside this trust boundary. A compromised embedder (a third-party
server parsing log-derived text) reaches every pod listener without passing
through Traefik, so it could:

- claim any `system_id` on the `insightsd`, `threatd` and `sizingd` ingest;
- read each pipeline's API as any `system_id` (for example
  `GET /v1/findings`), since a request from the trusted range is believed
  with any password;
- read every operator UI page (`127.0.0.1:9596`, `:9606`, `:9616`): their
  `GET` routes have no app-layer auth, and Traefik's BasicAuth, which is
  what normally guards them, is never in that path;
- call `authd` directly on `127.0.0.1:9590`.

It cannot write through an operator UI: those routes still require
`ADMIN_API_KEY` in the app. This whole exposure, fleet-wide reads included
and not only ingest spoofing, is accepted: the embedder stays in the pod,
and moving it out was considered and declined (2026-10-30) on cost against
benefit. Moving it out needs a second network, a trusted range that is no
longer loopback by construction, and a per-deployment value for
`TRUSTED_PROXY_CIDRS`, the setting whose default is correct today only
because the pod shares one namespace. The risk being bought down is small
but not nil. The embedder (`deploy/quadlet/embedder.container`) is
upstream's llama.cpp server, listens only on loopback and is never
published, so nothing outside the pod can reach it. It takes input from
three places, and only one of them is ours:

- **its image**, `ghcr.io/ggml-org/llama.cpp:server-b11429`, pinned by a
  build tag, not by digest — upstream could re-push the tag;
- **its model**, which llama-server downloads from Hugging Face
  (`ggml-org/bge-small-en-v1.5-Q8_0-GGUF`) on the first start against an
  empty `insights-models` volume, at whatever revision that repo holds
  then, and reads from the volume on every later start;
- **the text `insightsd` sends it**, which is log-derived and therefore
  attacker-influenced.

The first two are supply-chain trust in `ggml-org`, the same trust
already placed in any third-party image; the third is why it runs as a
read-only, capability-free container with a memory ceiling. Revisit the
decision if it is ever bound off loopback or published, if it starts taking
input from anywhere else, or if a model or image swap comes from a source
other than `ggml-org`. Pinning the image by digest and the model by
revision would narrow the first two and is the cheaper fix than moving it.

### Denials are log-only

A `401` or `403` is answered by Traefik with `authd`'s verdict, so the
request never reaches a pipeline and no pipeline can count it. `authd`
writes one `authd: denied` line per denial instead — `outcome`
(`invalid_credentials` or `not_entitled`), the Basic username, `service`,
the original `method` and `path` (from Traefik's `X-Forwarded-Method` and
`X-Forwarded-Uri`, query string dropped) and `client_addr` (rightmost
`X-Forwarded-For`, which Traefik's `forwardAuth` sets to the connection it
accepted). `scripts/feed-denials.sh` folds those lines from the journal into
a table for the four feed paths; the message and field names are its
interface.

It stays a log line on purpose. `authd` owns no store and no UI, and giving
it one for this would make the one process every request crosses also a
database writer, for a question asked a few times a month and answered well
enough by `journalctl`. A metric would need a `system_id` or an address
label to be useful, and no metric carries either. What the line carries is
bounded by the same rule as every other `authd` line:

- **Only the username of the `Authorization` header**, from
  `auth.ParseBasic`, the secret discarded where it is returned. On a `403`
  the credential was genuine and the field is `system_id`; on a `401` it is
  `claimed_system_id`, whatever the caller typed, and empty when the header
  did not parse — the shape a credential sent without its `system_id`
  takes, so the whole decoded value would be the secret. A credential with
  its two halves swapped still puts the secret in that field; the `err` of
  `ErrInvalidCredentials` has always named the presented `system_id`, so
  this is not new exposure, but it is why the field says *claimed*.
- **Forwarded headers only from `TRUSTED_PROXY_CIDRS`** (default
  `127.0.0.0/8`, read by `authd` for this alone). From anywhere else
  `method` and `path` are empty and `client_addr` is `RemoteAddr`. Nothing
  `authd` decides depends on them.
- **Client-controlled values are capped** (username 128 bytes, path 256)
  and slog's text handler quotes and escapes them, so a hostile username
  cannot forge a field or start a line.

`api.StaticAuth`, the hardcoded system/secret pair used before this split for
tests and local development, no longer exists: a pipeline no longer holds an
`Authenticator` at all, only the trusted-proxy check.

## Configuration and wiring

Each binary's `main.go` (`cmd/authd`, `cmd/insightsd`, `cmd/threatd`,
`cmd/sizingd`) is the only place that binary reads environment variables (see
`docs/admin-guide.md` for the full table, split by binary) and the only place its own
packages are constructed and connected — there is no shared wiring code
between binaries beyond the `internal/platform` packages themselves. Each
pipeline binary also builds its operator UI's `ConfigItem` list *explicitly*,
field by field — never by iterating `os.Environ()` — so an unrelated secret
added to the process environment can never leak onto the unauthenticated
status page by accident.

Graceful shutdown order, in each of `insightsd`/`threatd`/`sizingd`: stop
accepting HTTP, shut down both that binary's HTTP servers (API and UI), *then*
drain whatever in-flight work it owns — `insightsd` drains the queue, because
buffered bundles were already acknowledged to an edge that won't resend them
and must still be processed before exit — and only then cancel and wait for
that binary's own background pass(es) (the consensus loop in `threatd`, the
cohort pass in `sizingd`, and in `insightsd` both the queue drain *and* the
`maint` housekeeping loop, the class-grouping loop and the class-decision loop, the last two stopped last of everything). Every pass
loop goes last because none of them holds acknowledged work: a cancelled
consensus or cohort pass simply leaves the previous snapshot in place, and a
cancelled maintenance pass simply leaves whatever it has not pruned yet for
the next run — in each case exactly its designed failure mode, not a special
case for shutdown. `threatd` adds one step after its consensus loop has
stopped: a last `blocklist.Downloads.Flush`, so the feed-download counts
recorded since the final pass reach the table (see "Feed downloads").
`authd` has no pass loop and no queue, so its shutdown is just the HTTP
server.

## Testing strategy

`gate`, `fingerprint` and `prompt` are pure, so they are table-driven and
golden-file tested with no fixtures: every gate condition alone and in
combination, the similarity and silence rules at their edges, fingerprint stability
under evidence reordering and distinctness across systems and categories, and
byte-identical prompt output for identical input. `analyzer` runs the real
pipeline against a stub LLM and a temp-file SQLite store, and its tests are
what encode the step-order invariants above as executable checks rather than
comments.

Three tests are the executable form of a rule that must never be relaxed, and
are named so that deleting one is visible: `TestSanitizeAcceptsEveryScenario`
(no scenario allowlist), `TestSanitizeAcceptsEveryMetricKey` and
`TestSanitizeRejectsEveryNonNumericValue` (open metric vocabulary, numbers as
the privacy control).

Threat Shield follows the same split. `threat` is pure and carries the deepest
table in the repository — every IP class, every origin, every malformed field
— because that is where a bug becomes a data-protection incident. `blocklist`
is tested against a temp-file SQLite store rather than a mock, because the
grouping *is* the SQL: the boundary cases (two systems do not promote, three
do; one system reporting three times does not; one system across two
categories is still one system) cannot be checked against a fake that
reimplements the query. The basic feed is tested the same way
(`internal/blocklist/basic_test.go`): an entry is withheld until it has been
listed for the delay, to the millisecond, two entries listed hours apart
reach the basic feed hours apart, a zero or negative delay yields an empty
feed, an allowlisted or expired one leaves both feeds on the same pass,
every pass runs on a fresh `Runner` and fresh snapshots, as a restarted
`threatd` would, the two feeds' `ETag`s differ, the basic cap binds with
its own capped flag while the full feed is uncapped, and a binding full cap
does not starve the basic feed of eligible rows.

## Known limits

- **Single instance, per pipeline.** Neither the consensus pass (`threatd`) nor
  the cohort pass (`sizingd`) takes a distributed lock, so two processes of
  either against one database would both generate. This is a **constraint, not
  a gap**: locking was considered and dropped, so the supported deployment is
  exactly one `threatd` and one `sizingd` per database. Nothing enforces that
  at runtime — it is an operator responsibility.
- **No organization identity.** Promotion counts distinct systems only; the
  design's cross-organization requirement (D5) cannot be expressed until the
  authenticator returns a tenant. Three systems in one fleet therefore count
  as consensus, and the hand-maintained allowlist is the compensating control.
- **The admin actor is self-declared.** One shared `ADMIN_API_KEY` has no
  identity behind it, so the HTTP Basic username recorded on a write — the
  same value Traefik's htpasswd layer would show — is a readable trail, not an
  authorization boundary: anyone with the key can claim any name. The two
  automatic actors' names, `decisions-api` and `security-rule`, are the only
  ones refused (see "Automatic decisions").
- **The rewritten review rules have no blind result.** The automatic
  decisions ship on rules rewritten after the only blind test failed its bar;
  `/review/stats`' "changed later" column and the stored unsure answers are
  the measurement, accumulating as the operator works the queue.
- **No per-system ingest rate limit.** The design calls for one (roughly 10
  bundles/hour burst) so a single misbehaving node cannot fill the queue by
  itself. It is not built: `QUEUE_SIZE` and the per-system daily call cap are
  the only bounds, so such a node can crowd out others' windows until it
  stops, without ever exceeding its own spend cap.
- **The fleet sizing pipeline has no reporter.** `sizingd` and everything
  downstream of it — the pressure score, the cohort pass, the three UI pages —
  are exercised only by their tests, because no NS8 cluster posts a report
  yet. Treat it as a dev preview.
- **Sizing thresholds are uncalibrated.** The pressure ramps and the cohort
  floors are reasoned defaults, not values fitted to fleet data, and cannot be
  calibrated until roughly 30 days of real reports exist.
