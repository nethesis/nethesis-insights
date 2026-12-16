# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`nethesis-insights` is a central log-anomaly analysis server for NethServer fleets
(~2700 nodes). Each cluster's collector — the NS8 module
[`ns8-insights`](https://github.com/NethServer/ns8-insights), one enabled
instance per cluster — ships deduplicated, masked log bundles every 15 minutes;
the server gates each bundle against novelty, calls an LLM **only**
when the gate fires, and stores findings keyed by a server-computed fingerprint so
the same problem is never re-raised.

This is a DEVELOPMENT project, no real machine have been pushed to production.
Forget old changes, old choices are not important.
Break backword compatibility whenever is convenient, do not write any migration code.

## Documentation (authoritative)

The dated specs and plans are **gone**. What they held that still constrains
the code was folded into the two documents below; the rest was build history.
Do not look for `docs/specs/` or `docs/plans/`, and do not recreate them.

Four documents, and **each must be kept up to date as part of every change
that affects what it describes**:

- `docs/architecture.md` — package layout, request flow, storage, the
  gate/fingerprint formulas, data protection, the degradation ladder and the
  correctness invariants. For engineers changing the code. **Read it before
  changing gating, fingerprinting, the wire protocol or the analyzer's step
  order** — it explains why each rule exists, and the reasons are not
  reconstructible from the code.
- `docs/admin-guide.md` — plain language, for anyone not reading Go: install
  and remove, every environment variable, what a
  finding/analysis/template/baseline/cohort is, and how to use the operator
  UI.
- `docs/api/openapi.yaml` — every endpoint at its public prefixed path.
- `docs/api/{threat-events,sizing}-ingest.md` — the two wire contracts the NS8
  modules build against.

Neither prose doc carries agent instructions or a "keep this in sync" notice —
that obligation lives here, in this file, and nowhere else.

A related, separate feature also lives here and is **implemented**. Its wire
contract is `docs/api/threat-events-ingest.md`, which `ns8-crowdsec` builds
against — keep it in step with `internal/threat/sanitize.go`'s drop rules. Server-side fleet-wide CrowdSec ban sharing:
`POST /blocklist/v1/events` in, `GET /blocklist/v1/feed` out. It is **not** part of the
ingest/gate/LLM pipeline above and changes no rule in this section — no LLM call, no
gate, no fingerprint. Treat it as a distinct pipeline — its own binary,
`threatd`, with its own SQLite file — sharing only Traefik, the `authd` forward-auth
cache and the SQLite runtime settings (`internal/platform/sqlitex`); do not use it as
context for changes to bundles, gating or findings, and do not conflate the two when
editing either.

`threatd` does have an ingest queue (`internal/platform/ingestq`, distinct from the
log pipeline's `internal/queue`), but not for the log pipeline's reason: there is no
LLM call here to keep off the request goroutine. `POST /v1/events` sanitizes
synchronously and then queues the write, bounding how many decoded, sanitized
reports can be waiting on the single-writer database at once — the queue exists to
bound concurrency against that single writer, not to hide latency. See "Ingest is
bounded, not serialized" below.

Threat Shield rules that are as load-bearing as the gate's:

- `internal/threat` is **pure**, like `gate`/`fingerprint`/`prompt`, for a sharper
  reason: it decides whether a third party's IP address is stored and published, so a
  bug there is a data-protection incident. Non-public addresses are dropped **at
  ingest**, never merely at read.
- **Local-origin only.** `origin` must be `crowdsec`/`cscli` (a CrowdSec instance)
  or `banip` (a NethSecurity firewall reporting its own banIP blocks) —
  `threat.localOrigins` is the single definition. Re-reporting CrowdSec's
  CAPI/community list would manufacture agreement between systems that never
  independently observed anything, and consensus over manufactured agreement is
  worthless.
- **Every CrowdSec scenario is accepted — never add an allowlist.** There is no
  category map and no known-scenario list; the design's D3 category set was removed
  during implementation. The hub grows continuously and nodes run third-party and local
  collections, so a fixed set silently discards real evidence until someone notices.
  The scenario is trimmed, stripped of control and format characters and capped at
  `threat.MaxScenarioLen`, then stored verbatim and used as the grouping key.
- **Distinct systems, not row count.** Promotion counts `COUNT(DISTINCT system_id)`;
  candidates are therefore grouped down to `system_id` in SQL and folded in Go, because
  per-scenario counts do not sum and `ARRAY_AGG`/`GROUP_CONCAT` are not portable.
  Promotion never depends on scenario agreement, which is why accepting an unfamiliar
  scenario cannot weaken the rule.
- **The allowlist is applied on the consensus pass, not at read**, so adding an
  entry unlists an address on the next pass instead of hiding it. That takes
  **two** steps, and dropping either leaves the claim false: `promote` declines to
  list a covered address, and `Runner.unlist` deletes the live rows a newly added
  entry covers — `ExpireBlocklist` deletes on `expires_at` alone, so nothing else
  would remove an address the fleet had already got published for up to
  `BLOCKLIST_TTL`. `unlist` is keyed on the **live blocklist, not the candidate
  set** (the TTL outlives the observation window, so a listed address usually has
  no candidates left by the time it is exempted) and runs **before** the
  `ListBlocklist` that feeds `Generate`. A malformed allowlist row aborts
  the pass rather than being skipped — skipping fails open. (Fleet egress — an
  earlier, automatic promotion exclusion keyed on each reporter's observed source
  address — was removed as too complex and too easy to get wrong for what it bought;
  the allowlist is now the only promotion exclusion.)
- **No rollup table.** `/stats` counts the retained `threat_events` directly.
  A `threat_daily_stats` rollup recomputed every pass while the prune cut
  mid-day re-rolled the oldest day from what the prune had left, so every day
  past retention described only its last few minutes; it was removed rather
  than fixed. Threat history is therefore `THREAT_EVENT_RETENTION` long. Do
  not reintroduce a rollup without a consumer that needs more history.
- **Ingest is bounded, not serialized.** The database already has exactly one
  writer — `SetMaxOpenConns(1)` plus the store's write mutex, and
  `InsertThreatEvents` already wraps a whole report in one transaction with
  `ON CONFLICT … DO NOTHING` — so `internal/platform/ingestq` in front of
  `POST /v1/events` does not introduce single-writer semantics; those hold
  regardless. What it adds is a bound: without it, a burst of reporters
  produces one blocked goroutine per in-flight request, each holding a
  decoded, sanitized report, all queued on the mutex with no limit and no way
  to shed load. `threat.Sanitize` still runs synchronously in the handler —
  so the `202`'s `dropped` counters stay accurate and the queue only ever
  holds clean events — and only the `InsertThreatEvents`/`RecordIngestCounters`
  write (`api/threat.NewConsumer`) moves behind `Publish`. Past capacity,
  `Publish` returns `ErrFull` and the handler answers `503` for the reporter to
  retry, instead of the process growing until it dies. `stored` and
  `duplicates` are consequently gone from the `202` body — they are
  post-write facts and cannot survive an asynchronous ingest — leaving
  `accepted` and `dropped`. Only a report with **no decisions at all** skips
  the queue; a batch every decision of which was dropped is still queued,
  because `RecordIngestCounters` (now run by the consumer) is what keeps that
  reporter visible on `/systems`, and `InsertThreatEvents` no-ops on an empty
  `Events` slice. A batch dropped from the queue on a crash or a store error
  is **lost, with no compensation**: the `(system_id, attacker_ip, scenario,
  observed_at)` unique index only makes a *duplicate* delivery harmless, and
  the reporter is alert-driven and already advanced its watermark on the
  `202`, so it will not re-send on its own — acceptable only because
  promotion needs three distinct systems and a live attacker keeps
  re-alerting. This is a different queue type from the log pipeline's
  `internal/queue` — no window claim, no idempotency logic, because threat
  events don't need it and rewriting working code for symmetry buys nothing.
- **Reporting needs a subscription; the live feed needs the entitlement.** Every
  machine with a subscription posts to `POST /blocklist/v1/events`, but
  `GET /blocklist/v1/feed` and `POST /blocklist/v1/allowlist-requests` are
  validated against `AUTH_VALIDATE_URL/service/ng-blacklist` — a second Traefik
  `forwardAuth` middleware pointing at `authd`'s `/auth/service/{service}`
  route. `GET /blocklist/v1/basic-feed` needs only the subscription (see
  "The basic feed" below); `allowlist-requests` stays entitled because asking
  for an exemption is part of what the add-on buys — never because only a
  feed consumer can be harmed, which the basic feed made false. A basic-feed
  node with a false positive asks out of band. Three parts of this are load-bearing and none is
  visible from the handlers, which are identical whichever check ran. **The service is part of
  `ForwardAuth`'s cache key**: a node posts events minutes before it polls the
  feed, so keyed on the credential alone the subscription positive would answer
  the entitlement check from cache and the entitlement would never be checked
  for any node that also reports — silently, for exactly the population it
  applies to. **`403` is kept distinct from `401`** the whole way to the node
  (`auth.ErrForbidden`, a flag on the cached negative entry so the outage
  fallback replays the right one): the two send an administrator to opposite
  places, buy the entitlement or fix a credential that is in fact working.
  **The service name is a closed charset, never a list of known entitlements**
  — `cmd/authd` refuses anything outside `[a-z0-9-]` with a 404 and no upstream
  call, because the name becomes a path component of an outbound URL, but a new
  entitlement must stay one line of Traefik config rather than a release of the
  binary. Never narrow event reporting to entitled nodes: promotion is measured
  against three *distinct* systems, and shrinking the reporting pool weakens
  the rule the feed's value rests on.
- **One base URL per client, each with its own entitlement.** NethSecurity
  firewalls call `/blocklist/v1/` and need `ng-blacklist` for the live feed;
  NS8 CrowdSec nodes call `/blocklist/crowdsec/v1/` and need
  `crowdsec-advanced-threat-shield`. Each base URL also serves the basic
  feed, subscription only. Both reach the same threatd handlers and the same
  snapshots — the split is Traefik routers and middlewares only
  (`blocklist-entitled` and
  `blocklist-crowdsec-entitled` in `deploy/traefik/dynamic.yaml.tmpl`), and
  threatd never learns which ran. (`X-Forwarded-Prefix` tells it which base
  URL was called, and it labels download statistics with that and nothing
  else — never an access decision.) A second path rather than a second
  entitlement on one route because `forwardAuth` takes one address and
  NethSecurity's client is not ours to change. Two parts are load-bearing.
  **The CrowdSec events route is a prefix over `/blocklist/crowdsec/v1/`,
  never over `/blocklist/crowdsec/`**: its middleware strips the whole
  `/blocklist/crowdsec`, so a wider prefix would hand any subscriber threatd's
  `/metrics` and `/healthz`. **`blocklist-crowdsec-fence` catches the rest of
  that namespace** at priority 150, strips only `/blocklist` and lets threatd
  404 on `/crowdsec/...`, so nothing under it falls through to `blocklist-ui`
  and its operator BasicAuth. `ns8-crowdsec` must use the `/blocklist/crowdsec/v1/`
  base URL; `docs/api/openapi_test.go` lists the threatd routes once per prefix.
- **The basic feed: subscription only, additions delayed, removals not.**
  `GET /v1/basic-feed` (public `/blocklist/v1/basic-feed` and
  `/blocklist/crowdsec/v1/basic-feed`) is the same list for subscribers
  without the add-on; the entitlement buys the list as it stands now. It
  publishes a live entry only once it has been listed for
  `BLOCKLIST_BASIC_DELAY` (default `48h`): `first_listed_at <=
  blocklist.BasicCutoff(now, delay)`, which is `now - delay`. The delay is
  per address, never an epoch-aligned boundary — that made the real delay
  anywhere from minutes to a day and landed every addition on the whole
  fleet at 00:00 UTC. Three parts are load-bearing.
  **Only additions are delayed**: it is read on every pass, after the same
  expiry and unlisting the full feed is rendered after, so expiry and a newly
  added allowlist entry (`Runner.unlist`) remove an address from both feeds on
  the same pass — holding a wrong entry back would make the free tier keep
  blocking a legitimate address after an operator exempted it. **It is derived
  from `first_listed_at`, never from an in-memory copy**, so a threatd restart
  does not hand every subscriber the full list; a re-promoted entry gets a new
  `first_listed_at` and waits out the whole delay again — which holds only
  because `Run` expires **before** it promotes: the upsert keeps
  `first_listed_at`, so an address back before its expired row was deleted
  would otherwise refresh the dead row and skip the delay
  (`TestRepromotionAfterExpiryRestartsFirstListedAt`). **It has no router
  of its own**: it rides the subscription-only `blocklist-api` /
  `blocklist-crowdsec-api` `PathPrefix` routers on purpose, so it must stay
  out of the entitled routers' exact `Path` list (`/feed`,
  `/allowlist-requests`). `BLOCKLIST_BASIC_DELAY` must be at least `1ms` —
  threatd refuses to start otherwise, since zero would hand out the full feed
  without the entitlement and a sub-millisecond delay truncates to zero;
  `BasicCutoff` fails closed on its own when `Milliseconds()` is not
  positive. The delay is part of `Rule`, hence of the header and
  the `ETag`, so the two feeds never share a tag. **It has its own cap,
  applied after the delay**: `BLOCKLIST_BASIC_MAX_ENTRIES` (at most
  `BLOCKLIST_MAX_ENTRIES`) and its own capped flag, with the delay filter run
  over every live entry of the pass's one `ListBlocklist` read, before the
  cap. Filtering the full feed's already-capped rows
  starved it — the full cap keeps the most recently seen rows, mostly ones
  too new to publish — so the basic feed is a subset of the full one only
  while the full feed is uncapped; never restore that order to win the
  subset back.
- **Never serve blank.** Either feed answers 503 before the first successful
  pass, and a failed pass keeps serving the previous snapshot with its original
  `generated_at`. An empty body means "no threats" to every client that imports it.
- **`X-Forwarded-For` is trusted, but only from a configured proxy address.** This
  reverses the prototype's rule. Traefik now sits in front of every pipeline, so
  `RemoteAddr` is always the proxy — which made `threat.Sanitize`'s
  reporter-own-address check (a decision naming the reporter's own address is
  dropped as a misconfiguration) permanently dead: the address it compared against
  was never the reporter's, it was Traefik's. The header is client-controlled, so it
  is believed only when `RemoteAddr` is inside `TRUSTED_PROXY_CIDRS`, and then only
  its rightmost value. In the deployed shape all six containers (the `embedder` sidecar included) share one podman
  pod and therefore one network namespace, so Traefik's connection to a backend is a
  genuine loopback connection with no NAT in the path — `RemoteAddr` really is
  `127.0.0.1` by construction, not merely by convention, which is what makes the
  default `TRUSTED_PROXY_CIDRS=127.0.0.0/8` correct without a per-deployment value.
  Every pod member, the embedder included, connects from that range and so sits
  inside the trust boundary: a compromised embedder (a third-party server parsing
  log-derived text) could claim any `system_id` on insightsd, threatd and sizingd ingest,
  read their APIs as any `system_id`, read every operator UI's `GET` pages (Traefik's
  BasicAuth is not in that path) and call authd directly — not write through the UI,
  which still needs `ADMIN_API_KEY`. **This is accepted and settled (2026-10-30):
  the embedder stays in the pod.** Do not move it out, narrow `TRUSTED_PROXY_CIDRS`
  around it or raise it as open work; the cost-against-benefit reason is in
  `docs/architecture.md`, next to the trust boundary, with the conditions that
  would reopen it.
- **Nothing is ever allowlisted automatically.** A client request
  (`POST /blocklist/v1/allowlist-requests`) is a ranked review queue entry and nothing else; only
  an explicit admin approval creates an entry. Never add a consensus threshold that
  promotes one. A wrong blocklist entry blocks a legitimate address loudly and expires;
  a wrong allowlist entry exempts an attacker silently and permanently, so the two
  consensus rules are not symmetric however much they look it.
- **The separate admin plane is gone.** `internal/admin`, `ADMIN_LISTEN_ADDR` and
  `X-Admin-Actor` no longer exist. The operator UI's write routes are now the only
  writer, and they exist only when `ADMIN_API_KEY` is set — never a default key.
  Every write authenticates against that key (HTTP Basic; the username is the actor)
  and is recorded in an append-only audit table — which exists because `DELETE`
  destroys the row that would hold the trail — readable on threatd's `/audit` page.
  The actor is not a security control, since anyone holding the key can claim any
  name; say so wherever it is documented.
- **The operator UI's GET-only rule is now GET-plus-an-enumerated-POST-list.** Every
  write route authenticates against `ADMIN_API_KEY` (Basic; the username is the actor)
  and refuses cross-site requests — a browser replays cached Basic credentials
  automatically, so without that check any page could exempt an attacker's address.
  Keep the enumeration in `writableRoutes`, next to the central check. Traefik also
  BasicAuths every operator UI request, using the same `ADMIN_API_KEY` value as the
  htpasswd password. That layer is **additive, not a replacement**: `ADMIN_API_KEY`
  and the cross-site check stay in the app, because Traefik BasicAuth is still Basic
  auth, and a browser replays it on a forged cross-site POST exactly as it would
  replay credentials cached against the app directly.
- **Allowlist prefixes wider than `/24` (v4) or `/48` (v6) are refused, with no
  override.** `0.0.0.0/0` on the allowlist silently disables the whole feed. The
  `force` flag that used to override this is **gone** — from `ParseAllowlistEntry`,
  from the operator UI form and from `POST /blocklist/v1/allowlist-requests`, which now
  applies the floor at request time too since nothing downstream could ever
  approve a wider prefix. Do not reintroduce it: an exemption that broad is
  never what was meant, the one time it is it costs a handful of narrower
  entries, and a flag on a form is one more thing a forged request can carry.
  The floor guards *adding* an exemption, so the paths that merely name one —
  deleting an entry, recording a decision on a request — call
  `threat.NormalizeAllowlistCIDR` instead and skip it.
- **A v4-mapped allowlist prefix is normalised to its v4 form, and an IPv6 zone
  is stripped from any allowlist entry.** `attacker_ip` is stored unmapped and
  unzoned, so `::ffff:203.0.113.0/120` stored verbatim would be an exemption that
  matches nothing — fail-open, the same direction as a dropped row. Normalising
  also measures such a prefix against the right floor: `::ffff:0.0.0.0/96` *is*
  `0.0.0.0/0`, and weighing it against the v6 `/48` let the widest possible
  exemption through.
- **An IPv6 zone is refused at ingest and normalised away on every match.**
  `netip.Prefix.Contains` is false for any address carrying a zone (a prefix has
  none to compare) and `Addr.IsUnspecified` is an equality test against the
  zone-less `::`, so a `%eth0` suffix used to slip every class `publicUnicast`
  catches through `nonPublicPrefixes` or `IsUnspecified` — the 6to4 and NAT64
  prefixes and `fec0::/10` — straight into storage and the published feed, and
  it made *any* allowlist entry unmatchable. `IsPrivate`, `IsLoopback`,
  `IsLinkLocalUnicast` and `IsMulticast` are zone-agnostic, which is why the
  hole was only in the others. `publicUnicast` now rejects a zoned address
  outright (a zone is a local interface scope; it cannot describe a remote
  attacker), and `Sanitize` checks the zone **before** `Unmap`, which silently
  discards the zone of a v4-mapped address — `::ffff:203.0.113.7%eth0` would
  otherwise reach `publicUnicast` as a bare `203.0.113.7`. `Allowlist.Contains`
  and `blocklist.promote` normalise anyway — the second lock, on the side that
  reads addresses back out of the store.
- **Every endpoint must appear in `docs/api/openapi.yaml`**, whose schemas mirror
  `internal/model` field-for-field. `docs/api/openapi_test.go` fails the build on a
  missing or stale path. The operator UI is deliberately not documented there.

A **third** separate pipeline also lives here and is **implemented
server-side**. Its wire contract is `docs/api/sizing-ingest.md`, which
`ns8-core` builds against — keep it in step with
`internal/sizing/sanitize.go`'s drop rules. NS8 cluster leaders post one complete-UTC-day workload and performance
report per cluster; the server scores each node, folds a multi-day verdict, and
publishes cohort hardware baselines. `POST /sizing/v1/reports` in, three operator
UI pages out. It is its own binary, `sizingd`, with its own SQLite file, sharing
only Traefik, the `authd` forward-auth cache, the SQLite runtime settings
(`internal/platform/sqlitex`) and `model.ModuleFamily` — deliberately, because
that is already the single definition of module identity and a second one
would eventually disagree. **No LLM call, no gate, no fingerprint, no queue.**
Do not use it as context for changes to bundles, gating or findings.

Fleet-sizing rules that are as load-bearing as the gate's:

- `internal/sizing` is **pure**, for both of the reasons `threat` and `gate`
  are: it decides what a report is allowed to store (per-customer commercial
  data, derived from metrics that carry identifying labels) *and* it holds the
  whole `pressure` formula. It imports `threat.CleanText` rather than declaring
  a second free-text sanitizer; that is the only edge between the two pure
  packages.
- **`pressure` is computed server-side only.** Scoring at the edge would make
  every node an uncoordinated second implementation of the formula, and then a
  threshold recalibration would need the fleet's cooperation instead of one
  recompute pass.
- **Workload metrics are an open `string → number` map, and "number" is the
  entire privacy control.** Open vocabulary for the same reason Threat Shield
  accepts every scenario — the NS8 module set grows continuously, and a typed
  column per product silently discards every new product's metric until a
  server release. Numbers-only because an FQDN, an IP address, a hostname or a
  DMI serial cannot be encoded in a float, which is stronger than any field
  blocklist somebody has to maintain. Caps bound *shape*, never vocabulary, and
  truncate rather than reject. **Never add a metric allowlist or a family
  allowlist.**
- **A day is an absolute fact.** `day` is sent explicitly and every value in it
  is computed over `[day 00:00 UTC, day+1 00:00 UTC)`, never a relative
  `[24h]`. That is what makes the reporter's three daily sends byte-identical
  restatements, so measurement rows **recompute** and redelivery is free. A
  `day` outside `[today-15, today-1]` is rejected. `sizing_ingest_daily` is the
  one sizing table that **accumulates**; the DDL comments say which is which,
  because mixing them would be silent.
- **Absent is not zero.** Every measurement column is nullable and `NULL` means
  "not measured"; a zero says "measured, and fine". A missing input makes its
  penalty term absent, and the coverage gate (`metrics_present`,
  `sample_coverage < 0.80`, `cpu_cores < 1`, `mem_total_bytes <= 0`) yields
  `pressure = NULL` rather than a clamp — a node off for eighteen hours is not
  a low-pressure node, and a score from missing data is worse than no score.
- **Never a 24-hour max; a duration or a high percentile.** A max of a 5-minute
  average cannot tell a 25-minute nightly backup (1.7 % of the day) from a node
  starved for seven hours (30 %). This is the same failure the log gate suffered
  and was fixed for.
- **Pressure reasons carry no computed values**, exactly like gate reasons, and
  any rollup over them must be time-bounded for the same reason.
- **`pressure_version` is recomputed, unlike `fingerprint.Version`**, and the
  divergence is deliberate: a fingerprint is an identity and must change
  visibly, while `pressure` is a derived analytic over inputs stored as
  first-class columns — leaving 100 days of mixed-definition scores would make
  every trailing verdict wrong and every cohort statistic incomparable. Step 1
  of the pass recomputes stale rows, and it must run **before** cohorts are
  built.
- **Censoring, not health, is the only exclusion from demand estimation.** An
  undersized node's memory demand is capped by the memory it has, which is
  systematic bias rather than noise; such nodes are excluded from the
  percentiles and **published as `censored_nodes`**. Do not exclude disk-bound
  or otherwise "unhealthy" nodes: "what a healthy node uses", derived by
  deleting the unhealthy ones, is survivorship bias with extra steps.
- **Two-stage aggregation, and the floor counts distinct `system_id`.** Reduce
  each node to the p90 across its daily values first (p90, not the median: a
  28-day window holds eight weekend days on which a business workload is idle),
  then take percentiles across nodes. The floor counts distinct clusters, the
  same rule and reason as Threat Shield's promotion, and a cohort that falls
  below it is **deleted**, mirroring `ExpireBlocklist`.
- **Ignorability is keyed on ubiquity, not weight.** `sizing.platformFamilies`
  appears exactly once and lists the families a node runs because it is an NS8
  cluster (`loki`, `ldapproxy`, `metrics`, `crowdsec`, `traefik`, the account
  provider, and `nethvoice-proxy` as a module implied by another) — never as a
  weight inside a published number, which would be circular. It is **derived**
  (`IsPlatform(family, workload)`) because samba has two roles: the account
  provider, and a file server once shares exist — a workload distinction, not a
  family one. It is also the only reader of a stored workload value: nothing
  else in the pass looks at one. This replaced a lite/medium/heavy prior that
  treated "lite" as ignorable, which asked the wrong question and made
  `family_solo` unreachable: `loki` is on every cluster and was classed heavy,
  so every node had at least two non-ignorable families and no node was ever
  solo for anything — zero `family_solo` rows had ever published. Never key
  this on weight again, and never let an unlisted family default to ignorable.
- **A solo number includes the platform modules' cost**, because every node it
  was measured from was running them. Say so wherever one is shown (the
  `/cohorts` caption does); an unqualified "module X costs Y" overstates the
  measurement. It is still the useful reading — nobody deploys NS8 without them.
- **Roll up before pruning.** `RollupSizingMonthly` must precede
  `PruneSizingDaily`, or the dropped day loses its history permanently.
- **Two published cohort kinds, and no third.** `family_solo` (the only one
  quotable as a recommendation) and `family` (co-tenanted, context only). A
  `profile` keying over the sorted non-platform family list and a workload
  t-shirt-size table both shipped and were **removed**: the profile long tail
  never cleared the floor by design, and neither artifact had a consumer, so
  between them they cost ~350 lines and two more concepts for nothing. Do not
  reintroduce either without a consumer that needs it. Deleting `family_solo`
  was considered when it turned out to be publishing nothing and rejected: it
  is the only output of this pipeline that answers the question the pipeline
  exists for, and the cause was a fixable classification bug, not the idea.
- **No ridge, no k-means.** Ridge shrinkage destroys the interpretation of a
  coefficient as "the cost of module X", which is the entire product, and does
  nothing about censoring; k-means is not deterministic run to run, and a number
  published to customers must not change without the data changing. If a
  regression ever ships it must be non-negative least squares on the uncensored
  subset, labelled as an estimate distinct from the measured percentiles.
- **The operator UI renames, the code does not.** `pressure`, `axis`, `cohort`
  and `censored` are the stored names and stay; the two sizing pages translate
  them (`axisLabel`, "Capped", "Nodes running only this module") because a page
  that prints `io` and `censored` at an operator is not documentation. Page
  descriptions are one or two plain sentences — the reasoning behind a rule
  lives in the Go doc comments and in `docs/architecture.md`, never as an essay
  on the page.

## Review grouping rules

Similar finding classes are grouped on `/review` with a local embedding model,
and the decision a group already carries is suggested. Advice only; load-bearing
rules (reasons in `docs/architecture.md` § "Grouping and suggested decisions"):

- **Embed the evidence, never the model's title/summary.** `grouping.Text` is
  modules plus cited evidence, cut to 1500 **bytes** on a rune boundary.
- **Group by anchor, not nearest member** — nearest-member chaining drifts.
- **A grouping suggestion is never applied without an operator POST.** The
  grouping pass writes only `class_groups`, never
  `finding_classes`/`class_decisions`, and nothing here is read by
  `OpenFindings`, the prompt, the fingerprint or the gate. The automatic
  decisions below are the one deliberate exception, in their own pass.
- **Only a person's decision votes.** A class whose newest visibility
  decision has an automatic actor sizes its group but never feeds
  "Suggested: …" — else an unsure class would show the API's answer and an
  operator accepting it would make it a person's precedent.
- **Never mix embedding models.** Every row records the model the sidecar
  reports; anchors are read per model; another model's row is re-embedded.
- **Embeddings are not for the gate's line similarity**: one changed word
  barely moves a long line's vector (`in` vs `out` scored 1.000).
- **Degrades, never fails**: off with `EMBED_URL` empty; sidecar down means no
  new groups and nothing else changes.

## Automatic decision rules

`internal/classdecide` (with pure `internal/decide` and the
`internal/decisions` client) decides pending classes when
`DECISIONS_API_KEY` is set: security-tagged ones go to `customer` in code
(actor `security-rule`), the rest are asked of the OpenAI Decisions API and
applied at `confidence >= DECISIONS_MIN_CONFIDENCE` (actor `decisions-api`).
It shipped after its blind test failed the bar, on rewritten rules with no
blind result. Load-bearing rules (reasons in `docs/architecture.md` §
"Automatic decisions"):

- **Applied without a POST, on purpose** — the operator's call. insightsd
  refuses to start with `DECISIONS_API_KEY` set and `ADMIN_API_KEY` empty,
  since nobody could undo a delivery.
- **Asked once per `(RulesVersion, DECISIONS_MODEL)`.** Any ask row,
  `unsure` and `failed` included, excludes the class until either changes, or until the ask row is pruned
  after `ANALYSIS_RETENTION` (default 90 days), when a still-pending class is asked again.
  A decided class is never re-decided.
- **Unsure stays pending and blind.** Never show the API's guess on
  `/review`: the operator's later decision is the only measurement the
  rewritten rules get.
- **Precedents and group hints come from people only** —
  `logsstore.IsAutomaticActor` is the one list, applied to the class's
  newest visibility decision. The API must never learn from its own
  answers. The UI refuses writes (403) from those two usernames.
- **The operator wins the race.** Every automatic write is pending-guarded in
  the same transaction (`decidePending`); a lost race is stored `late`.
- **`RulesVersion` is bumped with `rules.md`**, like `prompt.Version`: a
  code constant, never config. `TestRulesFileChangeNeedsVersionBump` pins
  the file's hash. Keep the question text byte-for-byte unless the change is
  deliberate — it is what was measured.
- **Visibility only.** Never severity, the security tag, `doc_ref` or
  wording.
- **Errors are not answers.** 401/403/404 and 429/5xx/transport end the
  pass recording nothing; any other 4xx, an unparseable answer or a refusal
  is recorded `failed`, so one class cannot block the oldest-first queue.
- **Spend is outside `LLM_DAILY_SPEND_CAP_USD`** (it would narrow the gate);
  it lives in `class_decision_asks`, shown on `/cost`, pruned with
  `ANALYSIS_RETENTION`.

## Current state

The log pipeline does a full round trip — authenticated ingest → queue → gate →
LLM → fingerprint → read API. Know what is **not** built, and what was decided
against, before assuming a bug:

| Area | Built | Not built / decided otherwise |
|---|---|---|
| Ingest → analysis | asynchronous: `internal/queue`, an in-memory bounded channel — this is the permanent design | same |
| Auth | moved to the proxy: `cmd/authd` is a caching forward-auth service (`internal/platform/auth.ForwardAuth`) that Traefik calls as a `forwardAuth` middleware — forwards to `AUTH_VALIDATE_URL` (default `https://my.nethesis.it/auth`), TTL cache keyed on `HMAC(pepper, service+NUL+cred)`, fail-closed 503. A second route, `GET /auth/service/{service}`, adds a named entitlement check against `<base>/service/<name>` and answers 403 rather than 401 when the credential is valid but unentitled — this is the permanent design. Each pipeline no longer validates a credential itself: it reads `system_id` from the already-forwarded Basic username via `httpx.SystemID`, trusting it only when the request arrived from `TRUSTED_PROXY_CIDRS` — that check is the whole security boundary, so a pipeline reached directly (bypassing authd/Traefik) accepts any password | same |
| Schema | `CREATE TABLE IF NOT EXISTS` in each pipeline's `store.Init` — **this is now the permanent design**. `golang-migrate` was built and discarded with Postgres (see Backends) |
| Backends | SQLite only, one file per pipeline — three databases (logs, threat, sizing), nothing shared | **Postgres was dropped as a goal** 2026-09-10. There is no `pgStore` and none is planned; the per-pipeline `Store` interfaces stay because each consumer's narrow interface is what makes the tests run with nothing running, not because a second backend is coming |
| Cost control | `gate` plus `internal/budget`: `LLM_MAX_CONCURRENCY`, per-system daily call cap, `LLM_DAILY_SPEND_CAP_USD` (`gate.SystemState.SecurityOnly` is the degrade hook) | same |
| Missing packages | — | `ingest` (rate limit, full §5.4 validation). `maint` is now **built** — `internal/maint` prunes `system_templates`, `findings`, undecided `finding_classes`, `analyses` and `system_nodes` on a periodic pass in `insightsd`. **`version` was considered and dropped** 2026-09-10: the image's `org.opencontainers.image.revision` label already answers "what is running", and wiring a version var through four binaries, two build files and three `/status` pages buys nothing on top of it |
| Tooling | built: `Makefile`, `.golangci.yml`, `.github/workflows/ci.yml`, `scripts/check-license-headers.sh` | — |
| Operator UI | three separate dashboards, `internal/ui/{logs,threat,sizing}` on shared `internal/ui/chrome`, one per binary at `/logs`, `/blocklist`, `/sizing`, each off unless that binary's `UI_LISTEN_ADDR` is set. `GET` is unauthenticated and fleet-wide at the app layer, so bind it to loopback (a wider bind warns, never refuses) when not fronted by Traefik; in the deployed shape Traefik's BasicAuth (`ADMIN_API_KEY` as the htpasswd password) is what actually stands between it and the internet. threatd's and insightsd's enumerated `POST` routes (allowlist changes; finding-class review decisions) additionally authenticate against `ADMIN_API_KEY` inside the app — that check and the cross-site check stay even behind Traefik's BasicAuth, since both are Basic auth and a browser replays either the same way. Backed by the cross-system read methods in `internal/store/{logs,threat,sizing}/ui.go` | a *consumer* dashboard is a non-goal; these three are not that |
| Review | built per **finding class**: `fingerprint.Class` (the fingerprint without `system_id`), `findings.class_key`, `finding_classes` (visibility `pending`/`customer`/`operator`/`dismissed`, `security` tag, `severity_override`, `doc_ref`, `first_prompt_version`) and append-only `class_decisions`, in `internal/store/logs/{classes,review}.go`. The system alone decides when to pay. `ListFindings` returns only findings whose class is `visibility = customer` — **pending is withheld, security included** (with `DECISIONS_API_KEY` set the security rule delivers a tagged pending class within a pass; see § Automatic decision rules): security is a tag (seeded from the edge's category on first sight, never reset by recurrence, operator-editable, returned as `Finding.security`), and the gate's security condition is cost, not visibility. It applies `severity_override`/`doc_ref` and the class wording (`class_texts`: title/summary/suggested action seeded by the class's first finding, operator-editable, blank restores the seed) there and only there (`OpenFindings` joins neither table). `dismissed` hides a class from every view, operator ones included, but is **hidden, not dropped**: its findings still upsert and `OpenFindings` still returns them, so it never reaches the prompt and saves no money. Three review routes on `ui/logs` (decide/group/bulk) in `writableRoutes` — `decide` is the class dialog's one form carrying visibility, security, severity, doc-ref and wording together — one `class_decisions` row per changed field, `/review`, `/review/stats` per `first_prompt_version`, `/review/audit`; maint prunes an undecided class once no retained finding names it. A decision applies to the whole class on every system, including systems that raise it later. **Grouping is built**: `internal/{grouping,embed,classgroup}`, `class_groups`, a bge-small llama.cpp sidecar (`deploy/quadlet/embedder.container`, `EMBED_URL`/`REVIEW_GROUP_SIMILARITY`/`GROUP_INTERVAL`), `/review` shows "group of N" and "Suggested: …", `?group=<anchor>` is a GET view of one group and only `POST /review/group` decides its pending classes. See § Review grouping rules above and `docs/architecture.md` § "Grouping and suggested decisions". **Automatic decisions are built**: `internal/{decide,decisions,classdecide}`, `class_decision_asks`, `internal/store/logs/decisions.go`, `DECISIONS_*`, a `/review/stats` table per rules version and model and `review` rows on `/cost` — § Automatic decision rules | per-finding (per-system) decisions, deliberately — a decision is per class. Trigger ignore, merge and trigger visibility were removed 2026-09-25; the **trigger memory** itself (`internal/trigger`, `system_triggers`, `trigger_key`, `TRIGGER_REUSE_WINDOW`, `trigger_hit`) was removed 2026-10-08 with the volume condition, because every reuse it ever made was a volume-only window and a novelty trigger cannot recur once its templates are recorded |
| Allowlist management | built: `POST /blocklist/v1/allowlist-requests`, write routes in `internal/ui/threat` (add/delete allowlist, approve/reject a request) gated on `ADMIN_API_KEY`, an append-only audit table read on threatd's `/audit` page. `internal/admin` and `ADMIN_LISTEN_ADDR` no longer exist | cross-org scoping once auth returns a tenant |
| Fleet sizing | built server-side: `internal/sizing` (pure), `internal/store/sizing/{store.go,ui.go}`, `internal/api/sizing/{api.go,sizing.go}`, `internal/baseline`, three UI pages (`/`, `/cohorts`, `/status`) on `cmd/sizingd`. Single-instance only — the cohort pass takes no distributed lock. The `ns8-core` cluster reporter is **not** built | the reporter; `webtop` / `imapsync` `get-facts`; calibrated thresholds once ~30 days of fleet data exist |
| Threat Shield | built: `internal/threat` (pure), `internal/store/threat/{store.go,ui.go,allowlist.go}`, `internal/blocklist`, `internal/api/threat/{api.go,threat.go,allowlist.go}`, eight UI pages including `/audit` and `/downloads`, on `cmd/threatd`. Two feeds from one pass: `/v1/feed` (entitlement) and `/v1/basic-feed` (subscription; each new entry `BLOCKLIST_BASIC_DELAY` late). Feed polls are counted in memory per day/feed/client/system, with each machine's last address and time (`blocklist.Downloads`), and flushed on each pass into the accumulating `threat_feed_downloads_daily`, shown per day on `/stats` and per machine on `/downloads` — a crash loses at most one pass of counts. The client comes from Traefik's `X-Forwarded-Prefix` and is statistics only — threatd still never learns which entitlement ran. Single-instance only — the consensus pass takes no distributed lock | cross-org promotion (D5) once auth returns a tenant. Multi-instance locking is **not** planned — single-instance is the supported shape |

The prototype's `internal/api` currently carries both ingest and read handlers;
the design splits ingest into `internal/ingest`.

`internal/queue`'s in-memory bounded channel is the permanent queue design, not
a placeholder. The traded risk — a crash drops whatever is buffered, bounded by
`QUEUE_SIZE` — is accepted and documented in spec §3.1/§3.2/§9.4.

## Commands

```bash
go build ./...
go vet ./...
go test ./... -race -count=1

go test ./internal/gate/ -run TestKnownSecurityTemplateAloneNoCall -v  # one package / one test
go test ./internal/prompt/ -update                                    # regenerate prompt goldens
```

Prefer `make check` (license headers + lint + tests), `make test`, `make build`. Lint is `golangci-lint run` with `bodyclose`,
`sqlclosecheck`, `rowserrcheck` and `gosec` enabled — HTTP bodies and DB rows are
where the real leaks are in this codebase.

Manual round trip against a real model (README has the full OpenRouter/NVIDIA
free-tier walkthrough):

```bash
LLM_BASE_URL=https://openrouter.ai/api/v1 LLM_MODEL=nvidia/nemotron-3-ultra-550b-a55b:free \
LLM_API_KEY=<an OpenRouter API key> \
DB_PATH=/tmp/insights.db \
  go run ./cmd/insightsd
curl -u <system_id>:<auth_token> -X POST localhost:9595/v1/bundles -d @bundle.json
curl -u <system_id>:<auth_token> 'localhost:9595/v1/findings?since=0'
```

This runs `insightsd` standalone, with no Traefik and no `authd` in front of
it. `insightsd` no longer validates the credential itself — that moved to
`authd`, which Traefik calls as a `forwardAuth` middleware — so it only checks
that the request came from `TRUSTED_PROXY_CIDRS` (default `127.0.0.0/8`, which
already covers a local `curl`) and reads `system_id` off the Basic username
with **any** password. In the deployed shape these same two calls go to
`https://<host>/logs/v1/bundles` and `https://<host>/logs/v1/findings`, and
`system_id`/`auth_token` are then genuinely checked by `authd` against
`AUTH_VALIDATE_URL` (default `https://my.nethesis.it/auth`).

`scripts/insights-api.sh` wraps the same calls, plus threatd's and sizingd's
(`health`, `findings`, `open`, `post <bundle.json>`, `events`, `feed`,
`allowlist-request`, `raw <path>`); it defaults to `http://localhost`, using
each command's own prefixed path (`/logs`, `/blocklist`) against a
Traefik-fronted deployment.

To inspect what the server stored, add `UI_LISTEN_ADDR=127.0.0.1:9596` and open
the operator UI — findings, the cost ledger with its `gate_reasons`, the gate
rollup, templates, plus queue depth and effective config. It
replaces the old `scripts/insights-sql.sh`, which needed `sqlite3`, root on the
node and the podman volume path (it is still in git history if the deleted
`sql "SELECT …"` escape hatch is ever needed offline).

Environment variables are documented in `docs/admin-guide.md` § Configuration —
do not duplicate that table here.

## Architecture

### Package layering

Four binaries now, one per pipeline plus the shared forward-auth cache, behind
one Traefik proxy:

```
cmd/authd  cmd/insightsd  cmd/threatd  cmd/sizingd    four binaries; authd owns
                                                       no pipeline of its own

internal/platform/auth  httpx  sqlitex   shared: ForwardAuth+cache, HTTP
                                          plumbing (ClientIP, SystemID, Logging,
                                          Healthz), SQLite Open — the only
                                          packages every binary may import

model                       no deps; imported by everything
fingerprint  gate  prompt   PURE — no I/O, no clock beyond an injected now() — logs only
threat                      PURE — the Threat Shield sanitizer and allowlist
sizing                      PURE — the sizing sanitizer, pressure score, cohorts
grouping                    PURE — review grouping text, cosine, anchor and suggestion rules — logs only
decide                      PURE — automatic review decisions: rules, request, response, cost — logs only
llm  queue  budget          logs only; interfaces where I/O is needed
embed  classgroup           logs only; the embedding-sidecar client, and insightsd's grouping pass
decisions  classdecide      logs only; the Decisions API client, and insightsd's decision pass
analyzer                    the bundle pipeline; depends on all of the above
blocklist                   Threat Shield consensus + the served snapshot
baseline                    fleet-sizing cohort pass; same shape as blocklist

store/logs  store/threat  store/sizing   one store package per pipeline, each
                                          its own SQLite file — no combined
                                          `Store` interface any more
api/logs  api/threat  api/sizing         HTTP: ingest + read, per pipeline
ui/chrome                                shared layout, static assets, write
                                          auth, base-path-aware `Link`
ui/logs  ui/threat  ui/sizing            per-pipeline operator dashboard,
                                          off by default
```

Each pipeline's binary imports exactly one of `store/*`, `api/*` and `ui/*` —
never another pipeline's. Traefik terminates the deploy-configured host, strips
a per-pipeline path prefix, and calls `authd` as a `forwardAuth` middleware
before any pipeline sees a request; `authd` is a thin HTTP shell over
`internal/platform/auth` and owns no store and no UI. Every 401/403 it
answers is one `authd: denied` log line — username only, never any other
part of the `Authorization` header (`claimed_system_id` on a 401), forwarded
method/path/address believed only from `TRUSTED_PROXY_CIDRS` — which
`scripts/feed-denials.sh` reads back from the journal. Denials stay log-only:
no table, no page, no metric label.

`ui/logs`, `ui/threat` and `ui/sizing` sit beside their pipeline's `api`
package, not under it: each depends on its own `store/*` package (through a
local, narrow `Reader`/`Writer` interface) plus `internal/ui/chrome` for
everything shared — layout, static assets, the GET-only-plus-enumerated-POST
discipline, write authentication, base-path-aware link building — and
`internal/platform/httpx` for the request logger and `/healthz`. Nothing under
`ui/*` copies another package's logging handler any more; `httpx.Logging`
removed the reason that copy existed.

The purity of `gate`, `fingerprint`, `prompt`, `threat` and `sizing` is the
point: each holds all the correctness and privacy logic for its concern and is
table-driven-testable with no fixtures. `llm` and every `store/*` package being
interfaces at the consumer is what lets `analyzer_test.go` and each pipeline's
`api`/`ui` tests run end to end with nothing running — there is no longer one
88-method `Store` interface; each consumer declares its own narrow one.

### The analyzer's step order is a correctness requirement

`analyzer.Process` (see `internal/analyzer/analyzer.go`) follows a fixed order and
two of the steps must not move:

1. **Read prior state before writing any.** `KnownTemplates` must be read before
   `UpsertTemplates`, or every template looks known and the gate never fires.
2. **Record templates only after a fully successful analysis.** `record()` is the
   sole caller of `UpsertTemplates`, and it runs only on a
   gated-out bundle or after the LLM call succeeded. If templates were written
   before a failed call, the retry would see them as known, the gate would
   decline, and the anomaly would be lost permanently. There is a test asserting
   exactly this.

Related: on a **transient** LLM error the code calls `RecordAttemptError`, which
deliberately leaves the window *claimable* — otherwise the edge's retry is
rejected as a duplicate and the window is lost. On a **permanent** error
(`llm.HTTPError.Permanent()`) it finalizes the row and closes the window.

### Finding identity is server-computed

`fingerprint.Compute(systemID, modules, evidence, category)` — sha256 over
length-prefixed fields, sorted/deduped lists, `fingerprint.Version` prefix
(currently `"v7"`). Never a `strings.Join`
(a separator is forgeable). Consequences to preserve:

- The LLM cites templates by **ID** (`T1`, `T2`, … from `prompt.TemplateID`); the
  server resolves them via `prompt.ResolveEvidence` and derives evidence text,
  module set and category itself. **No model-authored string ever reaches the
  fingerprint** — an inconsistently worded restatement collapses onto the same
  finding.
- Refusing model-authored text is **not sufficient**: the model still chooses
  which templates to cite. `v1` hashed the whole cited set, so a changing mix of
  GeoIP country codes split one SSH condition into ~160 findings on the dev
  fleet, nearly all at `occurrence_count=1`. `fingerprint.EvidenceKey` hashes
  one derived key instead: normalize the known masking leaks, then key on the
  canonical primary template. **Never key on the `(module_id, priority)`
  bucket again**: `v2`–`v4` did when the cited set shared one, and that
  merged every multi-line finding of a module into one class — six unrelated
  `nethvoice-proxy` problems on the dev fleet, one review decision and one
  customer title. `v5` dropped it; a continuing problem's citation wobble is
  now absorbed by `RefreshFindings` keeping it open and ALREADY KNOWN.
- The analyzer keys a finding on the first cited line (`LessTemplate` order,
  `fingerprint.EvidenceCandidates`) that is **already a class's primary** —
  any visibility, dismissed included — else on `EvidenceKey`, so `{W, X}`
  joins the class `{X}` created on another system. Identity therefore depends
  on what was stored first; accepted because it only joins a class whose line
  the finding cites. `fingerprint` stays pure; the store lookup is
  `ExistingClasses`.
- `model.LessTemplate` is the **single** definition of template order, shared by
  `prompt.SortedTemplates` and `EvidenceKey`. Two orderings that must agree will
  eventually disagree, and then a finding's identity stops matching the evidence
  shown for it.
- Changing the formula changes every existing finding's identity fleet-wide. That
  is a deliberate versioned migration (bump `fingerprint.Version`), never a
  silent re-raise. There is no backfill by design: the bump is what makes the
  change visible.

### Gate = the cost control, not an optimization

`gate.Evaluate` fires the LLM if either: at least `GATE_MIN_NEW_TEMPLATES`
templates are new for this system (`new_templates`); or a security-category
template is **new** (`security_new`). Every decision writes `gate_reasons` into
the `analyses` row, so "why did this cost money" and "why was this missed" are
both answerable from stored data. Ungated, the fleet is ~$16k/month on
`gpt-4o-mini`.

"New" has two refinements, both inside the pure gate. **Near-known is known**
(`GATE_SIMILARITY`, 0.9): an unknown template matching a known one of the same
family position by position, with every differing token identifier-shaped and
never a plain word, does not count — 28% of dev-fleet spend was masking leaks
(SIP call-ids, SRS hashes, attacker usernames). Security templates and
priority 0-2 are never matched. **Back after silence is new**
(`GATE_SILENCE`, 8 days): a known template absent that long counts as novel on
its return. Neither touches fingerprint identity.

**There is no volume condition — do not restore the EWMA form.** `deviation`,
`security_surge`, `truncated_deviating`, `module_baselines`, `EWMA_ALPHA` and
`GATE_TOLERANCE`/`MIN_EXPECTED`/`MIN_OBSERVED` were removed 2026-10-08: a
running average over 15-minute windows remembered about an hour, so it fired in
42% of windows (the same buckets 14 days of 14) for 8% of new findings. The
silence rule keeps the part worth keeping. A future volume signal needs a
time-of-day baseline. The collector still sends `digest`; it is not decoded.

The server never classifies — `category=security` is assigned by the edge and
propagated.

**The security condition is novelty-scoped, and must stay that way.** It used to
fire on the mere presence of a security template. Since the host bucket
(`module_id: ""`, sshd) carries continuous failed-auth traffic on any
internet-facing node, that fired on every window: 352 LLM calls out of 352 on
the dev fleet, zero gated out. It also made spec §9.4's spend-cap degrade path
(`SystemState.SecurityOnly`) cost the same as not degrading. Never restore the
unconditional form.

**Modules with their own pipeline are excluded at ingest**, via
`PIPELINE_EXCLUDE_MODULES` (default `crowdsec`) and
`model.Bundle.ExcludeModules`, applied in `api.handleBundles` before
`queue.Publish`. **Configure the module family, not an instance id.** An entry
matches either an exact `module_id` or its `model.ModuleFamily`, and the family
is the spelling that belongs in configuration: NS8 numbers instances per
cluster, so `crowdsec1` excludes nothing on a node whose instance is
`crowdsec3` — silently, and that node then pays twice for its CrowdSec signal.
The exact-id form stays so one misbehaving instance can be singled out. One
place, so gate, prompt and `system_templates` cannot disagree about scope. The
filter drops from `Templates` **and** `Budget.TruncatedModules` together, so the
prompt's SAMPLING section never names a module whose lines it does not show.

**Services are excluded on a second axis**, `PIPELINE_EXCLUDE_SERVICES`
(default `insights,alert-proxy`) via `model.Bundle.ExcludeServices`. Host
records all carry `module_id: ""`, so the module filter cannot reach them; the
only service dimension on the wire is the `[service]` tag the collector puts on
each masked line (`model.ServiceTag`). This exists because a co-located
deployment analyses its own log output: on the dev machine 452 of 564 host
templates were `insights` lines, 204 of them its own `gate decision` messages,
each new template re-firing the gate that produced it. A line `ServiceTag`
cannot parse is **kept** — failing open toward analysis is the safe direction.
Truncation records have no service dimension and are passed through.

**The service axis is not host-only, and `alert-proxy` is why.** `ServiceTag`
is read off every masked record, whatever its `module_id`, and that is what
makes the second default entry possible: `alert-proxy` runs inside the
`metrics` module, so its lines arrive tagged **and** carrying `metrics1` —
the only module entry that would reach them is the whole `metrics` family,
which would also drop Grafana, Prometheus and node-exporter. It is excluded
because every line it writes is an alert the cluster's monitoring stack
already raised and already delivered: on the dev fleet, 94 templates and ~100
findings ("Swap Memory Alert", "Critical Disk Space Alert", "TLS Certificate
Expiry Alert") that each restate an Alertmanager rule, hours later and less
specifically. Insights is for what monitoring has **no** rule for. Note that
`PIPELINE_EXCLUDE_MODULES=alert-proxy` is a **dead entry** — it matches no
module id and no family — so if you find one in a deployed env file, it never
did anything.

**Gate reasons carry no computed values** — `new_templates` has no count. The
UI's `/gate` rollup groups on the stored string, and embedded numbers made
every window a group of one.

**A gate reason is the trigger, not a description**: `gate.Evaluate` returns
`Call: len(reasons) > 0`, and every analyzer path that stores a non-empty
`gate_reasons` **and an empty `suppressed_by`** also stores `llm_called = 1`.
So "windows" and "LLM calls" are the same number for any reasoned row — never
present them as independent columns. Budget-suppressed windows store **no**
reasons — the gate never ran for them — and `/gate` counts them in its own
**Suppressed** column (`store.GateRow.Suppressed`).
`llm_called` counts *attempts*: the transient-, permanent- and parse-error paths
set it with `cost_micros = 0`. And because reasons are stored as the formula that
produced them spelled them, **any rollup over them must be time-bounded**
(`store.GateRollup(ctx, since)`, default 7 days on `/gate`) — an all-time
grouping mixes eras and is dominated by pre-fix spellings.

### `module_id: ""` is a real bucket

Host-level journal records (`sshd`, `systemd`, `runagent`) carry no `module_id`.
Verified on a live cluster: that stream dominates the security signal. Treat the
empty string as an ordinary module for gating and findings; never
reject or skip it.

## Invariants

These come from the spec's Global Constraints. CI enforces some; the rest are on
you.

**License header on every source file**, above the `package` clause, blank line
after:

```go
// Copyright (C) 2026 Nethesis S.r.l.
// SPDX-License-Identifier: GPL-3.0-or-later
```

`#`-comment form for SQL, YAML, Makefile, shell and Python; `<!-- … -->` for HTML
templates; `/* … */` for CSS. In `internal/ui/chrome/templates/layout.html` the header
sits outside any `{{define}}` block, so it is emitted into the served page
source — that is correct and intended for GPL.

**Vendored third-party files are exempt and must stay exempt.** Anything under
`internal/ui/chrome/static/` that is not ours — today `pico.min.css` and `pico.LICENSE`
(Pico CSS v2.1.1, MIT) — keeps its own upstream copyright and permission notice
byte-for-byte and must **never** receive the Nethesis GPL header: we did not
write them, and MIT requires the original notice ship intact. MIT is
GPL-3.0-compatible, so combining is fine; misattributing is not.

`scripts/check-license-headers.sh` fails the build on any miss, and asserts the
vendored Pico files do **not** carry our SPDX line — the exemption is enforced
in both directions, so nobody can "fix" them into a misattribution.

**Schema portability** — Postgres was dropped as a goal on 2026-09-10, so these
four rules are no longer load-bearing. **Keep following them anyway**: the whole
schema already satisfies them, they cost nothing to obey in new code, and
rewriting working DDL to `AUTOINCREMENT` or `INSERT OR REPLACE` would be a large
diff that buys nothing. They are conventions now, not portability requirements:

- IDs generated in Go as ULID. Never `AUTOINCREMENT` / `SERIAL`.
- Timestamps as `INTEGER` unix-millis. Never native date types.
- `ON CONFLICT … DO UPDATE` only. Never `INSERT OR REPLACE`.
- JSON as `TEXT`, parsed in Go. No `jsonb`, no SQLite `json1`.

**SQLite runtime**: WAL, `busy_timeout=5000`, one writer connection
(`SetMaxOpenConns(1)`) plus a mutex serializing writes (the spec says "single writer
goroutine"; a mutex gives the same guarantee with no lifecycle to leak). A store may
also open a `query_only` read pool (`sqlitex.OpenWithReaders`, read through
`DB.R()`; threatd: 2 connections), because a read on the writer's connection stalls
every write behind it. Every write, and every read that must be atomic with a write,
stays on the writer.

**LLM calls**: strict `response_format: json_schema` with `strict: true`, and
**never send a `temperature` field** — some providers reject any non-default value
outright. `prompt.Version` is a code constant, never configuration, so it cannot
drift from the prompt it stamps.

**Secrets and data protection**: `LLM_API_KEY` / `AUTH_PEPPER` come from the
environment only, are never written to the DB and never logged (the request logger
must never touch the `Authorization` header). Raw `samples` live only in the
bundle in flight and are **never** persisted.

**Determinism**: identical bundle input must produce byte-identical prompts.
Templates sorted `(module_id, priority, template)`. Gate reasons are appended
in a fixed order for the same reason.

**Findings ordering**: severity-descending (`critical > high > medium > low`), then
`last_seen` descending — `model.SortFindings`.

**Idempotency**: `(system_id, window_start)` is the key. A duplicate window is a
successful no-op, not an error.

## Testing expectations

- `gate` and `fingerprint`: table-driven, every condition alone and in
  combination; truncation alone never firing; the similarity rule refusing a
  changed word, a short line, another family, a security template and priority
  0-2; the silence rule at both sides of `GATE_SILENCE`; fingerprint stability under evidence reordering and distinctness
  across systems/modules/categories.
- `prompt`: golden files proving byte-identical output for identical input.
- `analyzer`: stub `llm`, temp-file SQLite. The load-bearing cases are — gated-out
  bundle writes an `analyses` row and never calls the LLM; recurrence bumps
  `occurrence_count` without inserting; absence past `STALE_AFTER` marks stale and
  later recurrence reopens with `reopened_at`; a finding whose lines keep
  arriving stays open and in ALREADY KNOWN with no LLM call
  (`TestContinuingProblemStaysKnownToTheModel` — `RefreshFindings` must run
  before the prompt is rendered); an LLM failure leaves templates
  unrecorded so the retry still sees them as novel.
- `threat`: the deepest table in the repo, because a bug here is a data-protection
  incident — every IP class (RFC1918, CGNAT, IMDS, multicast, IPv6 ULA, IPv6
  site-local, loopback, unspecified, benchmark, IPv4-mapped, `0.0.0.0/8`,
  `192.0.0.0/24`, `240.0.0.0/4` with broadcast, 6to4 and NAT64 — the two
  prefixes embedding an IPv4 address verbatim — and the reporter's own
  address), **each zoned as well as bare** (`fec0::1%eth0`, `::%eth0`,
  `2002:c0a8:0101::1%eth0`), with `2001:db8::1%eth0` and
  `::ffff:203.0.113.7%eth0` as the isolating cases: each bare form is an
  address this sanitizer keeps, so only the zone rule can drop it. Documentation ranges *kept*, CAPI-origin rejection, non-`ban`/non-`Ip`, unparseable and future
  timestamps, the metadata allowlist, in-batch duplicate collapse, and the cap
  truncating rather than rejecting. Plus `TestSanitizeAcceptsEveryScenario`, which
  is the executable form of "never add a scenario allowlist".
- class review:
  `TestFindingClassIgnoresSystem`, `TestSecurityFindingsWaitForReview`,
  `TestSecurityTagReachesTheReadAPI`, `TestSecurityTagSurvivesRecurrence`,
  `TestDecisionsNeverReachThePrompt`,
  `TestOperatorOnlyFindingsNeverReachTheReadAPI`,
  `TestSeverityOverrideIsAppliedOnlyWhenReadForTheCustomer`,
  `TestClassDecisionIsAudited`, `TestVisibilityNeverReturnsToPending`,
  `TestDismissedFindingsNeverReachTheReadAPI`,
  `TestSecurityClassesCanBeDismissed`, `TestDismissedClassKeepsItsFindings`,
  `TestDismissedClassesLeaveTheQueue`,
  `TestListAllFindingsHidesDismissedClasses`,
  `TestRulesFileChangeNeedsVersionBump`, `TestOperatorWinsTheRace`,
  `TestUnsureDecisionStaysPending`, `TestPrecedentsExcludeAutomaticDecisions`,
  `TestGroupSuggestionIgnoresAutomaticDecisions`,
  `TestAutomaticActorCannotSignIn`, `TestSecurityClassIsDeliveredWithoutAsking`,
  `TestCandidatesWithGroupingNeedAVector` and `TestFailedClassDoesNotBlockQueue` are
  named so deleting one is visible.
- `sizing`: table-driven, no fixtures. `TestSanitizeAcceptsEveryMetricKey` and
  `TestSanitizeRejectsEveryNonNumericValue` are the executable form of the
  open-vocabulary and privacy rules, following the
  `TestSanitizeAcceptsEveryScenario` precedent. Every penalty term at `x < x0`,
  `x == x0`, mid-ramp, `x == x1`, `x > x1` and absent; a fully idle node scores
  `pressure == 0` (the direction test); the coverage gate yields `NULL` rather
  than a division; the day window at both edges; a malformed node dropped and
  counted while its siblings store; the verdict's main cause is the most
  frequent one and is stable across repeated runs, because it folds a map.
- `baseline`: temp-file SQLite, not a mock — the exclusions *are* the SQL and
  the folding. 19 distinct systems publishes nothing and 20 does; one system
  with 40 nodes does not; a cohort below the floor is deleted rather than left
  stale; a censored-heavy cohort publishes with `censored_nodes` set; a
  `pressure_version` bump recomputes before cohorts are built. The housekeeping
  order and its failure handling use a recording fake, because what is under
  test is the order of the calls.
- `blocklist`: temp-file SQLite, not a mock — the grouping *is* the SQL. Boundary
  fixtures: 2 distinct systems does not promote and 3 does; one system reporting
  three times does not; one system across two categories is still one system;
  allowlisted addresses never promote; `expires_at` refreshes while `first_listed_at`
  holds; a failed pass keeps the previous snapshot.

## Conventions

- [Conventional Commits](https://www.conventionalcommits.org/) for every commit.
- **Never put an issue reference in an individual commit message.** Issue refs go
  in the merge/squash commit body only.
- This is a dev project, work and commit on main. 
- GPL-3.0-or-later

## Dev machine

There is no dedicated dev machine documented here any more, and no runbook for
one. Use the `accessing-nethserver-test-vps` skill when a NethServer test node
is needed.

If you do work on a shared live NS8 cluster: never restart another module's
services, and bind containers to high ports.
