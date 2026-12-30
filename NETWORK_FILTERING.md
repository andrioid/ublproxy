# Shared network filtering

Issue #41 adds administrator-owned network settings alongside deployment sources.
Personal rules and subscriptions remain owned by their account. Administrators
also retain those personal settings. Deployment and portal rules share one
network layer; personal precedence and existing `$important` behavior remain.
HTTPS passthrough ends inspection at the connection boundary, so path rules
cannot affect an already encrypted tunnel. DNS follows whole-host rules only.

## Persistence and history

Network settings are a versioned configuration document in SQLite, independent
of credentials. Network API edits carry `revision`; stale edits return 409.
Settings and their append-only history entry commit in one transaction. History
retains the actor's full credential ID, UTC time, action and previous/new values
indefinitely. It is admin-only and contains no downloaded list bodies. Manual
refresh cache publication and its outcome history also commit together. There
is no automatic rollback: inspect old values and submit a normal reviewed edit
against the current revision.

Existing databases receive no onboarding offer. A new database starts with a
pending offer for the first account only. Choosing none, deferring or completing
the offer is persisted; none of those actions enables any list automatically.

## Loading and source identity

An immutable network snapshot combines configured deployment sources, enabled
portal subscriptions, custom rules and per-source exclusions. Downloads happen
outside publication locks. A generation and saved-revision check reject obsolete
rebuilds. Until publication succeeds, traffic retains the previous snapshot;
the API reports saved and applied revisions separately. Personal cached rules
are not invalidated by network refreshes.

The Network page has an explicit Reload settings action to inspect completion
without discarding a local rule draft. The shared visual contract is defined
in [PORTAL.md](PORTAL.md#brand-design).

List-entry identity is the source string plus original rule text with leading
and trailing whitespace removed. Line order is not identity. Identical entries
within the same source are all disabled together; another source can still
supply the same filter. Hosts-file text is retained even though the matcher uses
a synthetic hostname pattern. Conditional directives are evaluated before
entries are catalogued or excluded. Exclusions survive refresh and restart;
entries absent from a successfully read source are reported as missing. Removing
the last source reference clears its exclusions while retaining history.
Deployment-source removal is reconciled at startup and recorded as a deployment
change. Pausing a subscription retains its exclusions.

## Downloads

Portal subscriptions accept public HTTP(S) URLs without embedded credentials.
Redirects receive the same validation. At connection time all DNS answers must
be public, and the transport dials a checked IP directly; it does not use an
environment proxy or perform a second unchecked resolution. TLS certificates
remain verified. Private, reserved, local and translation address ranges are
rejected. Configure LAN sources through `--blocklist` instead.

Public-only downloads use their own cache namespace so an unrestricted personal
or deployment download cannot seed their cached contents. A source also supplied
through deployment is loaded using deployment compatibility rules, with both
origins visible. Downloads retain the existing five-second timeout, 50 MiB body
limit, full scanner validation, last-good fallback and generation/revision
protection. Unsupported individual filter syntax remains tolerated.

Manual refresh records include previous cache timestamps/revisions and new
outcomes. The latest manual outcome is persisted separately for each source and
shown alongside the applied source status, so a failed refresh remains visible
after reloading or restarting. Rebuilding after a manual refresh uses its cached
results and does not issue an unrecorded second download.

## API

Every endpoint below requires a bearer session belonging to a current admin.
Personal `/api/rules` and `/api/subscriptions` endpoints retain their meaning.

- `GET /api/network`: saved configuration, source origins/status, applied
  revision and whether to offer first-run subscription selection.
- `GET /api/network/entries?source=...&query=...&after=...`: up to 100 original
  entries from the applied source catalog; `next` is a text cursor. Paused or
  unavailable sources cannot be searched until loaded. Disabled entries remain
  in the catalog so they can be restored.
- `POST /api/network/rules`: `revision`, `rule`, optional `domain`, `enabled`.
- `PATCH /api/network/rules/{id}`: `revision`, edited fields.
- `DELETE /api/network/rules/{id}`: `revision`.
- `POST /api/network/subscriptions`: `revision`, `url`, `name`, `enabled`.
- `PATCH /api/network/subscriptions/{id}`: `revision`, `enabled`.
- `DELETE /api/network/subscriptions/{id}`: `revision`.
- `POST /api/network/subscriptions/refresh`: `revision`; refreshes enabled remote
  sources, including deployment sources, with per-source results.
- `POST` / `DELETE /api/network/exclusions`: `revision`, `source`, `rule` using
  the original entry text. Creating an exclusion requires a verified source.
- `GET /api/network/history?before={id}`: up to 100 newest entries before the
  cursor, or the latest page when omitted.
- `PATCH /api/network/onboarding`: `revision`, `onboarding` set to `skipped`,
  `deferred` or `complete`.
- `POST /api/network/draft`: activity `entryId`, explicit `scope` (`personal` or
  `network`), `action` (`allow`, `block`, `disable`); disabling also requires
  `source` and original `text`. Returns a draft and effect explanation, saves
  nothing. Expired activity or an unavailable source target must be reloaded.

URL drafts match the exact URL path with any query values, omitting query values
and URL credentials. Host-only events produce broader whole-host drafts. The
review explains subdomains, query widening and passthrough effects. Activity
carries provenance captured by the deciding rule snapshot; truncated summaries
or fabricated display patterns are never valid disable targets.

Verified custom network rules are paused by their stable ID through the normal
rule edit endpoint. A source exclusion cannot target a custom rule or another
person's personal rule. Allowed HTTP and DNS decisions also enter the existing
in-memory activity buffer so they can initiate reviewed blocking drafts.

## Verification

Go regressions cover source identity, rules, permissions, first-run migration,
history atomicity and immutability, public fetch destinations, source removal,
and stale network rebuilds. Portal tests execute shipped handlers with synthetic
DOM/fetch boundaries. Run `node --test static/*.test.mjs` and the strict
requirements checker alongside `go test ./...` and `go test -race ./...`.
If Go temporary output is inside the module, use a hidden directory such as
`TMPDIR="$PWD/tmp/.go-tmp"` so package discovery cannot include leftover compiler
sources after an interrupted build.

`scripts/network-review.mjs` runs Chromium against synthetic local templates and
API fixtures at 1280, 390 and 320 CSS pixels. It checks page overflow, explicit
scope, draft review, preserved failed edits, first-run non-selection and ordinary
user denial. Screenshots, accessibility trees and a summary stay under
`tmp/network-review/`; browser profiles also stay under a short relative `tmp/`
path to avoid Unix socket-length limits in nested worktrees. Use the same `PLAYWRIGHT_MODULE` and
`CHROMIUM_EXECUTABLE` overrides described in PORTAL.md. These fixtures never
contact subscription hosts or use real browsing data. Physical phones, other
browser engines and screen-reader testing remain manual review gaps.

## Compatibility with updated main

The stack base is issue #45, so main's merged HTTP/2 and QUIC changes (#43/#44)
are checked separately in a combined tree under `tmp/`; their commits are not
included in this PR's stack diff. The only prospective conflict is `connect.go`,
where main replaces the old HTTP/1.1 request loop with its shared `net/http`
server. Retain main's `proxyTLSRequests` implementation and its call signatures,
while retaining this change's host decision and actual passthrough provenance
in `handleConnect`. Request filtering and source attribution then use the shared
`handleHTTP` path. Preserve main's verified TLS, canonical destination routing,
streaming and cancellation behavior.

`network_http2_integration_test.go` uses the `network_main` build tag because it
depends on the HTTP/2 fixtures that are not in the #45 base. In the combined tree,
run `go test -tags network_main -race ./... -count=1 -timeout=240s`. Its eight
mode/hop combinations verify original-source attribution for URL and response
header blocks, live exclusions on the same connection, personal precedence,
guest isolation and retained personal snapshots. The inherited HTTP/2 protocol,
streaming, TLS, cancellation and upload regressions run in the same full suite.
