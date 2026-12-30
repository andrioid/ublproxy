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

- `GET /api/activity/allowed-hosts`: the independent admin-only recent-host list.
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
  `deferred` or `complete`, and optional selected `subscriptions` (`url`, `name`)
  when completing. Only `pending` or `deferred` can transition. Validation, all
  selected subscriptions, completion and history commit in one revision. A stale
  edit, duplicate or invalid selection changes nothing.
- `POST /api/network/subscriptions/batch`: `revision` and selected `subscriptions`;
  one atomic save for bulk choices outside first-run onboarding.
- `POST /api/network/draft`: activity `entryId`, optional `feed: "allowed-hosts"`, explicit `scope` (`personal` or
  `network`), `action` (`allow`, `block`, `disable`); disabling also requires
  `source` and original `text`. Returns a draft and effect explanation, saves
  nothing. Expired activity or an unavailable source target must be reloaded.

URL drafts match the exact URL path with any query values, omitting query values
and URL credentials. A raw pipe in a URL matches both raw and percent-encoded
representations. A path Allow warns when a host rule can still block CONNECT,
SNI or DNS; it is never silently expanded into a host exception. Host-only events
produce broader whole-host drafts. The
review explains subdomains, query widening and passthrough effects. Activity
carries provenance captured by the deciding rule snapshot; truncated summaries
or fabricated display patterns are never valid disable targets.

Verified custom network rules are paused by their stable ID through the normal
rule edit endpoint. A source exclusion cannot target a custom rule or another
person's personal rule. Allowed traffic never enters that detailed activity
buffer. A separate bounded in-memory list retains only the 200 most recent distinct allowed
destination hostnames, timestamps and server event references, available only
to admins. Repeated hosts update their last-seen timestamp and move to the top
without consuming another slot or evicting unrelated hosts. Only a new distinct
hostname at capacity evicts the least recently seen host. Case and a trailing
dot are normalized before deduplication. Within this in-memory list's lifetime,
retained hosts keep their review ID;
evicted IDs expire and are never reassigned, including when the same host
returns, so a stale draft target cannot silently become another host.
HTTP, intercepted HTTPS and DNS pass only a hostname to that collector,
which owns a copy of the hostname bytes and retains no backing URL allocation.
No path, query, client address, account or client identifier can be represented
in its entries. IP-literal destinations are omitted. Existing activity retention
and statistics are unchanged. Allowed-host drafts are explicitly host-wide
blocks for all paths and subdomains, require a scope and consequence review,
and never recover a URL or client from the hostname list.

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

## Intercepted HTTPS

HTTP/1.1 and HTTP/2 interception use the same `handleHTTP` filtering path.
Host decisions and passthrough retain the actual source attribution at the
connection boundary. The shared `net/http` server owns framing, canonical
routing, verified TLS, streaming, cancellation and upload lengths.

`network_http2_integration_test.go` runs in the normal suite. Its eight
mode/hop combinations verify
URL/header source attribution, live exclusions on the same connection,
personal precedence, guest isolation, retained personal snapshots and allowed
hostname privacy. Use `go test . -run TestNetworkHTTP2Integration -count=1` for
the focused matrix; `go test -race ./...` includes it and the inherited protocol,
streaming, TLS, cancellation and upload regressions.

## Custom rule validation and confirmation

Only custom network entries use strict validation. Comments, headers, malformed
regexes, unsupported options, popup-only entries, unsupported scriptlets and entries the
loader cannot apply are rejected, even with confirmation. This includes
ineffective hosts-file entries such as `0.0.0.0 localhost`. Entries must fit the
loader's line limit. `||*` has no effective hostname in the current matcher and
is rejected rather than described as a wildcard. Subscription parsing retains
its existing tolerant behavior (REL-03).

Obvious broad patterns include `*`, `http`, `^`, `://`, `/./`, whole-protocol
patterns (including `|ws://` and `|wss://`) and network-wide type matches such as
`*$script`. Literal checks are supplemented by the existing compiled URL matcher:
an entry matching every synthetic URL within any one of HTTP, HTTPS, WS or WSS
is flagged as potentially broad. Samples vary hostnames, IPv4/IPv6 addresses,
ports, empty/root/nested paths, extensions, case, escapes and query strings.
Matching one protocol is enough; matching every protocol is not required.
This catches spellings such as `/https?/`, `/^https?:\/\//`, `/.{0,}/`,
`/(.*)/`, `/.?/`, `:`, `*/*` and `|h`, including their `@@` exceptions.
Type/method options do not excuse a broadly matching URL pattern; the effective
single-site exemption below still applies. These checks do not change the
subscription matcher or its parsing semantics.

The literal request patterns `.`, `*.*`, `*.` and `.*`, and their `@@` exception forms,
explicitly require confirmation even though dot-free URLs prevent them matching
every probe. The effective single-site exemption still applies. These are exact
additional spellings, not a lower probe threshold: ordinary `.com` and `.js`
patterns retain their prior handling.

Obvious whole-page cosmetic hiding also requires confirmation, including
`##body`, `##html`, `##*`, `##:root`, `##body *` and `##body > *`,
bare universal child/descendant chains rooted at `html`, `body`, `:root` or `*`
(for example `##html>*`, `##:root *`, `##*>*` or `##html > * > *`),
case/spacing variants, and top-level selector lists containing such an arm
(for example `##html,body` or `##.ad, body`). The existing
positive domain list supplies the same one-effective-site exemption; exclusions
alone, suffix-only scopes and multiple effective sites do not. Creation, edits,
widening and enabling paused rules all use the same server checks. Refusals save
neither settings nor history. Its warning explains that whole pages/elements can
disappear and controls become unusable. Ordinary selectors such as `##div`,
`##.ad`, `##body .ad`, `##body > .ad`, conditional `##*:not(.x)` and quoted
attribute values retain their handling. CSS functions, including `##:is(html,body)`
and `##body :is(*)`, are outside detection; a separate plain broad arm in the same
selector list still triggers confirmation. Only a bare root followed by bare
universal child/descendant steps is recognized, not classes, attributes,
pseudo-classes or targeted descendant steps. Cosmetic
exceptions (`#@#`) unhide rather than hide and retain their existing handling.
Detection recognizes obvious unqualified root/universal selectors; it is not a
complete CSS evaluator for arbitrary functional or conditional selectors.

Finite probes are a warning heuristic, not a complete classification or proof
that an arbitrary regex is universal. A narrower pattern can match every sample;
a broad pattern can avoid the samples. A missing warning is not evidence that a
rule is narrow or safe. Review the exact rule, scope and effects even when no
confirmation is requested. The warning says a rule *may* match an entire
protocol rather than asserting a proven match for every URL.

Saving, editing or enabling a potentially broad entry requires
`confirmBroad: true` after an explicit informed review.
The server returns HTTP 422 with `requiresBroadConfirmation` and the effect
explanation first; the portal presents a themed dialog with an unchecked
acknowledgment and disabled confirmation action. Cancel saves nothing. Invalid
entries return 400 and can never be approved through this dialog.

An effective positive restriction to one registrable site suppresses the broad
confirmation. The pinned `golang.org/x/net/publicsuffix` data recognizes public
and private hosting suffixes; suffix-only or unknown/ambiguous restrictions
keep confirmation, for example `*$domain=co.uk`, `*$domain=github.io` and
`*$domain=example.test`. Multiple subdomains beneath the same registrable site count
as one site; separate sites or separate private-hosting tenants do not. Removing
or widening a restriction to more than one effective site requires confirmation.
For example `*$domain=example.com` is restricted, while
`*$domain=example.com|example.org` requires confirmation. Rejected changes leave
both settings and history intact. Pausing an applicable broad rule does not
activate it and requires no broad confirmation.

## Operator diagnostics

Successful publication logs a baseline summary with revision, source/rule/host
counts and parser-warning count. Failed sources log their origin and a stable
short source reference, also shown in Network, without URL credentials, paths,
queries, list bodies or raw storage errors. Database/snapshot failures log a safe
stage/reason and retain the prior snapshot. Full source and before/after settings
remain available through the authenticated administration API.

Browser fixtures for drafts, effects (including `$match-case`) and complete
history records are exported by `TestNetworkReviewFixtures` through the actual
backend handlers. The browser review does not maintain independent copies of
those responses. Simulated mutation tests use isolated state and reset before
later captures, keeping displayed settings consistent with the exported history.
It additionally exercises confirmation/cancellation and the
hostname-only host-wide workflow. Selection/copy preserves exact rule text; the
matching-source selector appears only for source disabling.
