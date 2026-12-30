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

## API

Every endpoint below requires a bearer session belonging to a current admin.
Personal `/api/rules` and `/api/subscriptions` endpoints retain their meaning.

- `GET /api/network`: saved configuration, source origins/status, applied
  revision and whether to offer first-run subscription selection.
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
