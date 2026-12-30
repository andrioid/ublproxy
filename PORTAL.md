# Portal and device setup

## Brand design

[_brand.yml](_brand.yml) defines the shared identity, wordmark and site palette.
[static/shared.css](static/shared.css) implements the portal and setup treatment.

Portal-specific mixed typography uses system sans-serif for prose and controls,
with monospace for the wordmark, counts, rules, URLs, commands and IDs. Secondary text is brighter than
the site's decorative muted colour to preserve contrast in dense information.

Green emphasizes primary actions and confirmed success. Cyan identifies links,
scope cues and keyboard focus. Pink marks errors and destructive hover states.
Reserve stronger status surfaces for pending or
failed operations; routine refresh information stays muted. Establish hierarchy
through page and section headings, aligned counts and consistent row groups.
Use uniform neutral borders with no colored edge stripes. Keep focus clearly
visible, and pair colour with text, checkbox state or other non-color cues for
enabled, paused, pending, saved and failed states.

## Filtering scope

Personal settings and network activity have separate dashboard sections. A
zero personal count does not mean filtering is off. Totals cover the rolling
buffer of up to 1,000 network events across devices, not a time period. Activity
shows the latest 200 entries and refreshes every five seconds. Neither opening
the portal nor these shared totals verifies the current device's filtering.
Guests can proceed directly to device setup without an account.

## Navigation and rows

The phone header shows the wordmark, current page and a labeled Menu button.
The disclosure exposes its expanded state and contains only destinations and
sign-out available to the current role. Enter and Space activate the button;
Escape closes the disclosure and returns focus to Menu. Desktop navigation
stays visible. The same role checks control both forms of navigation.

Desktop entries align information and controls across rows. Phone entries give
technical text the full width, with controls and then feedback underneath in
the same entry. Users has a separate row layout, with no switch column. The
current account has one “Admin · you” label and no self-revocation action.
Rule text, URLs and IDs receive `<wbr>` opportunities at logical punctuation;
rendering uses text nodes, and selection/copy preserves the exact source text.
Soft breaks are applied only to technical values, not explanatory prose. The
wrapping helper uses a classic capturing-group regexp rather than lookbehind,
and Menu visibility uses its adjacent expanded-state selector without requiring
CSS relational selectors. Unbroken tokens can still wrap as a last resort to
avoid page overflow.

Suggestions use equal secondary actions and bottom-aligned buttons, with an
explicit “✓ Added” state. Each list explains its coverage before subscribing.
The custom-list form has its own heading and divider. Add forms keep labels
visible and use short examples as placeholders.

## Interaction states

Rule and subscription switches disable during saving and expose Enabled or
Paused beside the switch. Successful responses update the confirmed state.
Rejected requests and lost connections restore the last confirmed state and
show concise retry guidance after the row's controls. A lost response can
follow a committed write: reloading reconciles the actual stored result.
Add failures preserve input; delete failures retain the displayed entry and
ask the user to check saved entries before retrying. Subscription refresh keeps
its per-list cached-fallback and superseded-result reporting.

Loading, empty results and failures are separate. Failed refreshes retain
entries with a stale warning and spaced retry action. Activity's successful
refresh time is a muted line beside the filters; errors get the stronger status
treatment. Activity badges fit their text rather than stretching across a cell.

A temporary `/api/whoami` error preserves the token, hides protected views and
offers retry in a card inside the normal content width. HTTP 401 clears the
invalid token and requires sign-in; sign-in links use the same cyan as other
links. API authorization remains the authority for access.

The authenticated `whoami` response includes `credential_id` alongside
`is_admin` so Users identifies the current account by exact ID. Other role
changes open a themed modal dialog naming the full credential and explaining
admin capabilities. Cancel receives initial focus; Escape cancels and restores
focus to the originating button. No write happens before explicit confirmation.
These identifiers remain in the protected portal/API; nothing is added to
visited websites. No display names are invented for passkey credentials.

Simple host-exception previews explain the HTTPS-inspection consequence on new
connections. Complex exceptions receive a qualified warning rather than a
guessed hostname. Exact rule text remains available.

## Setup wizard

The wizard shares the dark palette, typography, button sizing and keyboard
focus treatment. Its certificate installation instructions, download endpoints,
PAC URLs, origin selection and verification behavior remain unchanged. Explicit
mode includes certificate, proxy, verification and completion steps; transparent
mode omits proxy configuration. Apple profiles retain their mode-specific
explanation. Android, Windows, Linux and Firefox instructions remain distinct.

Platform buttons expose the selected state. Changing steps moves focus to the
new heading; keyboard focus is visible without adding a decorative outline to
pointer navigation. Selected platform and step persist in session storage.
Pending, failed, retried and successful verification remain separate. After a
failure, Check again is the primary action and Next remains available as a
secondary action. Retry is disabled while a check is pending; success restores
primary Next. When the portal origin is unavailable, a neutral information
surface explains that verification has not happened, with smaller muted
hostname guidance underneath. The wizard explains the hostname requirement and
omits automatic verification and the portal link, as before.

## Local verification

Run handler regressions, API/setup tests and the strict requirements check:

```sh
node --test static/*.test.mjs
go test ./...
node .agents/skills/requirements-yaml/scripts/check.mts check --strict
```

Run the browser matrix with a local Playwright module, Chromium and Go:

```sh
PLAYWRIGHT_MODULE=/absolute/path/to/playwright/index.mjs \
CHROMIUM_EXECUTABLE=/absolute/path/to/chromium \
GO_BINARY=/absolute/path/to/go \
node scripts/portal-review.mjs
```

The executable overrides are optional when matching tools are on PATH.
`--polish-only` runs the focused review regressions and dense portal matrix;
`--followup-only` runs the second-review checks. An unmeasured focus contrast is
reported as `null`, never as a measured zero. Set
`PORTAL_REVIEW_DIR=tmp/portal-review-followup` to preserve an earlier evidence
set while writing the new run to another directory under `tmp/`.
`scripts/render-portal-fixtures.go` renders the actual Go setup template with
synthetic explicit, transparent and unavailable-origin configurations. The
loopback fixture server serves the actual portal templates, CSS and JavaScript.
All accounts, requests, lists and verification responses are synthetic. The QR
image is a visibly labeled placeholder; no certificate/profile downloads or
real network configuration are performed. Output stays under the gitignored
`tmp/portal-review/` directory, with console logs under `tmp/`.

The matrix covers 1280, 1024, 768, 390 and 320 CSS pixels; all roles; empty and
populated screens; empty personal dashboards alongside nonzero network totals;
long technical text; 20-plus-row rules, subscriptions, activity and users; pending
and failed saves; retained input; session 401/503; stale Activity; and open/closed
phone menus. Setup checks cover both modes, every platform's certificate and
proxy instructions, saved platform/step, all verification states and completion,
plus unavailable-origin guidance. Keyboard checks include menus, row switches,
role confirmation, forms and wizard navigation.

Captures wait for fonts and CSS transitions to settle. Screenshots, Chromium
accessibility trees, exact-text/copy assertions, contrast measurements, keyboard
traversal and browser-version evidence accompany the matrix. Text contrast must
be at least 4.5:1 and checkbox focus contrast at least 3:1. The summary records
measured minima; this fixture evidence does not establish full accessibility
conformance. PR screenshot sections are replaced with the current run rather
than accumulating old images.

Physical devices, other browser engines and screen-reader testing remain manual
gaps. The fixtures do not replace Go tests for real API authorization, setup
origins, PAC/profile contents and passkey flows. Shared network editing,
first-admin list selection and administrative history are documented in [NETWORK_FILTERING.md](NETWORK_FILTERING.md), including the
additional local fixture review for issue #41.
