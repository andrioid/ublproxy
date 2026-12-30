# Existing portal

Issue #42 covers the guest landing page, Dashboard, Rules, Subscriptions,
Activity and Users. The architect selected the public site's dark brand with
green and cyan accents. The portal uses local system monospace fonts and makes
secondary text brighter than the website's decorative muted colour. Styles are
scoped to `body.portal-ui`; the device setup wizard retains its existing theme.
No external font or asset requests are needed.

Personal settings and network activity have separate dashboard sections. A
zero personal count does not mean filtering is off. Totals cover the rolling
buffer of up to 1,000 network events across devices, not a time period. Activity
shows the latest 200 entries and refreshes every five seconds. Neither the
portal opening nor these shared totals verifies the current device's filtering.
Guests can proceed directly to device setup without creating an account.

Desktop entries align controls and information across rows. Phone entries give rule text, effect and saved state the full row width, with
controls underneath in the same entry. Exact rules and credential
IDs remain readable, wrapping when necessary. Delete controls have a quiet
outline, item-specific accessible names, and remain discoverable. Rule inputs,
site restrictions, search and subscription inputs retain visible labels.

## Interaction states

Rule and subscription switches disable during saving and expose Enabled or
Paused alongside the checkbox state. A successful response updates the confirmed
state. Rejected requests and lost connections restore the last confirmed state
and explain how to retry beside the affected row. A lost response can follow a committed server write:
reloading reconciles the actual stored result. Add failures preserve input;
delete failures keep the displayed entry and ask the user to reload before
retrying. Subscription refresh preserves the existing per-list cached-fallback
and superseded-result reporting.

List loading, empty results and failures are separate. A failed refresh retains
entries with a stale warning and retry action. Activity shows its last successful
update time. A temporary `/api/whoami` error preserves the token, hides protected
views and offers a session retry; only HTTP 401 clears the invalid token and
requires sign-in. API authorization remains the authority for access.

The authenticated `whoami` response includes `credential_id` alongside
`is_admin` so Users can identify the current account by exact ID and omit its
role-change control. Other role changes ask for confirmation naming the full
credential and explaining admin capabilities. These identifiers stay in the
protected portal/API; nothing is added to visited websites. No display names
are invented for passkey credentials.

A rule preview explains simple host exceptions as bypassing filtering and HTTPS
inspection on new connections. Complex exceptions receive a qualified warning,
rather than an inferred hostname. The exact rule is always available. Suggested
lists describe their purpose and disable the add action once their URL is in
the personal list, including paused subscriptions.

## Local verification

Run the handler regressions and strict requirements check with Node 24:

```sh
node --test static/*.test.mjs
node .agents/skills/requirements-yaml/scripts/check.mts check --strict
```

Use a locally installed Playwright module and Chromium for the browser review:

```sh
PLAYWRIGHT_MODULE=/absolute/path/to/playwright/index.mjs \
CHROMIUM_EXECUTABLE=/absolute/path/to/chromium \
node scripts/portal-review.mjs
```

The executable override is optional when Playwright's matching browser is
installed. The script starts a loopback fixture server rendering the actual
portal templates with the shared navigation, CSS and JavaScript. All API data
is synthetic; no passkeys, real accounts, traffic or remote lists are used.
Output is gitignored under `tmp/portal-review/`.

The matrix includes 1280, 390 and 320 CSS pixel widths; guest, ordinary-user and
admin dashboards; empty and populated Rules/Subscriptions for both signed-in
roles; and empty/populated Activity/Users for admins. Populated rules include a
long rule and a host exception. Failure views include pending switches, failed adds with retained input, rejected and disconnected
rule/subscription switches, temporary and invalid sessions, and stale Activity.
The script checks page overflow and role-specific dashboard links and saves
screenshots, Chromium accessibility trees, measured text contrast and focus
evidence. Keyboard traversal through all navigation destinations and sign-out, Space activation of a switch, visible focus, item-specific control names and persistent labels are checked explicitly.

Physical phones, other browser engines and a screen reader still need manual
verification. The fixture matrix exercises the shipped frontend but does not
replace the Go API authorization and passkey tests. Network-wide editing,
first-admin list selection and administrative history remain issue #41, which
will integrate after this independent change.

## Review result

The local Chromium review covers 63 views at 1280, 390 and 320 CSS pixels,
including empty personal dashboards alongside nonzero network totals. It
requires at least 4.5:1 text contrast and 3:1 focus contrast. The evidence summary
records the actual browser version and measured minima. The captured run found
at least 6.07:1 text contrast and 13.61:1 checkbox focus contrast against the card
background. This is measured fixture evidence, not a claim of full accessibility
conformance. The remaining manual coverage is listed above.
