# Adblock Filter Syntax Support

References: [Adblock Plus filter cheatsheet](https://adblockplus.org/filter-cheatsheet), [uBlock Origin Static Filter Syntax](https://github.com/gorhill/uBlock/wiki/Static-filter-syntax)

Implementation: `internal/blocklist/`

Administrators can suppress individual entries through the Network portal
without changing a subscribed list. Identity is the source and original text
with leading/trailing whitespace removed; identical entries within that source
are suppressed together. Another source can still supply the same filter.
Hosts-file entries retain their original text for this purpose rather than the
synthetic hostname pattern shown by the matcher. Conditional directives are
evaluated before suppression, and the mechanism covers cosmetic/scriptlet
entries as well as network filters. It does not redefine `$badfilter` syntax or
the existing personal and `$important` precedence. See
[NETWORK_FILTERING.md](NETWORK_FILTERING.md) for refresh and removal behavior.
Custom network entries must produce an applicable filter; invalid/ignored entries
are refused rather than silently saved. Obvious broad patterns and whole-page
cosmetic hiding (`##body`, `##html`, `##*`, `##:root`, `##html,body`,
`##body *`, `##body > *`) require informed
confirmation unless effectively limited to one registrable site. These API checks
combine obvious spellings with finite compiled-matcher probes across diverse
synthetic URLs per protocol. They cannot completely classify arbitrary regex;
a rule without a warning may still be broad. See
[the validation limits](NETWORK_FILTERING.md#custom-rule-validation-and-confirmation).
These checks do not change subscription parser semantics.
Bare universal child/descendant chains rooted at `html`, `body`, `:root` or `*`
are included, with spacing variants and selector-list arms. CSS functions,
conditional selectors and targeted descendants stay outside detection.
The request patterns `.`, `*.*`, `*.` and `.*` explicitly require that review, including
their `@@` forms; ordinary `.com` and `.js` patterns keep their existing handling.

## Network Filter Patterns

| Feature | Example | Status | Notes |
|---------|---------|--------|-------|
| Literal text | `ad.js` | Supported | `pattern.go` |
| Wildcard `*` | `ad*.js` | Supported | `segWildcard`, consecutive `*` collapsed |
| Separator `^` | `\|\|example.com^` | Supported | `segSeparator`, matches non-alnum except `_-.%` or end of string |
| Start anchor `\|` | `\|https://example.com` | Supported | `anchorStart` flag |
| End anchor `\|` | `example.com/ad\|` | Supported | `anchorEnd` flag |
| Domain anchor `\|\|` | `\|\|example.com^` | Supported | `domainAnchor` flag, O(1) map lookup for hostname-only rules |
| Regex patterns | `/banner\d+/` | Supported | Compiled to `regexp.Regexp`, case-insensitive by default |
| HOSTS file format | `0.0.0.0 example.com` | Supported | Treated as `\|\|hostname^` |
| Exception filters `@@` | `@@\|\|example.com^` | Supported | Layered evaluation |

For intercepted HTTPS, URL matching uses the intercepted destination with the
default port omitted. For example, `|https://example.com/ad.js|` matches traffic
to port 443; a nondefault CONNECT port remains explicit, as in
`|https://example.com:8443/ad.js|`. A request's Host or HTTP/2 authority cannot
change that destination or bypass its URL rules.

## Network Filter Options (`$` modifiers)

### Resource Type Options

| Option | Status | Notes |
|--------|--------|-------|
| `$script` | Supported | |
| `$image` | Supported | |
| `$stylesheet` / `$css` | Supported | `$css` is alias for `$stylesheet` |
| `$xmlhttprequest` / `$xhr` | Supported | `$xhr` is alias for `$xmlhttprequest` |
| `$subdocument` / `$frame` | Supported | `$frame` is alias for `$subdocument` |
| `$media` | Supported | |
| `$font` | Supported | |
| `$object` | Supported | |
| `$object-subrequest` | Supported | Legacy alias for `$object` |
| `$websocket` | Supported | |
| `$document` / `$doc` | Supported | `$doc` is alias for `$document` |
| `$ping` / `$beacon` | Supported | Maps to `ResourcePing`. Only `<a ping>` hyperlink auditing is detected (`Ping-To`/`Ping-From` headers or `Content-Type: text/ping`); `navigator.sendBeacon()` is indistinguishable from `fetch()` on the wire and is not classified as a ping |
| `$other` | Supported | Distinct from `$ping` |
| `$popup` | Parsed, not enforced | Not enforceable at proxy level |
| `$popunder` | Not implemented | Blocking rules using it are skipped (see below) |
| `$all` | Supported | Equivalent to all network-based types + `$popup` + `$document` + `$inline-font` + `$inline-script` |
| Negated types (`$~script`) | Supported | `ExcludeTypes` bitmask |
| Multiple types (`$script,image`) | Supported | |

Resource types are detected from, in order: ping headers, `Sec-Fetch-Dest`, `Accept` heuristics (`text/html`, `image/*`, `text/css`, `X-Requested-With`), and the URL file extension. When none of these identify the request (typical for apps, OS services and CLI tools), the type is unknown: rules that **include** types (`$ping`, `$script`, ...) do not match it, while untyped rules and exclude-only rules (`$~script`) still do. Host-level checks at CONNECT/SNI time, where no request exists yet, still treat typed host-wide exceptions (e.g. `@@||cdn.example^$script`) as applying. Blocked `<script>`/`<iframe>`/`<object>`/`<embed>` stripping evaluates rules with the element's own type.

On plain-HTTP pages browsers send no `Sec-Fetch-Dest` and request scripts with `Accept: */*`, so `$script` rules there only block requests for URLs ending in `.js` or `.mjs`. Stripping `<script>` elements from the page is unaffected, and so are HTTPS pages.

### Party / Scope Options

| Option | Status | Notes |
|--------|--------|-------|
| `$third-party` / `$3p` | Supported | `$3p` is alias |
| `$~third-party` / `$first-party` / `$1p` | Supported | `$1p` and `$first-party` are aliases |
| `$strict1p` | Not implemented | MV2-only, hostname-exact match |
| `$strict3p` | Not implemented | MV2-only, hostname-exact match |
| `$domain=` / `$from=` | Supported | Multiple domains, `\|` separated, `~` negation. `$from=` is alias |
| Entity matching in `$domain=` | Supported | e.g. `$domain=google.*` |
| Regex values in `$domain=` | Not implemented | e.g. `$domain=/regex/` |
| `$to=` | Supported | Include/exclude with `~` negation, entity matching |
| `$denyallow=` | Supported | Exempt request destinations from blocking |

First/third party is decided by `Sec-Fetch-Site` when present (`same-origin`, `same-site` and `none` are first-party; `cross-site` is third-party). Otherwise the request host is compared with the page domain, taken from `Referer` or, failing that, `Origin`. A request with none of these signals is treated as third-party, so `$third-party` rules keep blocking trackers in apps and SDKs, which send none.

### Behavioral / Priority Options

| Option | Status | Notes |
|--------|--------|-------|
| `$match-case` | Supported | Case-sensitive matching |
| `$important` | Supported | Bypasses exception filters |
| `$badfilter` | Supported | Disables matching rules via normalized target, lazy evaluation |
| `$method=` | Supported | Bitmask-based, include/exclude/negation |
| `$header=` | Supported | Block by response header presence/value/regex, negation with `~`; blanket or filter-specific exceptions |
| `$cname` | Not implemented | Firefox MV2-only |
| `$ipaddress=` | Not implemented | Firefox MV2-only |

Header exceptions must match their URL, type and domain constraints. Bare `@@…$header` disables all header blocking in scope. Named `@@…$header=name[:value]` cancels only filters with the same parsed header name and value condition, including regex and negation. For example, `@@||example.com^$header=x-other` does not exempt `*$header=x-ad`. Evaluation continues after an excepted filter, and the first surviving block supplies the rule text for Activity and logs.

### Modifier / Redirect Options

| Option | Status | Notes |
|--------|--------|-------|
| `$removeparam` | Supported | Removes all query parameters or selects them by name or expression. See [Query parameter removal](#query-parameter-removal). |
| `$csp=` | Supported | Injects `Content-Security-Policy` response header. Exceptions with `@@...$csp` (blanket) or `@@...$csp=value` (specific). The injected policy restricts the site, not ublproxy: element hiding CSS and scriptlets still run (see [Sites with a content security policy](#sites-with-a-content-security-policy)) |
| `$permissions=` | Supported | Injects `Permissions-Policy` response header. `\|` separator converted to `, ` internally |
| `$redirect=` | Supported | 19 neutered resources (GIF, PNG, JS, CSS, HTML, JSON, TXT, MP3, MP4, VAST/VMAP XML, empty/none) with aliases. Exception handling (blanket + specific) |
| `$redirect-rule=` | Supported | Creates redirect directive only (no blocking rule) |
| `$empty` | Supported | Deprecated alias for `$redirect=empty` |
| `$mp4` | Supported | Deprecated alias for `$redirect=noopmp4-1s,$media` |
| `$replace=` | Not implemented | Blocking rules using it are skipped (see below) |
| `$uritransform=` | Not implemented | Blocking rules using it are skipped (see below) |
| `$urlskip=` | Not implemented | Blocking rules using it are skipped (see below) |
| `$rewrite=` | Ignored | The rule blocks instead, which is close to the blank resource it asks for |

`$csp=` and `$permissions=` add their header beside the site's own policies, never in place of them. A response that gets an added policy loses its `ETag` and `Last-Modified`, also when the site sends them as trailers, so the browser fetches it in full next time rather than revalidating a copy whose added policy may be out of date. A `304 Not Modified` never gets an added policy, because the browser would store it in place of the site's own. When a browser revalidates a page that such a rule now matches, ublproxy fetches the full page instead (see [HTTP semantics](CONTRIBUTING.md#http-semantics)).

### Query parameter removal

These rules change the request forwarded to the origin. The address bar and links in the page can still contain the original parameters. No cleanup list is enabled by default.

```adblock
$removeparam=utm_source
$doc,removeparam=fbclid
@@||shop.example^$removeparam=utm_source
@@||login.example^$removeparam
```

The first rule works like `*$removeparam=utm_source`. The second removes `fbclid` only from document requests. On `shop.example` the third cancels just the first rule. On `login.example` the last cancels both. Both layers match the original URL before any parameters are removed. A personal exception overrides matching network removals for that user, including important network rules. A network exception leaves personal removal rules alone. They never allow blocked requests, disable DNS filtering or exempt a host from HTTPS inspection. A bare removal rule such as `||tracker.example^$removeparam` strips the entire query, which can break links.

On top-level documents, `$domain` for query removal uses the destination hostname. Subresources use the initiating page. Party conditions and ordinary blocking retain their original request context.

To protect signed downloads, ublproxy leaves the entire query untouched when it finds any of these combinations of nonempty, case-sensitive fields, even for personal or important removal rules.

- `X-Amz-Algorithm` and `X-Amz-Signature`
- `X-Goog-Algorithm` and `X-Goog-Signature`
- `Signature`, `Key-Pair-Id` and either `Expires` or `Policy`

This checks raw field names only. It does not validate signatures. Matching links can retain tracking fields, and other signing formats can still break. Ordinary blocking still applies.

Literal names are case-sensitive. A regular expression such as `$removeparam=/^src=mail$/i` tests the raw key, an equals sign and the percent-decoded value. A literal plus stays a plus. Retained pairs keep their original spelling, order and duplicates. Expressions use Go regex syntax with an optional `i` flag. An exception must specify the same modifier value, including any expression and flag. A literal exception does not cancel a broader regex or a strip-all directive. Within a rule set, `$important` removals survive exceptions and `$badfilter` disables the matching directive.

### Unknown options

A blocking rule with any option not listed in this document (for example `$replace=`, `$popunder` or `$inline-script`) is skipped and counted as a parse error (REL-03). Ignoring the option instead would turn the rule into a plain block of everything its pattern matches. For example, uBO's `||static.xx.fbcdn.net/rsrc.php/v*.js$script,replace=...` would block all of Facebook's and Messenger's JavaScript. Exception rules (`@@`) with unknown options still apply, because an over-broad exception only blocks less.

### Cosmetic Filtering Control Options

| Option | Status | Notes |
|--------|--------|-------|
| `$elemhide` / `$ehide` | Supported | Disables all cosmetic filtering on matching pages |
| `$generichide` / `$ghide` | Supported | Disables generic (non-domain-specific) cosmetic selectors |
| `$specifichide` / `$shide` | Supported | Disables domain-specific cosmetic selectors |
| `$genericblock` | Ignored | Per uBO spec, not supported |

### Noop / Placeholder

| Option | Status | Notes |
|--------|--------|-------|
| `_` (noop) | Supported | Placeholder for readability and regex disambiguation |

## Extended Filtering — Cosmetic Filters

| Feature | Status | Notes |
|---------|--------|-------|
| Basic element hiding `##selector` | Supported | CSS injection with `display: none !important` |
| Element hiding exceptions `#@#selector` | Supported (site-specific) | `example.com#@#.ad` works. A generic `#@#.ad` with no domain is currently read as a comment (any line starting with `#` other than `##`) and has no effect. Personal rules saved for a site are scoped to it, so they are unaffected |
| Domain-scoped (`example.com##.ad`) | Supported | Include/exclude with `~` negation |
| Generic selectors (`##.ad-class`) | Supported | Pre-filtered by HTML class/ID token extraction |
| Entity matching (`google.*##.ad`) | Supported | Via `domainMatchesOrIsSubdomain` |
| Specific-generic (`*##.selector`) | Not implemented | Unconditional injection |
| Hostname regex (`/regex/##.ad`) | Not implemented | |
| CSS injection (`##.ad {height: 0}`) | Not supported | Element hiding rules can only hide elements (SEC-05). Rules with a declaration block are skipped |

For example, `example.com##.promo` can hide a popup that JavaScript adds after load, even if the original page has no `promo` class. Simple generic rules such as `##.promo` and exclusion-only rules such as `~other.test##.promo` still need that class in the original HTML. Hiding an overlay can still leave scrolling locked.

Each selector that applies to a page becomes its own `selector { display: none !important; }` rule, so a selector the browser doesn't understand only affects itself. A selector also has to be a plain CSS selector and nothing else, or it could add CSS of its own. Selectors containing `{`, `}`, `;`, `<`, `@` or `-->` outside quotes, a comment, an unclosed string or bracket, a trailing `\`, a leading `^`, a function such as `url()`, an escaped pseudo-class name, or a functional pseudo-class other than the standard ones (`:not()`, `:is()`, `:where()`, `:has()`, `:nth-child()` and similar) are skipped when lists load. The portal refuses to save them and says why.

### Procedural Cosmetic Filters

All procedural operators are **not implemented**. Lines containing `#?#` are skipped, and so are `##` rules using any of these operators. `:has()`, `:is()`, `:not()` and `:where()` work where the browser supports them natively.

- `:has-text()`, `:matches-attr()`, `:matches-css()`, `:matches-css-before()`, `:matches-css-after()`, `:matches-media()`, `:matches-path()`, `:matches-prop()`, `:min-text-length()`, `:not()` (extended), `:others()`, `:upward()`, `:watch-attr()`, `:xpath()`

### Action Operators

A final `:style(display: none !important;)` attached directly to a supported selector works as ordinary element hiding. For example, `shop.example##.app:style(display:none!important)` is equivalent to `shop.example##.app`. Both spellings work in site exceptions such as `shop.example#@#.app`. The declaration accepts spaces or tabs, ASCII case variations and an optional final semicolon. The proxy emits its own fixed hiding declaration (SEC-05).

Other `:style()` actions, extra declarations, `:remove()`, `:remove-attr()` and `:remove-class()` remain unsupported. A rule combining a supported action with an unsupported selector such as `:has-text()` is skipped in full. Separate rules are independent, so a list can hide a notice while its overflow rule is skipped. If the page stops scrolling, use **Rules → Show hidden elements** and reload to dismiss the notice.

## HTML Filters

| Feature | Status | Notes |
|---------|--------|-------|
| `##^selector` (response-level) | Not implemented | |
| `##^responseheader()` | Not implemented | |
| `##^script:has-text()` | Not implemented | |

Note: ublproxy has its own resource stripping that removes `<script>`, `<iframe>`, `<object>`, `<embed>` elements whose `src`/`data` attribute resolves to a blocked URL. This is a different mechanism from uBO's HTML filters.

## Scriptlet Injection

Use literal `<` characters in scriptlet arguments as usual. ublproxy escapes them when generating inline JavaScript so the HTML parser cannot interpret argument text as markup. The scriptlet receives the original characters.

### Sites with a content security policy

Many sites send a `Content-Security-Policy` that blocks inline `<script>` and `<style>` elements, which is how ublproxy injects element hiding CSS and scriptlets. When a page has a policy, in a header or a `<meta http-equiv>` tag, ublproxy gives the response a fresh random nonce, puts it on its own tags and adds it to each policy that would otherwise block them, including `Content-Security-Policy-Report-Only` so the browser doesn't report ublproxy's code to the site. Only the directives for what ublproxy may inject change: a page that only gets CSS keeps its script policy as the site wrote it, and a page without hiding rules keeps its style policy. Because edited pages stream, the policy is set before the rest of the page is read. A page that already has an edit (a scriptlet or a stripped element) and could still match a hiding selector further down gets the style nonce even if, in the end, no CSS is injected. The nonce still admits only ublproxy's own tags. A page that ends up unedited keeps its policies exactly as sent, and a page without any policy gets no nonce. A `<meta>` policy that arrives after the edited page has started streaming gets the nonce then: it governs only what follows it, so ublproxy's tags after it carry the nonce. CSS is never injected inside `<template>`, where it would hide nothing. Policies that already allow inline code are left as they are, and nothing else in the policy is relaxed. Policies added by `$csp=` rules are handled the same way.

Scriptlets can still fail on such sites when they use something the policy blocks at runtime, such as `eval` or, on sites that require Trusted Types, writing strings into script sinks.

| Feature | Status | Notes |
|---------|--------|-------|
| `##+js(token, args)` | Supported | 11 scriptlets: `set-constant`, `abort-on-property-read`, `abort-on-property-write`, `abort-current-inline-script`, `addEventListener-defuser`, `nowebrtc`, `no-setTimeout-if`, `no-setInterval-if`, `prevent-fetch`, `json-prune`, `remove-attr`. Aliases: `set`, `aopr`, `aopw`, `acis`, `aeld`, `ra`, `rc` |
| `#@#+js()` (exceptions) | Supported | Suppresses matching scriptlet by name for a domain |
| Domain-scoped scriptlets | Supported | e.g. `example.com##+js(nowebrtc)` |
| Generic scriptlets | Supported | e.g. `##+js(abort-on-property-read, detectAdBlock)` applies to all domains |

## Pre-parsing Directives

| Directive | Status | Notes |
|-----------|--------|-------|
| `!#if [condition]` | Supported | Stack-based evaluation with boolean expressions (`!`, `&&`, `\|\|`) |
| `!#else` | Supported | |
| `!#endif` | Supported | |
| `!#include [file]` | Not implemented | Dropped from scope — published filter lists are pre-compiled |

Environment tokens: `ext_ublock`=true, `cap_html_filtering`=true, `false`=false. Browser tokens (`env_firefox`, `env_chromium`, etc.) evaluate to false. AdGuard compatibility tokens supported.
