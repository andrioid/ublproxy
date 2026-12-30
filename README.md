# ublproxy

A network-wide adblock proxy-server w. adblock list support, custom rules and passkey users. Easy to set up and host yourself.

## Problem domain

Browsers were supposed to be "user-agents", but modern browsers are far more catered to ad-selling corporations, than they are to users.

Existing solutions, such as [pihole](https://pi-hole.net/) and other dns-based solutions are only sufficient, if you want to block an entire hostname. Browser extensions used to work well, but with the latest [Manifest changes](https://adlock.com/blog/chrome-killing-adblock/), they are not as effective as they used to be.

## Upgrading from a version that embedded session tokens

The first startup with this fix signs everyone out because visited pages may have read earlier session tokens. Sign in again with your existing passkey. Accounts, rules and subscriptions are preserved. Later restarts keep new sessions valid until logout or expiry.

## Architecture

ublproxy sits between your devices and the internet, intercepting HTTP/HTTPS traffic to block ads and tracking at the network level. It operates in three modes:

### Explicit proxy mode (default)

Browsers are configured to send traffic through the proxy via PAC files or manual proxy settings.

```mermaid
graph LR
    D1["Desktop"] --> P
    D2["Laptop"] --> P
    D3["Phone"] --> P

    subgraph P["ublproxy :8443 / :8080"]
        BL["Blocklist<br/>Engine"]
        CA["CA + Cert<br/>Cache"]
    end

    P --> UP["Internet"]
```

The portal separates personal rules and subscriptions from network activity
totals. Guests can open device setup without registering. Counts cover up to
1,000 recent network events, rather than a fixed time window; opening the portal
alone does not verify that a device is filtered. See [PORTAL.md](PORTAL.md) for
portal behavior and verification.

### Transparent proxy mode (`--transparent`)

A firewall redirects TCP ports 80 and 443 from a VLAN to the proxy. No client configuration needed.

```mermaid
graph LR
    D["Device"] --> FW["Firewall"]
    FW -->|"redirect<br/>TCP :80 + :443"| P["ublproxy"]
    P --> UP["Internet"]
```

### DNS resolver (`--dns-port`)

For devices that can't install a CA certificate. When configured (`--dns-port`; `0`, the default, disables it), fresh queries for blocked hostnames get `0.0.0.0` for A, `::` for AAAA, and an empty authoritative answer for other query types; queries for other hostnames are forwarded upstream. Cached answers and clients not using this resolver are outside its control.

```mermaid
graph LR
    D1["Smart TV"] --> P
    D2["IoT"] --> P

    subgraph P["ublproxy :53"]
        BL["Blocklist<br/>Engine"]
    end

    P -->|"forward"| UP["Upstream<br/>DNS"]
```

## Features

### Adblock filter lists

Subscribe to community-maintained blocklists like EasyList, EasyPrivacy, and uBlock Filters. Lists are fetched and parsed automatically. Supports the [Adblock Plus filter syntax](https://adblockplus.org/filter-cheatsheet) and many [uBlock Origin extensions](https://github.com/gorhill/uBlock/wiki/Static-filter-syntax) — see [ADBLOCK_SYNTAX.md](ADBLOCK_SYNTAX.md) for the full matrix.

### Custom rules

Add your own blocking and element-hiding rules in the portal using adblock filter syntax, then reload the page.

Administrators can manage shared network rules and subscriptions from **Network**
in the portal, including exceptions, disabled list entries and an administrative
change history. Guests receive these defaults; signed-in users retain personal
precedence. Deployment lists stay operator-controlled. New installations offer
suggested lists to the first administrator without selecting any automatically.
Allowed destinations appear only as recent hostnames in a separate admin-only
list, without paths, queries or client identities. Custom network rules are
validated and broad matches need explicit review. See [shared network filtering](NETWORK_FILTERING.md) for safety and timing details.

### Invisible to websites

Signing in never changes the pages you visit by itself: a signed-in user and a guest with the same rules get the same filtering, apart from the random per-response nonce on pages with a content security policy. Filtered pages carry nothing that names ublproxy, its portal address or your account. A site that guesses the portal's address can't read the portal or setup service either: only ublproxy's own setup page may read its certificate check, and portal files can't be loaded as scripts, images or styles by other sites. Sites can still notice the effects of filtering, such as missing ads, the way they notice any ad blocker.

### Encrypted, all the way

Desktop browsers connect to the proxy over HTTPS. The proxy generates per-host TLS certificates on the fly using its own CA. Mobile devices (iOS/Android) connect over plain HTTP because they don't support HTTPS proxy connections — the MITM tunnel within the connection is still TLS-encrypted.

### HTTP/2 for intercepted HTTPS

Explicit CONNECT tunnels and transparent HTTPS negotiate HTTP/2 with clients and upstream servers independently, with HTTP/1.1 fallback on either side. Multiple requests can share one intercepted HTTP/2 connection, and URL blocking and HTML filtering still apply. WebSockets continue to use HTTP/1.1 upgrades. Upstream certificates remain verified.

### Strips away scripts, images and embeds

Blocked requests for scripts, images, iframes and other embedded resources are stopped at the proxy before they reach your browser. Blocked resources can be replaced with neutered placeholders (`$redirect`) to satisfy anti-adblock detection.

### Hides the rest

CSS is injected into HTML responses to hide elements matching element-hiding rules. The proxy decompresses HTML (gzip, brotli, zstd), injects the CSS, and recompresses it using a client-accepted encoding — removing ad containers, banners and other unwanted elements visually. Once an edit is certain, the edited page streams as it arrives. A page that no rule changes reaches the browser byte for byte as the site sent it, with its compression and cache validators.

### Scriptlet injection

11 commonly-used scriptlets (`##+js()`) are injected as `<script>` tags to neutralize anti-adblock scripts, prevent tracking, and modify page behavior. Includes `set-constant`, `abort-on-property-read`, `addEventListener-defuser`, `nowebrtc`, `prevent-fetch`, and more.

### Users and custom rules

WebAuthn passkey authentication gives each user their own set of rules and subscriptions, layered on top of any server-configured blocklists.

### Transparent proxy mode

Deploy on a VLAN with firewall rules to intercept TCP HTTP/HTTPS traffic automatically — no client-side proxy configuration needed. A captive portal guides new devices through CA certificate installation. Enable with `--transparent`.

### DNS resolver

Built-in DNS resolver for devices that can't install a CA certificate — smart TVs, game consoles, IoT devices. Fresh queries for blocked hostnames receive `0.0.0.0` (A), `::` (AAAA), or an empty authoritative answer for other query types; queries for other hostnames are forwarded to an upstream resolver. Uses the same blocklists and per-user rules as the proxy (matched by client IP). Enable with `--dns-port 53`; the default `0` disables it. Cached answers and clients using another resolver are not covered.

## Filter syntax support

ublproxy implements the [Adblock Plus filter syntax](https://adblockplus.org/filter-cheatsheet) and the most-used [uBlock Origin extensions](https://github.com/gorhill/uBlock/wiki/Static-filter-syntax). Tested against EasyList (87K lines), uBlock Filters (11K lines, 2,500+ scriptlets), and EasyPrivacy with zero crashes and minimal parse errors.

That covers network patterns, filter options, modifiers such as `$redirect` and `$csp`, cosmetic filters, scriptlets and `!#if` directives. See [ADBLOCK_SYNTAX.md](ADBLOCK_SYNTAX.md) for the complete support matrix.

## Security

### Man-In-The-Middle

It's important to be aware, that by using this solution, you're essentially decrypting all of your traffic, messing with it and then encrypting it again before it reaches the browser. If ublproxy was a service on the Internet, that should make you very suspicious. But, this is intended to be run on small local networks to improve privacy, and ad-free browsing.

## Known limitations

- **Best-effort HTML filtering**: Responses that cannot have content (204, 205, 304, `HEAD`) and responses with status 206 Partial Content or a `Content-Range` header pass through without HTML edits or recompression. Unsupported encodings or decompression/read failures pass through the original response, including bytes already read. Modified HTML uses fast gzip, Brotli or zstd compression when accepted by the client, preferring the upstream encoding. An absent `Accept-Encoding` header preserves supported upstream compression; an explicitly empty header uses uncompressed HTML. If neither a supported encoding nor identity is acceptable, filtering is skipped. While only later content can decide whether a page is edited (a simple class or id selector that hasn't matched yet), the page is held in memory until it is decided, as before streaming: about twice the decoded page each, so memory grows with the size and number of such pages in flight. There is no hard size ceiling yet. An edited page whose upstream fails or turns out corrupt after streaming began is aborted, not ended cleanly. A browser revalidating a page that rules could change gets a full response instead of a 304, because ublproxy can't tell whether its cached copy was filtered (see [HTTP semantics](CONTRIBUTING.md#http-semantics)); if that refetch fails, it keeps its cached copy, which may predate a rule change. A page the browser still considers fresh is reused without asking the proxy until it expires. Earlier versions added `$csp`/`$permissions` policies to `304` responses, which could replace a site's own policies in the browser's cache and keep an added policy after its rule was removed; such cached copies stay until the browser fetches the page in full (a hard reload or clearing the cache fixes them).
- **Late generic hiding on streamed pages**: When an edited page is already streaming, CSS for a generic selector whose class or id first appears in the body is added at the end of the body, because placing it inside the page's markup caused hydration errors on two captured React pages. Until the end of the body arrives, a matching ad can show and shift the layout; on a slow or long-streaming page that can be noticeable. The style can also land inside an element left open before `</body>`, becomes the body's last child, and is left out when a page ends inside unclosed markup. Site-specific rules are applied from the head and are not affected (see [streaming HTML](CONTRIBUTING.md#streaming-html)).
- **Session-to-IP mapping**: Sessions are bound to client IP. Multiple users behind the same NAT IP share a single session slot (last login wins).
- **Mobile proxy connection is unencrypted**: iOS and Android don't support HTTPS proxy connections. Mobile devices use a plain HTTP CONNECT proxy on port 8080. The CONNECT metadata (target hostname) is visible on the LAN, though the tunneled content is TLS-encrypted.
- **Scriptlets on sites with a strict content security policy**: element hiding CSS and scriptlets run on these sites (see [ADBLOCK_SYNTAX.md](ADBLOCK_SYNTAX.md#sites-with-a-content-security-policy)), but scriptlets that rely on `eval` or Trusted Types sinks can fail where the policy blocks them, as on GitHub or YouTube. Where the site collects policy reports, a scriptlet failing this way can be reported to the site.
- **No Windows Hello in Chrome/Edge**: Only ES256 passkeys are supported. Chromium on Windows only offers Windows Hello when RS256 is accepted, so Windows users must register with a phone, security key, passkey-capable password manager, or Firefox. See [Quick Start](QUICK_START.md#1-register-an-account).

## HTTP/3 and QUIC

ublproxy intercepts HTTPS over TCP; HTTP/2 also runs over TCP, so the HTTP version used over intercepted TCP does not change how QUIC is handled. **HTTP/3 runs over QUIC on UDP**, and ublproxy has no UDP proxy mode and does not terminate or inspect QUIC. Coverage therefore depends on the deployment mode and client behavior:

- **Transparent proxy mode**: The firewall rules redirect TCP ports 80 and 443 only. Without additional firewall handling, UDP 443/QUIC is not redirected to ublproxy and HTTP/3-capable clients can bypass filtering. Optional, opt-in firewall reject rules for UDP 443 are shown in [QUICK_START.md](QUICK_START.md#http3-and-quic). They only cover UDP port 443 (not alternate HTTP/3 ports advertised through Alt-Svc or HTTPS DNS records), also affect unrelated UDP 443 traffic, and work only where the firewall can send an ICMP error. Clients are not guaranteed to fall back to TCP, QUIC-only clients may fail, and fallback behavior or timing is client-dependent; no timing is guaranteed.
- **Explicit proxy mode**: Browsers and apps that honor the proxy send ordinary HTTP requests directly to the proxy and intercepted HTTPS through TCP CONNECT tunnels; ublproxy filters both. Apps that ignore proxy settings, or send QUIC directly to an origin, are not filtered. ublproxy does not proxy UDP/QUIC in this mode.
- **DNS resolver only (`--dns-port`, `0` disables)**: Host-level blocking applies only to fresh DNS lookups that reach the configured resolver; cached answers (including browser, OS, and upstream caches), existing connections, and clients using another resolver are not updated. For a blocked hostname, the resolver returns an authoritative answer: `0.0.0.0` for A, `::` for AAAA, and an empty authoritative answer for other query types. Because this happens at hostname lookup, a fresh blocked lookup can prevent the client from starting TCP or QUIC, but DNS mode provides no URL, cosmetic, or scriptlet filtering for allowed hosts.

**Local evidence vs. general guidance:** In a local single-host Chromium 157 test on Linux (fresh profile, self-signed origin advertising HTTP/3), direct browsing caused Chromium to send QUIC UDP packets only when the test certificate's public key was explicitly trusted; with an explicit proxy (HTTP or HTTPS to the proxy) configured, the same HTTPS origin was reached via TCP CONNECT and no QUIC UDP packets arrived at the origin. That is evidence for that test setup only, not a guarantee for other browsers, platforms, apps, or networks; normal browser CA trust for QUIC and other clients were not verified. General guidance is based on HTTP/3 using UDP and [RFC 9114](https://www.rfc-editor.org/rfc/rfc9114.html)'s expectation that clients attempt TCP-based HTTP when QUIC/UDP fails, together with the IPv4/IPv6 scope of the firewall examples in [QUICK_START.md](QUICK_START.md#http3-and-quic).

## How we compare

Browser columns cover full uBlock Origin and desktop Brave Shields.

| Feature | **ublproxy** | Privaxy | uBlock Origin | Brave Shields | Pi-hole | AdGuard Home |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|
| Approach | Proxy + DNS | Proxy | Extension | Browser | DNS | DNS |
| **Filtering** | | | | | | |
| Domain blocking | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| URL paths | ✓ | ✓ | ✓ | ✓ | — | — |
| Cosmetic filtering | ✓ | ✓ | ✓ | ✓ | — | — |
| Scriptlets | ✓ | ✓ | ✓ | ✓ | — | — |
| Custom lists | ✓ | Unverified | ✓ | ✓ | ✓ | ✓ |
| **Coverage** | | | | | | |
| Network-wide | ✓ | ✓ | — | — | ✓ | ✓ |
| Other mobile apps | Partial | Partial | — | — | DNS | DNS |
| Smart TVs | DNS | If compatible | — | — | DNS | DNS |
| **Management** | | | | | | |
| Central management | ✓ | ✓ | — | — | ✓ | ✓ |
| Personal rules | Passkey | Shared | Per profile | Per profile | Groups | Clients |
| Shared rules | ✓ | ✓ | — | — | ✓ | ✓ |
| **Trade-offs** | | | | | | |
| Runs a server | Yes | Yes | No | No | Yes | Yes |
| CA required | HTTPS only | HTTPS only | No | No | No | No |
| Fingerprint randomization | — | — | — | ✓ | — | — |

✓ Supported · — Outside scope · DNS blocks hostnames only.<br>
Privaxy supports custom rules. Custom list imports are unverified.

### Which one fits?

| Product | Best for |
|:---|:---|
| **ublproxy** | Household filtering with personal rules |
| Privaxy | Self-hosted proxy filtering |
| uBlock Origin | Fine-grained browser filtering |
| Brave Shields | Built-in browser privacy |
| Pi-hole | Network-wide DNS blocking |
| AdGuard Home | Per-device DNS settings |

**Setup.** The proxy server can run on your device. HTTPS filtering requires trusting the proxy's certificate authority (CA) and lets it read traffic. Protect the CA key and use consenting devices only.

**Coverage.** Apps may bypass proxy settings or reject the certificate. Sites can detect interception. [Passthrough](QUICK_START.md#what-decides-whether-a-connection-is-decrypted) skips filtering for that host. DNS only covers lookups sent to the resolver.

**Personal rules.** ublproxy sessions follow client IP. Shared addresses share a session. [Filter syntax](ADBLOCK_SYNTAX.md) covers a subset of uBlock Origin.

[Sources and scope](web/README.md#comparison-evidence-and-limits) · [Original Privaxy](https://github.com/Barre/privaxy) · [uBlock Origin](https://github.com/gorhill/uBlock) · [Brave Shields](https://brave.com/shields/) · [Pi-hole](https://pi-hole.net/) · [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome)

### Related projects

The [Privaxy fork](https://github.com/joshrmcdaniel/privaxy) adds LAN setup and statistics controls. [mitmproxy](https://docs.mitmproxy.org/stable/addons/overview/) offers programmable traffic inspection and replay.

## References

- See [QUICK_START.md](QUICK_START.md) for setup instructions (local and Docker).
- See [ADBLOCK_SYNTAX.md](ADBLOCK_SYNTAX.md) for the full filter syntax support matrix.
- See [CONTRIBUTING.md](CONTRIBUTING.md) for development.
