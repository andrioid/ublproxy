# Quick Start

## Run locally

```bash
go build -o ublproxy .
./ublproxy
```

On Windows:

```powershell
go build -o ublproxy.exe .
.\ublproxy.exe
```

## Run with Docker

```bash
docker run -d \
  -p 8080:8080 \
  -p 8443:8443 \
  -v ublproxy-data:/data \
  ghcr.io/andrioid/ublproxy:edge
```

### docker-compose.yml

```yaml
services:
  ublproxy:
    image: ghcr.io/andrioid/ublproxy:edge
    ports:
      - "8080:8080"
      - "8443:8443"
    volumes:
      - ublproxy-data:/data
    environment:
      - UBLPROXY_HOSTNAME=localhost
      - UBLPROXY_BLOCKLIST=https://easylist.to/easylist/easylist.txt,https://easylist.to/easylist/easyprivacy.txt
    restart: unless-stopped

volumes:
  ublproxy-data:
```

To use custom ports:

```yaml
services:
  ublproxy:
    image: ghcr.io/andrioid/ublproxy:edge
    ports:
      - "6080:6080"
      - "6443:6443"
    volumes:
      - ublproxy-data:/data
    environment:
      - UBLPROXY_HTTP_PORT=6080
      - UBLPROXY_HTTPS_PORT=6443
      - UBLPROXY_HOSTNAME=proxy.local
    restart: unless-stopped

volumes:
  ublproxy-data:
```

## Ports

The proxy listens on two ports:

- **HTTP** (default `8080`) — Setup page, CA certificate download, and mobile proxy (plain HTTP CONNECT for iOS/Android)
- **HTTPS** (default `8443`) — Proxy, management portal, and API

Both proxy ports are TCP only; ublproxy does not listen for QUIC/HTTP/3 on UDP. The optional DNS resolver listens over UDP and TCP on the configured `--dns-port` (53 in the examples below; `0` disables it).

```mermaid
graph TB
    subgraph Explicit["Explicit Proxy Mode (default)"]
        direction TB
        E_HTTP[":8080 HTTP"]
        E_HTTPS[":8443 HTTPS"]

        E_HTTP --- E_H1["Setup page / CA download"]
        E_HTTP --- E_H2["Mobile proxy (CONNECT)"]
        E_HTTP --- E_H3["PAC files"]

        E_HTTPS --- E_S1["Desktop proxy (CONNECT)"]
        E_HTTPS --- E_S2["Management portal"]
        E_HTTPS --- E_S3["API + WebAuthn"]
    end

    subgraph Transparent["Transparent Proxy Mode (--transparent)"]
        direction TB
        T_HTTP[":8080 HTTP"]
        T_HTTPS[":8443 HTTPS"]

        T_HTTP --- T_H1["Captive portal redirect"]
        T_HTTP --- T_H2["HTTP traffic forwarding"]
        T_HTTP --- T_H3["Setup page (on proxy hostname)"]

        T_HTTPS --- T_S1["SNI extraction + MITM"]
        T_HTTPS --- T_S2["Passthrough tunneling"]
        T_HTTPS --- T_S3["Portal (on proxy hostname)"]
    end
```

## HTTP/3 and QUIC

ublproxy filters HTTP/HTTPS over TCP. HTTP/3 is HTTP over QUIC, which uses UDP; ublproxy does not terminate, intercept, or proxy QUIC and has no UDP proxy mode. HTTP/2 also runs over TCP, so the HTTP version used over intercepted TCP does not change how QUIC is handled.

### Transparent proxy mode

The transparent firewall examples redirect TCP ports 80 and 443 only. UDP 443/QUIC is not redirected to ublproxy, so an HTTP/3-capable client can connect directly to the origin and bypass filtering. The iptables, nftables, and pf examples below each include a separate, optional, opt-in UDP 443 reject snippet scoped to the VLAN or interface. Where the firewall can return an ICMP error, this may encourage a client to use filtered TCP; it is best effort, not a guarantee, and fallback behavior or timing depends on the client.

The optional rules have limitations:

- They match only destination UDP port 443. HTTP/3 servers can advertise alternate UDP ports (for example through `Alt-Svc` or HTTPS DNS records), and traffic on those alternate ports is not covered.
- They match all UDP 443 traffic from the scoped interface or VLAN, not only QUIC. This can affect unrelated UDP 443 traffic, such as some WebRTC or other application flows.
- Clients or apps that require QUIC, or that do not retry over TCP after a block, may fail when UDP 443 is rejected.
- The optional UDP 443 rules are IPv4 only: the iptables and nftables snippets match IPv4 (the nftables rule uses an `ip protocol udp` match so it stays IPv4-only even in an `inet` chain), and the pf rule is scoped with `inet`. IPv6 is not covered by these snippets; add equivalent `ip6tables`, nftables `table ip6`/IPv6-only rules, or `pf` `inet6` rules and ensure IPv6 redirection and listeners are configured.
- `REJECT`/`block return` only sends an error where the firewall supports it. For example, pf notes that ICMP return options have no effect when operating as a bridge; a silent drop may be used instead, without any timing guarantee.

### Explicit proxy mode

Clients that honor the proxy send ordinary HTTP requests to it and HTTPS through a TCP `CONNECT` tunnel, both of which ublproxy filters. ublproxy has no UDP proxy or QUIC support, so apps that ignore proxy settings or send QUIC directly to an origin bypass filtering. The same limitation applies to HTTP/3-capable apps unless they are covered by transparent firewall handling.

### DNS resolver only

The built-in DNS resolver must be enabled with `--dns-port` (the default `0` disables it) and only affects fresh DNS lookups sent to that resolver. For a blocked hostname it returns an authoritative answer: `0.0.0.0` for A, `::` for AAAA, and an empty authoritative answer for other query types. This is independent of transport or HTTP version, so a fresh blocked lookup can prevent a client from starting TCP or QUIC. Cached answers reused without contacting ublproxy bypass it, as do existing connections and clients using another resolver; upstream caches do not bypass filtering for fresh lookups sent to ublproxy, because blocked hostnames are answered locally rather than forwarded. Allowed hosts are forwarded without HTTP-layer filtering; URL-path blocking, cosmetic filtering, and scriptlets require the proxy.

### Local evidence

A local single-host probe in this repository (Linux, Chromium 157, fresh profile, runtime host mapping, self-signed test origin) observed:

- With no proxy, Chromium sent QUIC UDP packets to the origin only when the test certificate's SPKI was explicitly allowlisted for the test; `--ignore-certificate-errors` alone did not produce QUIC traffic.
- With an explicit proxy (HTTP or HTTPS transport to the proxy) configured, the same HTTPS test origin loaded over TCP through the proxy via CONNECT and no QUIC UDP packets reached the origin.
- A local ublproxy binary started in explicit mode with the optional DNS resolver listened on TCP HTTP/HTTPS ports and UDP only for DNS; it had no UDP listener on the HTTPS port.

This is local evidence for that test setup only. It does not establish behavior for other browsers, OS versions, profiles, mobile devices, non-browser apps, or networks, and normal browser CA trust for QUIC was not verified.

### General guidance

HTTP/3 uses QUIC over UDP. [RFC 9114](https://www.rfc-editor.org/rfc/rfc9114.html) says clients SHOULD attempt TCP-based HTTP when UDP connectivity fails, but this is client-dependent: clients are not guaranteed to fall back, and fallback timing is not guaranteed. The firewall snippets here are optional examples, not a complete firewall policy; verify them against your OS/firewall and integrate them before permissive rules. See the authoritative references for [iptables REJECT](https://man7.org/linux/man-pages/man8/iptables-extensions.8.html), [nftables reject statements](https://netfilter.org/projects/nftables/manpage.html), and [pf.conf](https://man.openbsd.org/pf.conf).

## Blocklists

The `--blocklist` flag loads adblock filter lists into the baseline, applying to all traffic (authenticated and unauthenticated). You can specify it multiple times:

```bash
./ublproxy \
  --blocklist https://easylist.to/easylist/easylist.txt \
  --blocklist https://easylist.to/easylist/easyprivacy.txt
```

With environment variables (comma-separated):

```bash
UBLPROXY_BLOCKLIST="https://easylist.to/easylist/easylist.txt,https://easylist.to/easylist/easyprivacy.txt" ./ublproxy
```

In docker-compose:

```yaml
environment:
  - UBLPROXY_BLOCKLIST=https://easylist.to/easylist/easylist.txt,https://easylist.to/easylist/easyprivacy.txt
```

Authenticated users can add their own subscriptions (EasyList, EasyPrivacy, etc.) via the portal's Subscriptions page, which includes a "Popular Lists" section with one-click buttons.

"Refresh all" downloads your enabled subscriptions immediately, even if their cached copies are still fresh. It keeps the last good copy of any list that cannot be downloaded or read completely, skips disabled subscriptions and preserves unrelated cached lists. Downloads are shared by URL, but other users' loaded rules and network-wide loaded rules are not rebuilt. Your next page load uses the refreshed rules. If refreshes overlap for the same URL, the latest refresh started takes priority; an older response cannot replace it, even if the latest refresh fails.

The portal reports how many lists refreshed or failed. Each failed URL shows whether its previous cached copy is still usable or whether the list is unavailable because no usable cached copy exists. A refresh replaced by a newer one is reported as skipped. Each download has a 5-second timeout, so refreshing several unreachable lists can take longer. Other users continue browsing during the refresh.

### Finding which rule blocked a request

URL, connection-time (CONNECT/SNI), response-header and DNS blocks record the matching filter on the portal's Activity page and in the log (DNS blocks are logged at debug level):

```text
msg=blocked host=tracker.net ip=192.168.1.20 user=anon url=http://tracker.net/collect rule="*$ping,third-party"
```

Hostname-list entries show as `||host^` (the matching entry, which may be a parent domain). Connection-time and DNS blocks also show the matching hostname-list entry, including a parent domain when it caused the block. Response-header blocks show the original `$header=...` rule text. To disable a rule from a `--blocklist` list without editing the list, put the rule with `$badfilter` appended (e.g. `*$ping,third-party,badfilter`) in a local file and pass it as another `--blocklist` source. `$badfilter` only affects rules in the same layer: baseline `--blocklist` sources, or one user's own rules and subscriptions.

## Install the CA certificate

The proxy generates a CA certificate on first run. Your browser must trust this certificate for HTTPS filtering to work.

1. Visit `http://<host>:<http-port>/` (e.g. `http://localhost:8080/`) to download the CA certificate
2. Install and trust it on your platform — the setup page has detailed instructions for macOS, iOS, Android, Linux, Windows, and Firefox
3. **Restart your browser** after trusting the certificate — browsers cache certificate trust state and won't pick up changes until restarted

When running with Docker, the CA certificate persists in the mounted `/data` volume. Download it from the HTTP setup page or copy it directly from the volume (`ca.crt`).

## Configure your browser

The setup page at `http://<host>:<http-port>/` provides a PAC (Proxy Auto-Configuration) URL that routes all external traffic through the proxy. Configure it in your browser or OS network settings.

Alternatively, set `https://<host>:<https-port>` as an HTTPS proxy manually.

Explicit proxy filtering covers ordinary HTTP sent to the proxy and HTTPS sent through TCP `CONNECT` tunnels. QUIC/HTTP/3 is not proxied; apps that ignore proxy settings or use QUIC directly are not filtered. See [HTTP/3 and QUIC](#http3-and-quic).

### Mobile devices (iOS / Android)

Mobile devices cannot use the HTTPS proxy because iOS and Android don't support the `HTTPS` PAC proxy type. Use the mobile-specific PAC URL instead:

1. Open `http://<host>:<http-port>/` on your phone (scan the QR code on the setup page)
2. Download and install the CA certificate (see the setup page for platform-specific steps)
3. Configure your Wi-Fi proxy to **Automatic** with the URL: `http://<host>:<http-port>/mobile.pac`

The mobile PAC file routes traffic through the plain HTTP proxy on port 8080. Ad blocking and element hiding work identically to the desktop proxy.

## Custom rules

Administrators can maintain shared network rules and subscriptions independently
of their personal settings. Deployment lists retain operator ownership. See
[shared network filtering](NETWORK_FILTERING.md) for precedence, revision conflicts,
source-entry exclusions, history and network API endpoints.

Open **Network** as an administrator to add, edit or pause shared rules, choose
public subscriptions, refresh remote deployment lists, search source entries to
disable, and review previous/new settings in history. Deployment sources have
an origin label and cannot be removed or paused from the portal. Use deployment
configuration for LAN lists. Shared edits show saved and applied revisions;
reload settings to check completion. A failed or conflicting save preserves the
draft and asks you to reload before retrying.

On a new installation the first administrator can enable selected suggested
lists, choose none, or decide later. Existing installations are not prompted. Selected lists and first-run completion
are saved atomically, and an answered offer cannot be reopened.
In **Activity**, use **Review filtering change**, choose personal or network scope,
prepare a draft, then review its exact text and effects before applying it.
Blocked-request URL drafts omit query values and can match other requests to
the same path. A path Allow warns if CONNECT, SNI or DNS can remain blocked.
Recent allowed destinations are a separate admin-only hostname list with no
client information; their blocking drafts cover every path and subdomain.
Invalid custom network entries are refused. Broad rules need explicit informed
confirmation unless effectively restricted to one registrable site; widening
that scope or enabling a paused broad rule requires confirmation as well.
Host exceptions can turn off HTTPS inspection for the host and its subdomains.

Rules are evaluated in layers. User exceptions take the highest priority, followed by user blocks, then network baseline blocks from deployment sources and portal-managed network settings. This also applies to response-header (`@@…$header`) and scriptlet (`#@#+js(name)`) exceptions: personal exceptions suppress the matching baseline filtering for that user only. Scriptlet exceptions retain name-based matching within the exception's domain scope. Baseline exceptions do not suppress independent personal blocks or scriptlets.

**Show hidden elements** can help when a page stops scrolling because a hidden notice is waiting for you.

1. Copy the address of the stuck page. Sign in, open **Rules** and paste the address under **Show hidden elements**. The portal extracts the hostname locally. Only the hostname goes to the proxy.
2. Check the preview, including any `www` prefix. Select **Show for 10 minutes** and reload the stuck page.
3. Dismiss the notice yourself before the timer ends. Return to **Rules** and select **Undo now**, or let the timer expire. Reload again to restore normal hiding.

One exact hostname at a time can have a pause on your account. It applies to all tabs and devices associated with that account, across paths and ports. Other subdomains keep their settings. Restarting the proxy ends the pause. Reloading is necessary because the proxy cannot change pages already open.

Personal and network element hiding both pause, so ads can reappear. Blocking, HTTPS inspection, scriptlets and URL cleanup keep working. No saved rule or subscription changes. This cannot fix a blocked or broken dismissal script, a notice inside a frame on another hostname, or a page the proxy cannot filter, including on DNS-only devices.

**Remove tracking parameters** is off by default. To enable it for your account, sign in and open **Rules**. The switch takes effect on the next page navigation. Turning it off leaves your custom rules, subscriptions and network settings intact.

For example, opening `https://shop.example/?item=42&utm_source=mail&gclid=abc` sends `/?item=42` to the shop. The address bar, browsing history and copied links can still include the original parameters. Scripts on the page can read them.

The switch removes these exact, case-sensitive names on GET requests with `Sec-Fetch-Dest: document`.

- Click IDs include `gclid`, `fbclid` and `msclkid`.
- Campaign tags include `utm_source`, `utm_medium`, `utm_campaign`, `utm_content` and `utm_term`.

Requests from clients that omit that header, embedded frames, scripts and form POSTs are unaffected by the switch. HTTPS requires inspection. The proxy preserves [recognized signed downloads](ADBLOCK_SYNTAX.md#query-parameter-removal). A site can rely on a campaign tag or use another signing format. If a link breaks, turn cleanup off and reopen the original link, or add a personal exception such as `@@||shop.example^$removeparam=utm_source`.

If a network rule removes a parameter a site needs, add a personal exception such as `@@||shop.example^$removeparam=ref` to cancel the matching `ref` rule for that site. Use `@@||shop.example^$removeparam` to exempt the site from all network parameter removal. Other users keep their filtering. Both forms keep HTTPS inspection and ordinary blocking active. See [query parameter removal](ADBLOCK_SYNTAX.md#query-parameter-removal).

Header exceptions retain their URL, request-type and domain constraints. Bare `$header` exempts all header filters in scope; a named exception (for example `@@||example.com^$header=x-ad`) exempts only filters with the same header name and value condition (including regex or negation, when present). Other matching filters are still checked, and Activity/logs identify the first surviving block.

After ublproxy restarts, a user's own rules apply again once they open the portal on that device. They don't need to sign in again.

```mermaid
graph TB
    REQ["Incoming Request<br/>URL + hostname"] --> UE{"User exception<br/>@@rule?"}
    UE -->|Yes| ALLOW["Allow"]
    UE -->|No| UB{"User block<br/>rule?"}
    UB -->|Yes| BLOCK["Block"]
    UB -->|No| BB{"Network baseline block<br/>(deployment + portal)?"}
    BB -->|Yes| BLOCK
    BB -->|No| ALLOW

    style BLOCK fill:#e55,color:#fff
    style ALLOW fill:#5b5,color:#fff
```

### 1. Register an account

Visit `https://<host>:<https-port>/` and register a passkey. No username or password — the passkey is your identity. Anyone on the network can register.

The first account saved becomes admin automatically. If people register at the same time on a new installation, exactly one becomes admin; the others still register successfully as ordinary accounts. Once accounts exist, new registrations are ordinary accounts. An admin can grant admin rights to other users through the portal.

> **Windows (Chrome / Edge):** Windows Hello is not offered. ublproxy only supports ES256 passkeys, and Chromium only shows Windows Hello when the site also accepts RS256. Register with one of these instead:
>
> - **A phone** — pick "iPhone, iPad, or Android device" in the dialog and scan the QR code (passkey stored on the phone, needs Bluetooth on the PC)
> - **A hardware security key** (YubiKey, etc.)
> - **A password manager** that stores passkeys (e.g. 1Password, Bitwarden browser extension)
> - **Firefox**, which handles platform authenticators differently
>
> You can also skip the portal entirely and configure blocking server-side with `--blocklist`.

### 2. Manage rules via the API

All rule endpoints require a Bearer token from the login flow. Browser requests to the management API must come from the portal origin.

```bash
# List your rules
curl -s https://localhost:8443/api/rules \
  -H "Authorization: Bearer <token>"

# Create a rule
curl -s https://localhost:8443/api/rules \
  -X POST -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d '{"rule": "example.com##.ad-banner", "domain": "example.com"}'

# Disable a rule
curl -s https://localhost:8443/api/rules/1 \
  -X PATCH -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d '{"enabled": false}'

# Delete a rule
curl -s https://localhost:8443/api/rules/1 \
  -X DELETE -H "Authorization: Bearer <token>"
```

Rules follow [adblock filter syntax](https://adblockplus.org/filter-cheatsheet). Element hiding rules use `domain##selector` format.

The optional `domain` limits a rule to one site and its subdomains: `{"rule": "##.ad-banner", "domain": "example.com"}` works like `example.com##.ad-banner`, and `{"rule": "||ads.example.net^", "domain": "example.com"}` like `||ads.example.net^$domain=example.com`. The `domain` can't be used with network exceptions (`@@...`), because any of them can exempt a whole host from decryption and limiting it would turn that off. Write `$domain=` into the exception instead. The API refuses these with `400 Bad Request`, as well as a rule that already names different sites, a `domain` that isn't a single hostname, and hosts-file entries. Rules saved before `domain` was applied are limited the same way when they load. Network exceptions load unchanged, and other rules that can't be limited are skipped.

An element hiding rule whose selector can't be used, such as one with uBlock's procedural operators (`:has-text()`, `:style()`) or a CSS declaration block, is refused with `400 Bad Request` and the reason. See [ADBLOCK_SYNTAX.md](ADBLOCK_SYNTAX.md#extended-filtering--cosmetic-filters).

## Passthrough exceptions

Domains with a `@@` host-level exception rule are tunneled directly without MITM interception. The proxy relays encrypted bytes between client and upstream without seeing the traffic content. This is useful for sensitive sites like banking where you don't want the proxy to inspect traffic.

```mermaid
sequenceDiagram
    participant B as Browser
    participant P as ublproxy
    participant U as bank.com

    B->>P: CONNECT bank.com:443
    P->>P: isHostExcepted("bank.com")?
    Note over P: @@||bank.com^ matches
    P-->>B: 200 OK
    B->>P: TLS ClientHello
    P->>U: TLS ClientHello (forwarded)
    Note over B,U: TLS handshake completes<br/>directly between browser and bank
    B<<->>U: Encrypted traffic (proxy only sees bytes)
```

**Global exception** (in a blocklist file passed via `--blocklist`):

```
@@||bankofamerica.com^
@@||chase.com^
```

**Per-user exception** (via the portal UI or API):

```bash
curl -s https://localhost:8443/api/rules \
  -X POST -H "Content-Type: application/json" \
  -H "Authorization: Bearer <token>" \
  -d '{"rule": "@@||bankofamerica.com^"}'
```

Exception rules match the domain and all subdomains (e.g. `@@||bankofamerica.com^` also covers `www.bankofamerica.com`, `login.bankofamerica.com`, etc.).

Per-user exceptions only affect that user's traffic. Other users still get normal MITM filtering for the same domain unless they also add an exception.

### What decides whether a connection is decrypted

Before decryption the proxy knows only the device's IP address (and so whose rules apply) and the host from `CONNECT` or the TLS SNI. With that, each HTTPS connection gets one of four outcomes, in this order:

1. **Blocked**: a host-level block (`||ads.example^`, a hosts-file entry) refuses the connection. Nothing is decrypted.
2. **Explicit passthrough**: a personal or network `@@||host^` exception tunnels the encrypted bytes unchanged. Nothing on that host is filtered for those devices.
3. **Automatic passthrough**: a device that rejected ublproxy's certificate for the host is tunneled for a while (see [Passthrough behavior](#passthrough-behavior)).
4. **Interception**: everything else is decrypted so path rules, `$header`/`$csp`/`$removeparam` options, element hiding, resource stripping and scriptlets can apply.

ublproxy has no other switch between these. It never passes a host through by itself because the host has no named rule, because a site returned an unexpected response, or because of what kind of client connected.

Tradeoffs to weigh when adding `@@||host^`:

- Passthrough removes ublproxy from the host's traffic entirely: the site sees the device's own TLS and HTTP, and ublproxy decrypts less. It also turns off every rule for that host, including path blocks, element hiding and the stripping of blocked third-party `<script>`/`<iframe>` tags from its pages.
- Rules for *other* hosts still apply to requests a passed-through page makes, provided those other hosts are intercepted or host-blocked. Only the passed-through page itself stops being edited. A blocked third-party script then fails to load, which detection scripts can observe, instead of disappearing from the markup.
- Passing a host through because it "has no named rule" is rarely lossless. Generic path rules and generic element hiding in typical lists can apply to any host, and a page on an unnamed host can embed resources blocked by host rules. The offline measurement in `TestSelectiveInterceptionEligibility` shows this on synthetic fixtures. With host-only lists, a news page on an unnamed host was a heuristic candidate before decryption, but inspection modified it by stripping its embedded tracker script. A host is only safe to pass through when no loaded rule of any kind, including `$removeparam`, `$csp` and personal rules, can act on it. With mixed lists, no fixture was eligible, although an unrelated script and a plain page came through with their content unchanged. These are synthetic fixtures, not measurements of real browsing, and they don't model rule changes during long-lived connections.
- DNS-level blocking (`--dns-port`) is the cheapest and least visible layer, but works only per host and only for devices that use ublproxy's resolver.

## Transparent proxy mode

Transparent mode intercepts traffic redirected by a firewall without requiring any proxy configuration on client devices. Clients only need to install the CA certificate — the captive portal guides them through this.

```bash
./ublproxy --transparent --hostname=proxy.local \
  --blocklist https://easylist.to/easylist/easylist.txt
```

### How it works

1. A firewall rule redirects TCP port 80 and 443 traffic from a VLAN to the ublproxy ports
2. When a new device connects, its HTTP requests are intercepted and a captive portal page is shown with CA certificate installation instructions
3. Once the CA is installed, HTTPS MITM ad-blocking works transparently
4. The management portal is accessible at the proxy's own hostname/IP

The firewall rules below redirect TCP only; see [HTTP/3 and QUIC](#http3-and-quic) for UDP/QUIC behavior and the optional opt-in UDP 443 reject rules.

```mermaid
graph TB
    subgraph VLAN["VLAN (e.g. 10.0.10.0/24)"]
        DEV["New Device"]
    end

    subgraph FW["Firewall / Router"]
        NAT["NAT PREROUTING<br/>TCP :80 -> :8080<br/>TCP :443 -> :8443"]
    end

    subgraph PROXY["ublproxy (--transparent)"]
        HTTP[":8080 HTTP Handler"]
        HTTPS[":8443 TLS Handler"]

        HTTP --> CP{"Captive portal<br/>host?"}
        CP -->|"Yes + untrusted"| REDIR["302 -> Setup page"]
        CP -->|"No / trusted"| FWD["Forward to upstream"]
        CP -->|"Proxy hostname"| PORTAL["Serve portal"]

        HTTPS --> SNI["Extract SNI"]
        SNI --> BLK{"Blocked?"}
        BLK -->|Yes| CLOSE["Close connection"]
        BLK -->|No| EXC{"Excepted?"}
        EXC -->|"@@"| PASS["Passthrough<br/>(raw TCP relay)"]
        EXC -->|No| AUTO{"Client recently rejected<br/>cert for this host?"}
        AUTO -->|Yes| PASS
        AUTO -->|No| MITM["MITM<br/>(generate cert)"]
        MITM --> HS{"TLS handshake<br/>succeeds?"}
        HS -->|Yes| TRUST["Mark trusted +<br/>proxy requests"]
        HS -->|No| DROP["Close + record failure<br/>(no CA or cert-pinned)"]
    end

    DEV -->|"TCP :80"| NAT
    DEV -->|"TCP :443"| NAT
    NAT -->|":8080"| HTTP
    NAT -->|":8443"| HTTPS
```

### Device onboarding flow

```mermaid
sequenceDiagram
    participant D as New Device
    participant P as ublproxy
    participant OS as OS Captive Portal

    Note over D: Device joins VLAN

    D->>P: HTTP GET captive.apple.com
    P->>P: Client not trusted
    P-->>D: 302 -> http://proxy.local/setup

    D->>OS: "Captive portal detected"
    OS->>D: Show portal browser

    D->>P: GET http://proxy.local/setup
    P-->>D: Setup page (CA install instructions)

    Note over D: User downloads + installs CA cert

    D->>P: HTTPS to any site (SNI: example.com)
    P->>P: MITM with generated cert
    D->>P: TLS handshake succeeds (trusts CA)
    P->>P: Mark 10.0.10.x as trusted
    P-->>D: Proxied response (ads blocked)

    Note over D: Subsequent HTTP requests<br/>pass through normally
```

### Firewall setup (Linux, iptables)

Redirect traffic from a VLAN interface (e.g. `br-vlan10`) to ublproxy. The proxy itself must be excluded to prevent loops.

```bash
# Get the UID of the ublproxy process (run as a dedicated user)
PROXY_UID=$(id -u ublproxy)

# Redirect HTTP (port 80) to ublproxy HTTP port
iptables -t nat -A PREROUTING -i br-vlan10 -p tcp --dport 80 \
  -j REDIRECT --to-port 8080

# Redirect HTTPS (port 443) to ublproxy HTTPS port
iptables -t nat -A PREROUTING -i br-vlan10 -p tcp --dport 443 \
  -j REDIRECT --to-port 8443

# Exclude proxy's own outbound traffic from redirection (prevents loops)
iptables -t nat -A OUTPUT -m owner --uid-owner $PROXY_UID -j RETURN
```

Optionally, reject IPv4 UDP 443 from the VLAN to encourage TCP fallback. This is a separate opt-in rule: copying the required TCP redirect block above does not reject UDP. It matches all UDP 443 from the VLAN, not only QUIC; place it before permissive FORWARD rules:

```bash
# Optional (opt-in): reject IPv4 UDP 443 from the VLAN to encourage TCP fallback.
# Matches all UDP 443 from the VLAN, not only QUIC; place before permissive FORWARD rules.
iptables -I FORWARD 1 -i br-vlan10 -p udp --dport 443 \
  -j REJECT --reject-with icmp-port-unreachable
```

### Firewall setup (Linux, nftables)

```nft
table ip nat {
  chain prerouting {
    type nat hook prerouting priority dstnat;

    # Redirect VLAN traffic to ublproxy
    iifname "br-vlan10" tcp dport 80 redirect to :8080
    iifname "br-vlan10" tcp dport 443 redirect to :8443
  }

  chain output {
    type nat hook output priority -100;

    # Exclude proxy process from redirection
    meta skuid ublproxy return
  }
}
```

Optionally, add an IPv4 UDP 443 reject rule to an existing filter `forward` chain before permissive rules. This is a rule snippet only: do not create a new table or chain with a permissive policy, and do not replace an existing default-drop policy. The `ip protocol udp` match keeps the rule IPv4-specific even if the existing chain belongs to an `inet` table; it matches all UDP 443 from the VLAN, not only QUIC:

```nft
# Optional (opt-in): add to an existing forward chain before permissive rules.
# IPv4-only via `ip protocol udp` (including in an inet chain); all UDP 443 from the VLAN, not only QUIC.
iifname "br-vlan10" ip protocol udp udp dport 443 reject with icmp type port-unreachable
```

### Firewall setup (macOS, pf)

```
# /etc/pf.conf
rdr on en0 proto tcp from any to any port 80 -> 127.0.0.1 port 8080
rdr on en0 proto tcp from any to any port 443 -> 127.0.0.1 port 8443
```

Optionally, reject IPv4 UDP 443 from the LAN interface to encourage HTTP/3 clients to retry over filtered TCP; fallback is not guaranteed and depends on the client. `block return` sends an ICMP unreachable response for UDP, and `quick` makes this rule final even if later `pass` rules match:

```
# Optional (opt-in): IPv4 only; matches all UDP 443 arriving on en0, not only QUIC.
block return in quick on en0 inet proto udp from any to any port 443
```

```bash
sudo pfctl -f /etc/pf.conf
sudo pfctl -e
```

### Docker (transparent mode)

```yaml
services:
  ublproxy:
    image: ghcr.io/andrioid/ublproxy:edge
    network_mode: host   # required for transparent proxy
    environment:
      - UBLPROXY_TRANSPARENT=true
      - UBLPROXY_HOSTNAME=proxy.local
      - UBLPROXY_BLOCKLIST=https://easylist.to/easylist/easylist.txt
    volumes:
      - ublproxy-data:/data
    restart: unless-stopped

volumes:
  ublproxy-data:
```

Network mode `host` is required so ublproxy receives the redirected traffic directly. The firewall rules—including any optional UDP 443 reject rule—must be configured on the Docker host.

### Captive portal

When a device first connects to the VLAN, its OS performs a connectivity check (e.g. `captive.apple.com` for iOS/macOS, `connectivitycheck.gstatic.com` for Android). In transparent mode, ublproxy intercepts these HTTP requests from devices that haven't installed the CA certificate and redirects them to the setup page. The OS detects this as a captive portal and shows the setup page in a browser window.

Once the CA certificate is installed and the device completes an intercepted HTTPS TLS handshake through the proxy, captive portal redirects stop for that IP address. This setup status is stored in the `--db` database across restarts and expires 24 hours after the latest successful intercepted handshake. Connectivity probes, portal verification, passthrough connections and restarts do not extend it. Expiry is checked in memory immediately. A background worker coalesces repeated successes per IP and normally persists them within one second, also removing stale database records without requiring a probe. Storage waits and retries never block setup reads or handshake tracking. An orderly transparent-mode shutdown (Ctrl+C or SIGTERM) stops traffic and flushes pending records before closing the database, with a five-second timeout for the final flush. An abrupt termination or storage failure can lose unflushed hints and cause setup prompts to return after restart; it cannot extend an existing hint's expiry. Final flush failures are reported.

Setup status only suppresses setup prompts; it never signs a user in, grants permissions, changes filtering or restores certificate-pinning passthrough state. DHCP may give a remembered IP to another device, which can then miss the setup prompt until the record expires. That device can still open `/setup` manually; successful intercepted HTTPS renews the 24-hour window. Shared IP addresses have the same prompt limitation.

Without `--hostname`, the setup URL uses the detected LAN IP, which is recognized as the portal over HTTP. Other private addresses and unrelated hostnames remain upstream destinations. Both modes provide the CA download, Apple profile and setup QR code over HTTP and HTTPS. In transparent mode the Apple profile installs only the CA certificate; explicit mode also includes the mobile PAC settings.

For remote devices using the default `--hostname=localhost`, the transparent setup wizard explains that automatic verification and passkey registration require the operator to configure a domain name that resolves to the proxy on the LAN, for example `--hostname=proxy.local`. It omits the unreachable localhost verification request and management link, and asks the user to test HTTPS browsing instead of claiming verification. Localhost verification remains available when setup is opened locally. Using an IP literal for verification is also unavailable on the transparent TLS listener because browsers omit SNI for IP addresses; WebAuthn additionally needs a domain name. Once a resolvable hostname is configured, reopen setup using that name. Explicit-mode setup retains its existing verification and proxy configuration behavior.

### Passthrough behavior

Passthrough (`@@||domain^`) works the same as in explicit mode. The proxy extracts the SNI hostname from the TLS ClientHello, checks exception rules, and relays the raw TCP connection to the upstream server without MITM.

Passthrough also turns on automatically, in both modes, when a device rejects the proxy's certificate for a host, as certificate-pinned apps do. The first connection fails, and that device's later connections to the host pass through for an hour. Dropped connections and timeouts only count after three failures within 10 minutes, or after one failure within 24 hours of the last switch to passthrough, unless an intercepted connection to that host has succeeded since passthrough ended. Devices are told apart by IP address, so others are not affected unless they share one (e.g. behind NAT).

A device without the CA certificate also rejects the proxy's certificate, so hosts it visits before setup pass through unfiltered. This is cleared the first time the device completes an intercepted HTTPS connection after installing the CA.

### Limitations

- **No SNI = no proxy**: Clients that don't send the SNI extension in TLS ClientHello (very rare) cannot be proxied. The connection is closed.
- **HTTP/3/QUIC is not intercepted**: The firewall examples redirect TCP only. UDP 443/QUIC is not redirected to ublproxy, so HTTP/3-capable clients can bypass filtering unless you opt into the UDP 443 reject rule or otherwise handle QUIC. See [HTTP/3 and QUIC](#http3-and-quic).
- **HTTP-only captive portal**: The captive portal is triggered via HTTP connectivity checks. If a device only makes HTTPS requests, the captive portal won't trigger (the TLS handshake will fail with a certificate error instead).
- **WebAuthn needs a domain name**: The management portal is served over HTTPS on the proxy's hostname, but WebAuthn requires a stable origin. Configure `--hostname` with a domain name (not an IP) for WebAuthn to work.

## DNS resolver

For devices that can't install a CA certificate — smart TVs, game consoles, IoT devices — ublproxy can run a built-in DNS resolver when `--dns-port` is set. The default `0` disables it.

```bash
./ublproxy --dns-port 53 \
  --blocklist https://easylist.to/easylist/easylist.txt
```

When a fresh DNS query arrives for a blocked hostname, the resolver returns an authoritative answer: A queries get `0.0.0.0`, AAAA queries get `::`, and other query types get an empty authoritative answer. Queries for other hostnames are forwarded to the upstream resolver (default: `1.1.1.1:53`, configurable with `--dns-upstream`). Cached answers (in browsers, operating systems, or other DNS caches) and existing connections are not updated; clients using another resolver are not covered.

### What it covers

The DNS resolver only applies **host-level rules** from your blocklists — entries like `||ads.example.com^` or `0.0.0.0 tracker.example.net`. URL-path blocking, cosmetic filtering, scriptlet injection, and `$removeparam` require the full HTTP proxy.

Host-level blocking is independent of transport and HTTP version: a fresh blocked lookup can prevent the device from starting TCP or QUIC, so HTTP/3 to blocked hosts is also blocked when the device uses this resolver. Cached answers and clients that bypass the configured resolver are not covered. Allowed hosts are forwarded without HTTP-layer filtering.

### Per-user rules

DNS queries are matched to users by client IP, using the same session mapping as the proxy. If a user has logged in via the portal from their IP, their per-user rules and exceptions apply to DNS queries from that IP too.

### Port 53 and privileges

Port 53 requires elevated privileges on most systems. Options:

- **Linux**: `sudo setcap cap_net_bind_service=+ep ./ublproxy` (run as non-root with bind capability)
- **macOS**: Run as root, or use a high port (`--dns-port 5353`) with `pf` redirect
- **Docker**: Add `-p 53:53/udp -p 53:53/tcp` to your `docker run` command

### Docker with DNS

```bash
docker run -d \
  -p 8080:8080 \
  -p 8443:8443 \
  -p 53:53/udp \
  -p 53:53/tcp \
  -v ublproxy-data:/data \
  -e UBLPROXY_DNS_PORT=53 \
  ghcr.io/andrioid/ublproxy:edge
```

### Configuring devices

Point your device's DNS settings to the IP address running ublproxy. On most devices this is in the network/Wi-Fi settings. You can also configure your router's DHCP to distribute ublproxy's IP as the DNS server for the entire network.

## CLI flags and environment variables

All flags can also be set via environment variables. Environment variables take precedence over defaults but CLI flags take precedence over environment variables.

| Flag | Env var | Default | Description |
|------|---------|---------|-------------|
| `--addr` | `UBLPROXY_ADDR` | `0.0.0.0` | Address to listen on |
| `--http-port` | `UBLPROXY_HTTP_PORT` | `8080` | HTTP port for setup page, CA certificate download, and mobile proxy |
| `--https-port` | `UBLPROXY_HTTPS_PORT` | `8443` | HTTPS port for proxy, portal, and API |
| `--hostname` | `UBLPROXY_HOSTNAME` | `localhost` | Portal hostname for WebAuthn and TLS cert (must be a domain, not an IP) |
| `--ca-dir` | `UBLPROXY_CA_DIR` | `~/.ublproxy` | Directory for CA certificate and key |
| `--db` | `UBLPROXY_DB` | `~/.ublproxy/ublproxy.db` | Path to SQLite database |
| `--blocklist` | `UBLPROXY_BLOCKLIST` | *(none)* | Path or URL to a blocklist file (repeatable, comma-separated in env var) |
| `--transparent` | `UBLPROXY_TRANSPARENT` | `false` | Run in transparent proxy mode (intercept redirected traffic) |
| `--dns-port` | `UBLPROXY_DNS_PORT` | `0` (disabled) | DNS resolver port for host-level blocking (0 disables) |
| `--dns-upstream` | `UBLPROXY_DNS_UPSTREAM` | `1.1.1.1:53` | Upstream DNS resolver address |
| `--log-level` | `UBLPROXY_LOG_LEVEL` | `info` | Log verbosity: `debug`, `info`, `warn`, `error`. Use `debug` to log all proxied requests. |
