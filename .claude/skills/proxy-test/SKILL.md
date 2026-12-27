---
name: proxy-test
description: Verify ublproxy ad-blocking behavior by comparing responses with and without the proxy using curl. Use when the user asks to test, verify, or compare proxy behavior against a website.
allowed-tools: Bash(curl:*), Bash(mise:*), Bash(diff:*)
---

# Verifying Proxy Behavior with curl

Test ublproxy's ad-blocking (request blocking and element hiding CSS injection) by comparing curl responses with and without the proxy.

Follow the steps in `CONTRIBUTING.md`, from "Manual testing with curl" to "Comparing proxy vs direct". Save responses in `tmp/`.

First check which rules the blocklist has for the target, so you know what to expect:

```bash
grep "example.is##" examples/is.rules   # element hiding for the domain
grep "||.*example" examples/is.rules    # URL blocking
grep "^##" examples/is.rules            # element hiding on all sites
```

## Troubleshooting

- **"proxy is not running"** — start the proxy first with `mise run dev -- --blocklist examples/is.rules`
- **Connection refused** — verify the proxy is listening: `curl --proxy https://127.0.0.1:8443 --proxy-insecure -k https://example.com`
- **No CSS injection** — the page may not be HTML, may contain no element that a rule matches, or may use an unsupported compression (gzip, brotli and zstd work). Check `Content-Encoding` with `curl -D-`.
- **Elements not found** — the site may have been redesigned since the blocklist rules were written. The selectors may no longer match anything in the server-rendered HTML (some elements are only added by JavaScript at runtime).
