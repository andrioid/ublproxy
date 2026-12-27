# Public website

The website implements SITE-01 through SITE-07. It is built with Astro in static mode; no server adapter or client framework is needed. The Go portal in `static/` is separate.

Use Node 24 (the repository's configured version):

```sh
npm ci --prefix web
npm test --prefix web
npm run dev --prefix web
npm run preview --prefix web
node .agents/skills/requirements-yaml/scripts/check.mts check --strict
```

Both servers expose `/ublproxy/`, matching the Pages project path. Preview requires a build first. `npm test` builds and checks the actual deployable HTML, metadata, local asset URLs, font files, comparison coverage, deployment configuration and diagram checkout bytes. `.github/workflows/pages.yml` runs this on website or `.gitattributes` PRs and main pushes. Only main pushes or manual dispatch deploy `web/dist/`; PRs cannot deploy. GitHub Pages must use GitHub Actions as its source.

## Source and assets

- `src/pages/index.astro` preserves the homepage sections, metadata, Umami analytics and lightbox. The lightbox remains a small inline script; no hydration runtime is shipped.
- `src/styles/site.css` preserves the original palette, typography, layout and motion settings. `_brand.yml` records local font and logo paths.
- `src/components/ProxyComparison.astro` and the root README carry the comparison; keep their claims aligned.
- `public/` is copied unchanged to the build. It contains the favicon, portal screenshots, generated diagrams, share image and its editable `og-image.html` source. The screenshots use mock portal data, not browsing history. Keep screenshot and social metadata URLs under `/ublproxy/`.
- `arch-*.mmd` remain the diagram sources. `tools/diagrams/render.mjs` now writes `public/arch-*.svg`; run `./scripts/diagrams --check` to verify or `./scripts/diagrams` to regenerate. The SVGs were moved without visual changes.
- `.gitattributes` forces LF for `web/public/arch-*.svg` so `core.autocrlf=true` checkouts retain the renderer's exact bytes. The regression test uses an isolated Git repository under `tmp/`, checks all diagram bytes after checkout, and verifies that an unprotected text file converts to CRLF as a control. Git must be available when running website tests.
- To regenerate `public/og-image.png`, serve the site, open `/ublproxy/og-image.html`, wait for `document.fonts.ready`, and capture a 1200×630 screenshot. Store intermediate screenshots in the repository's `tmp/` directory, then replace the published image after review. The existing image is preserved.

## Font provenance

`public/fonts/JetBrainsMono-{Regular,Medium,SemiBold,Bold}.woff2` are unmodified normal-style weights 400, 500, 600 and 700 from [JetBrains Mono v2.304](https://github.com/JetBrains/JetBrainsMono/tree/v2.304/fonts/webfonts), tag object `cd5227bd1f61dff3bbd6c814ceaf7ffd95e947d9`. The upstream [SIL Open Font License](https://github.com/JetBrains/JetBrainsMono/blob/v2.304/OFL.txt) is redistributed as `public/fonts/OFL.txt`. `fonts.css` uses relative URLs, so both the homepage and the editable share-image HTML use these same local files. There are no Google Fonts preconnects or requests. The existing self-hosted Umami script and website ID remain unchanged.

## Comparison evidence and limits

Checked upstream sources on 27 December 2026:

- [Original Privaxy README at 5dad688](https://github.com/Barre/privaxy/blob/5dad688538bc7397d71d1c9cfd9d9d53bcf68032/README.md): URL filtering, injection, automatic lists, custom filters, exclusions, UI, local setup and server deployment.
- [Linked fork README at d330230](https://github.com/joshrmcdaniel/privaxy/blob/d330230d40658b738b72ccd8048daf8af25a0b0b/README.md): LAN/CA/PAC setup, one shared UI account, inclusion/exclusion policy, current uBO compatibility caveats, optional statistics, privacy levels and retention.
- mitmproxy's upstream [addons](https://docs.mitmproxy.org/stable/addons/overview/), [capture modes](https://docs.mitmproxy.org/stable/concepts/modes/) and [blocking/body modification](https://docs.mitmproxy.org/stable/overview/features/) documentation: programmable hooks and routing options; built-in flow filtering is distinct from ABP subscriptions.

These are documentation-based comparisons. No comparative throughput, memory, security or filtering-effectiveness benchmark was run, and no unspecified third-party addon was certified. A feature absent from a project's documentation is described as undocumented, not impossible. Check the actual addon, version, lists and household devices before choosing. Keep limitations such as certificate pinning, ublproxy's IP-bound sessions and partial filter support visible alongside advantages. Keep compression details with the proxy behavior documentation rather than repeating a transient limitation in comparisons. [Pi-hole groups](https://docs.pi-hole.net/group_management/) and [AdGuard Home clients](https://adguard-dns.io/kb/adguard-home/clients/) also support device policies; those must not be described as unique to ublproxy.

## Dependency audit

Astro is pinned to 7.5.3 (the current stable npm release when this migration was checked). On 27 December 2026, `npm audit --omit=dev` reports five advisory entries through its `svgo` dependency: `css-what` 7 and `domutils` 3, plus dependent packages. Patched versions require major upgrades outside `svgo` 4.1.0's declared dependency ranges; no compatible upstream fix is currently available. Do not force transitive major-version overrides just to silence the audit. Here these packages are build tools processing repository-controlled sources; `public/` SVGs are copied unchanged, and the published site has no Node server or these dependencies. Recheck when updating Astro/SVGO, especially before adding untrusted SVG inputs. This limitation must accompany the PR's verification results.
