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

Both servers expose `/ublproxy/`, matching the Pages project path. Preview requires a build first. `npm test` builds and checks the actual deployable HTML, metadata, local asset URLs, font files, comparison coverage, deployment configuration and diagram checkout bytes. `.github/workflows/pages.yml` runs this on website, root README or `.gitattributes` PRs and main pushes. Only main pushes or manual dispatch deploy `web/dist/`; PRs cannot deploy. GitHub Pages must use GitHub Actions as its source.

## Source and assets

- `src/pages/index.astro` preserves the homepage sections, metadata, Umami analytics and lightbox. The lightbox remains a small inline script; no hydration runtime is shipped.
- `src/styles/site.css` preserves the original palette, typography, layout and motion settings. `_brand.yml` records local font and logo paths.
- `src/components/BlockerComparison.astro` reads both tables under [How we compare](../README.md#how-we-compare) at build time. Edit the plain-text cells in the root README. Keep product order aligned with the component links. Bold row labels with empty cells start groups. The mobile picker compares two products or shows all six. Without JavaScript the full table scrolls horizontally.
- `public/` is copied unchanged to the build. It contains the favicon, portal screenshots, generated diagrams, share image and its editable `og-image.html` source. The screenshots use mock portal data, not browsing history. Keep screenshot and social metadata URLs under `/ublproxy/`.
- `arch-*.mmd` remain the diagram sources. `tools/diagrams/render.mjs` now writes `public/arch-*.svg`; run `./scripts/diagrams --check` to verify or `./scripts/diagrams` to regenerate. The SVGs were moved without visual changes.
- `.gitattributes` forces LF for `web/public/arch-*.svg` so `core.autocrlf=true` checkouts retain the renderer's exact bytes. The regression test uses an isolated Git repository under `tmp/`, checks all diagram bytes after checkout, and verifies that an unprotected text file converts to CRLF as a control. Git must be available when running website tests.
- To regenerate `public/og-image.png`, serve the site, open `/ublproxy/og-image.html`, wait for `document.fonts.ready`, and capture a 1200×630 screenshot. Store intermediate screenshots in the repository's `tmp/` directory, then replace the published image after review. The existing image is preserved.

## Font provenance

`public/fonts/JetBrainsMono-{Regular,Medium,SemiBold,Bold}.woff2` are unmodified normal-style weights 400, 500, 600 and 700 from [JetBrains Mono v2.304](https://github.com/JetBrains/JetBrainsMono/tree/v2.304/fonts/webfonts), tag object `cd5227bd1f61dff3bbd6c814ceaf7ffd95e947d9`. The upstream [SIL Open Font License](https://github.com/JetBrains/JetBrainsMono/blob/v2.304/OFL.txt) is redistributed as `public/fonts/OFL.txt`. `fonts.css` uses relative URLs, so both the homepage and the editable share-image HTML use these same local files. There are no Google Fonts preconnects or requests. The existing self-hosted Umami script and website ID remain unchanged.

## Comparison evidence and limits

Checked 30 December 2026 against project documentation. These tables describe typical setups. They do not rank speed, privacy or blocking effectiveness.

- [Original Privaxy](https://github.com/Barre/privaxy/blob/5dad688538bc7397d71d1c9cfd9d9d53bcf68032/README.md) documents proxy-wide filtering, bundled lists and custom rules. [Importing a list URL](https://github.com/Barre/privaxy/issues/92) is unverified.
- [Full uBlock Origin](https://github.com/gorhill/uBlock/wiki/Static-filter-syntax) supports cosmetic rules and scriptlets. Users can [subscribe to lists](https://github.com/gorhill/uBlock/wiki/Dashboard:-Filter-lists) in their browser profile.
- [Desktop Brave Shields](https://brave.com/shields/) includes [custom lists](https://brave.com/privacy-updates/10-custom-filter-lists/), [scriptlets](https://brave.com/privacy-updates/32-custom-scriptlets/) and [fingerprint randomization](https://support.brave.app/hc/en-us/articles/360022806212-How-do-I-use-Shields-while-browsing).
- [Pi-hole groups](https://docs.pi-hole.net/group_management/example/) and [AdGuard Home clients](https://adguard-dns.io/kb/adguard-home/clients/) let administrators assign DNS policies to devices.
- [ublproxy](../README.md#known-limitations) supports [selected filter syntax](../ADBLOCK_SYNTAX.md). HTTPS inspection needs certificate trust. Apps with certificate pinning may require passthrough.

## Dependency audit

Astro is pinned to 7.5.3 (the current stable npm release when this migration was checked). On 27 December 2026, `npm audit --omit=dev` reports five advisory entries through its `svgo` dependency: `css-what` 7 and `domutils` 3, plus dependent packages. Patched versions require major upgrades outside `svgo` 4.1.0's declared dependency ranges; no compatible upstream fix is currently available. Do not force transitive major-version overrides just to silence the audit. Here these packages are build tools processing repository-controlled sources; `public/` SVGs are copied unchanged, and the published site has no Node server or these dependencies. Recheck when updating Astro/SVGO, especially before adding untrusted SVG inputs. This limitation must accompany the PR's verification results.
