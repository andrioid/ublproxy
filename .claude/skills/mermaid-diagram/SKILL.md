---
name: mermaid-diagram
description: Create, edit, and regenerate Mermaid architecture diagrams for the README and website. Use when the user asks to create, update, or regenerate diagrams.
allowed-tools: Bash(mise:*), Bash(node:*), Read, Write, Edit, Glob
---

# Mermaid Diagrams

Architecture diagrams are authored as Mermaid `.mmd` files and rendered to SVGs for the static website with [pele](https://github.com/obsidianmd/pele). The README uses inline mermaid code blocks (rendered natively by GitHub).

## Source files

| File | Purpose |
|------|---------|
| `web/arch-explicit.mmd` | Explicit proxy mode diagram |
| `web/arch-transparent.mmd` | Transparent proxy mode diagram |
| `web/arch-dns.mmd` | DNS resolver mode diagram |
| `web/public/arch-*.svg` | Rendered output, committed |
| `tools/diagrams/render.mjs` | Renderer and theme matching the website palette |

The `.mmd` files are the **source of truth**. The `.svg` files are generated from them and committed; never edit them by hand. CI fails if they are out of date. The README contains the same mermaid syntax inline as fenced code blocks.

`.gitattributes` keeps `web/public/arch-*.svg` at LF even with `core.autocrlf=true`, so Windows checkouts still match the renderer byte for byte. Keep this rule aligned with the output directory if diagrams move. `npm test --prefix web` checks an isolated Git checkout with conversion enabled; its temporary repository stays under `tmp/`.

When updating a diagram, update **both** the `.mmd` file and the corresponding mermaid code block in `README.md`.

## Generating SVGs

```bash
mise run diagrams           # write web/public/arch-*.svg
mise run diagrams --check   # only verify they are up to date (what CI runs)
```

This installs pele from `tools/diagrams/package-lock.json` (pinned, no install scripts) and needs Node, not a browser. It replaced `@mermaid-js/mermaid-cli` because mise blocked that install over weakened package trust evidence, and because its output depended on installed fonts, so CI couldn't compare SVGs. To upgrade pele, change the exact version in `tools/diagrams/package.json`, run `npm install --package-lock-only --ignore-scripts` there, re-render, and review the SVG diff.

## Previewing

Screenshot an SVG into `tmp/`, then use the Read tool on the PNG:

```bash
google-chrome --headless --window-size=900,500 --screenshot="$PWD/tmp/arch-explicit.png" "file://$PWD/web/public/arch-explicit.svg"
```

## Custom theme

`THEME` in `tools/diagrams/render.mjs` sets pele's CSS variables to match the website's palette. The values are written into each SVG, because the site loads them through `<img>` and page CSS can't reach them:

| pele variable | Value | Used for |
|---------------|-------|----------|
| `--pele-bg` | `#12121a` | behind edge labels (site `--bg-card`) |
| `--pele-fg`, `--pele-muted` | `#c8c8d0` | text, group titles (site `--text`) |
| `--pele-line`, `--pele-accent` | `#00e5ff` | arrows (site `--cyan`) |
| `--pele-surface` | `#12121a` | node fill |
| `--pele-surface-alt` | `rgba(0,255,65,0.12)` | group fill (drawn at half opacity) |
| `--pele-border` | `#00ff41` | node and group borders (site `--green`) |

If the website palette changes, update `THEME` and re-render.

## Mermaid syntax quick reference

The diagrams use `graph LR` (left-to-right flowchart):

```mermaid
graph LR
    A["Node A"] --> B["Node B"]
    B -->|"label"| C["Node C"]

    subgraph S["Group label"]
        D["Inside node"]
    end

    A --> S
    S --> C
```

Key syntax:
- `graph LR` — left to right. Use `graph TD` for top to bottom.
- `A["Label"]` — node with label
- `A --> B` — arrow from A to B
- `A -->|"text"| B` — arrow with label
- `subgraph name["Label"] ... end` — group nodes in a box
- `<br/>` — line break in labels

Full syntax reference: https://mermaid.js.org/syntax/flowchart.html

## Website integration

The generated SVGs are referenced in `web/src/pages/index.astro` as `<img>` tags inside `.arch-mode-card` divs:

```html
<div class="arch-mode-card">
  <h3>Explicit proxy</h3>
  <img src="arch-explicit.svg" alt="..." loading="lazy">
  <p>Description text.</p>
</div>
```

The SVGs have a transparent background and use colors from `render.mjs` that match the site's dark theme. No additional CSS styling is needed.

## README integration

The README contains the same diagrams as fenced mermaid code blocks:

````markdown
```mermaid
graph LR
    D1["Desktop"] --> P
    ...
```
````

GitHub renders these natively. The syntax should match the `.mmd` files exactly.

## Workflow: editing a diagram

1. Edit the `.mmd` source file in `web/`
2. Run `mise run diagrams`
3. Preview it (see above) and inspect the PNG with the Read tool
4. Iterate until it looks right
5. Update the matching mermaid code block in `README.md`
6. If adding a new diagram, add an `<img>` tag in `web/src/pages/index.astro`
7. Commit the `.mmd` and `.svg` together

## Adding a new diagram

1. Create `web/arch-newmode.mmd` with the mermaid source
2. Run `mise run diagrams` to generate the SVG, and commit both files
3. Add to `web/src/pages/index.astro` inside the `.arch-modes` grid:
   ```html
   <div class="arch-mode-card">
     <h3>New mode</h3>
     <img src="arch-newmode.svg" alt="Description" loading="lazy">
     <p>Caption text.</p>
   </div>
   ```
4. Add the mermaid code block to `README.md`
5. Update this table in the skill with the new file
