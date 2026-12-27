// Renders web/arch-*.mmd to the SVGs used by web/src/pages/index.astro.
//
//   node render.mjs           write the SVGs
//   node render.mjs --check   fail if a committed SVG is missing, out of date or has no source
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { render } from 'pele';

const WEB = new URL('../../web/', import.meta.url);
const OUTPUT = new URL('../../web/public/', import.meta.url);

// Matches the palette in web/src/pages/index.astro. The site loads the SVGs through <img>,
// which page CSS can't reach, so the colors are written into each file.
const THEME = {
  '--pele-bg': '#12121a', // behind edge labels; same as the card
  '--pele-fg': '#c8c8d0',
  '--pele-muted': '#c8c8d0',
  '--pele-line': '#00e5ff',
  '--pele-surface': '#12121a',
  '--pele-surface-alt': 'rgba(0,255,65,0.12)',
  '--pele-border': '#00ff41',
  '--pele-accent': '#00e5ff',
};

const FONT = 'monospace';

// Without a browser, pele assumes Arial widths. Common monospace fonts advance
// about 0.6em per character, and a constant gives the same SVG on every machine.
const measurer = { width: (text, size) => [...text].length * size * 0.6 };

function renderDiagram(source) {
  const { svg } = render(source, {
    fontFamily: FONT,
    fontFamilyMono: FONT,
    fontSize: 14,
    measurer,
  });
  const theme = Object.entries(THEME)
    .map(([name, value]) => `${name}:${value};`)
    .join('');
  const themed = svg.replace(/^(<svg [^>]*?style=")/, (root) => root + theme);
  if (themed === svg) throw new Error('no style attribute on the root <svg> to put the theme in');
  return themed + '\n';
}

function read(url) {
  try {
    return readFileSync(url, 'utf8');
  } catch (err) {
    if (err.code === 'ENOENT') return null;
    throw err;
  }
}

const check = process.argv.includes('--check');
const sources = readdirSync(WEB).filter((name) => /^arch-.*\.mmd$/.test(name)).sort();
if (sources.length === 0) throw new Error(`no arch-*.mmd files in ${fileURLToPath(WEB)}`);

let stale = false;
for (const name of sources) {
  const out = name.replace(/\.mmd$/, '.svg');
  const svg = renderDiagram(readFileSync(new URL(name, WEB), 'utf8'));
  if (!check) {
    writeFileSync(new URL(out, OUTPUT), svg);
    console.log(`Generated web/public/${out}`);
  } else if (read(new URL(out, OUTPUT)) !== svg) {
    console.error(`web/public/${out} is missing or out of date; run: mise run diagrams`);
    stale = true;
  }
}
// An SVG whose source is gone would still be deployed.
for (const name of readdirSync(OUTPUT).filter((name) => /^arch-.*\.svg$/.test(name))) {
  if (!sources.includes(name.replace(/\.svg$/, '.mmd'))) {
    console.error(`web/public/${name} has no .mmd source; delete it and its references`);
    stale = true;
  }
}
if (stale) process.exitCode = 1;
