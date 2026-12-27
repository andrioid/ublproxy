import { defineConfig } from 'astro/config';

// SITE-07: publish a static project site under the GitHub Pages repository path.
export default defineConfig({
  site: 'https://andrioid.github.io',
  base: '/ublproxy',
  trailingSlash: 'always',
  output: 'static',
});
