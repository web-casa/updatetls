import { defineConfig } from 'astro/config';
import node from '@astrojs/node';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
  site: 'https://updatetls.com',
  output: 'server',
  adapter: node({
    mode: 'standalone',
  }),
  vite: {
    plugins: [tailwindcss()],
    build: {
      // Keep all bundled <script> modules as external /_astro/*.js assets so strict CSP (no 'unsafe-inline') never blocks small hoisted scripts.
      assetsInlineLimit: 0,
    },
  },
});
