import fs from 'node:fs';
import { defineConfig } from '@playwright/test';

const systemChromium = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || (fs.existsSync('/usr/bin/chromium') ? '/usr/bin/chromium' : undefined);
const port = Number.parseInt(process.env.PLAYWRIGHT_PORT || '4399', 10);
const baseURL = `http://127.0.0.1:${port}`;

export default defineConfig({
  testDir: './tests/e2e',
  timeout: 30_000,
  retries: process.env.CI ? 1 : 0,
  reporter: [['list']],
  use: {
    baseURL,
    headless: true,
    launchOptions: systemChromium ? { executablePath: systemChromium } : {},
  },
  webServer: {
    command: `NODE_ENV=development HOST=127.0.0.1 PORT=${port} node ./dist/server/entry.mjs`,
    url: `${baseURL}/en/`,
    reuseExistingServer: process.env.PLAYWRIGHT_REUSE_SERVER === '1',
    timeout: 30_000,
  },
});
