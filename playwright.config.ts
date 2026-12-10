import fs from 'node:fs';
import { defineConfig } from '@playwright/test';

const systemChromium = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || (fs.existsSync('/usr/bin/chromium') ? '/usr/bin/chromium' : undefined);

export default defineConfig({
  testDir: './tests/e2e',
  timeout: 30_000,
  retries: process.env.CI ? 1 : 0,
  reporter: [['list']],
  use: {
    baseURL: 'http://127.0.0.1:4399',
    headless: true,
    launchOptions: systemChromium ? { executablePath: systemChromium } : {},
  },
  webServer: {
    command: 'NODE_ENV=development HOST=127.0.0.1 PORT=4399 node ./dist/server/entry.mjs',
    url: 'http://127.0.0.1:4399/en/',
    reuseExistingServer: !process.env.CI,
    timeout: 30_000,
  },
});
