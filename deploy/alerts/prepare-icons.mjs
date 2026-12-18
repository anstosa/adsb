#!/usr/bin/env node
// regenerate transparent pngs from local svg sources
// ADSB_PLAYWRIGHT_MODULE=/absolute/path/to/playwright node deploy/alerts/prepare-icons.mjs
import { chmod, mkdir, readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const playwrightModule = process.env.ADSB_PLAYWRIGHT_MODULE;
// reuse a local test browser without adding an application dependency
if (!playwrightModule) {
  throw new Error("Set ADSB_PLAYWRIGHT_MODULE to an installed Playwright package directory.");
}

const require = createRequire(import.meta.url);
const { chromium } = require(playwrightModule);
const output = new URL("../../web/notification-icons/", import.meta.url);
await mkdir(output, { recursive: true });
// keep generated assets readable under restrictive operator umasks
await chmod(output, 0o755);
const browser = await chromium.launch();
try {
  const page = await browser.newPage({ viewport: { width: 96, height: 96 }, deviceScaleFactor: 1 });
  // keep rasterization offline
  await page.route("**/*", function rejectNetwork(route) {
    return route.abort();
  });
  // render only the four station-owned vectors
  for (const name of ["military", "medical", "news", "generic"]) {
    const source = await readFile(new URL(`./notification-icons/${name}.svg`, import.meta.url), "utf8");
    await page.setContent(`<!doctype html><meta charset="utf-8"><style>body{margin:0}</style>${source}`);
    const path = fileURLToPath(new URL(`${name}.png`, output));
    await page.locator("svg").screenshot({ path, omitBackground: true });
    await chmod(path, 0o644);
  }
} finally {
  await browser.close();
}
