// Loads generated visualisation HTML files in headless Chromium (Playwright) and reports, per file:
// console errors / CSP violations, whether the expected renderer produced output, and window.__xss.
// Usage: node browser_check.js <out.json> <screenshot_dir|-> <file1.html:kind> [...]
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');

const CHECKS = {
  vis: () => !!(window.WCViz && WCViz.graph && document.querySelector('.wc-main canvas')),
  echarts: () => !!(window.WCViz && WCViz.chart && window.echarts && echarts.getInstanceByDom(WCViz.chart.getDom()) &&
                    document.querySelector('.wc-main canvas')),
  leaflet: () => !!(window.WCViz && WCViz.map && document.querySelectorAll('.leaflet-overlay-pane path, .leaflet-marker-pane .wc-cluster, .leaflet-overlay-pane canvas').length > 0),
  leaflet_online: () => !!(window.WCViz && WCViz.map && document.querySelectorAll('.leaflet-overlay-pane path').length > 150),
  dashboard: () => document.querySelectorAll('.wc-widget').length > 0 && document.querySelectorAll('.wc-widget canvas').length >= 5 &&
                   Object.values(WCViz.widgets).every(Boolean),
};

(async () => {
  const [outFile, shotDir, ...items] = process.argv.slice(2);
  const browser = await chromium.launch({ args: ['--no-sandbox'] });
  const results = {};
  for (const item of items) {
    const idx = item.lastIndexOf(':');
    const file = item.slice(0, idx), kind = item.slice(idx + 1);
    const ctx = await browser.newContext({ viewport: { width: 1280, height: kind === 'dashboard' ? 1700 : 800 }, deviceScaleFactor: 1 });
    // Block every network request that is not the local file (tiles etc. are unreachable offline).
    await ctx.route('**/*', (route) => route.request().url().startsWith('file:') || route.request().url().startsWith('data:')
      ? route.continue() : route.abort());
    const page = await ctx.newPage();
    const errors = [];
    page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
    page.on('pageerror', (e) => errors.push('pageerror: ' + e.message));
    page.on('dialog', async (d) => { errors.push('dialog: ' + d.message()); await d.dismiss(); });
    const r = { errors };
    try {
      await page.goto('file://' + path.resolve(file), { waitUntil: 'load' });
      await page.waitForFunction(() => window.WCViz && WCViz.ready, null, { timeout: 15000 });
      await page.waitForTimeout(kind === 'vis' || kind === 'dashboard' || kind === 'leaflet_online' ? 2500 : 1200);
      r.rendered = await page.evaluate(CHECKS[kind]);
      if (shotDir !== '-') {
        await page.screenshot({ path: path.join(shotDir, 'viz_' + path.basename(file, '.html') + '.png') });
      }
      // Interact: click the centre of the visualisation and search, to exercise event handlers.
      if (kind === 'vis') {
        await page.fill('input[type=search]', 'script');
        await page.press('input[type=search]', 'Enter');
        await page.waitForTimeout(600);
        r.detailsShown = await page.evaluate(() => !document.getElementById('wc-details').hidden);
        if (shotDir !== '-') {
          await page.screenshot({ path: path.join(shotDir, 'viz_' + path.basename(file, '.html') + '_details.png') });
        }
      }
      if (kind === 'leaflet' || kind === 'leaflet_online') {
        r.markers = await page.evaluate(() => document.querySelectorAll('.leaflet-interactive').length);
      }
      r.unsafeLinks = await page.evaluate(() => Array.from(document.querySelectorAll('a[href]'))
        .filter((a) => !/^(https?:|data:|blob:|#$)/.test(a.getAttribute('href'))).length);
      r.xss = await page.evaluate(() => window.__xss === undefined ? null : window.__xss);
      r.injected = await page.evaluate(() => document.querySelectorAll('img[src="x"]').length +
        Array.from(document.scripts).filter((x) => !x.type && /__xss/.test(x.textContent)).length);
      r.vizErrors = await page.evaluate(() => (window.WCViz && WCViz.errors) || []);
    } catch (e) {
      r.exception = String(e);
    }
    results[file] = r;
    await ctx.close();
  }
  await browser.close();
  fs.writeFileSync(outFile, JSON.stringify(results, null, 2));
})();
