// Feature checks for the visualisation improvements (keyboard stepping, table views, SVG/CSV export,
// large aggregated graphs).  Usage: node browser_features.js <out.json> <shot_dir|-> <graph.html> <big.html> <bar.html> <dash.html>
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');

(async () => {
  const [outFile, shotDir, graphFile, bigFile, barFile, dashFile] = process.argv.slice(2);
  const browser = await chromium.launch({ args: ['--no-sandbox'] });
  const res = {};
  async function open(file, w, h) {
    const ctx = await browser.newContext({ viewport: { width: w || 1280, height: h || 800 } });
    await ctx.route('**/*', (r) => r.request().url().startsWith('file:') ? r.continue() : r.abort());
    const page = await ctx.newPage();
    const errors = [];
    page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
    page.on('pageerror', (e) => errors.push('pageerror: ' + e.message));
    const t0 = Date.now();
    await page.goto('file://' + path.resolve(file));
    await page.waitForFunction(() => window.WCViz && WCViz.ready, null, { timeout: 30000 });
    // capture downloads instead of saving
    await page.evaluate(() => { WCViz.downloadText = (c, m, f) => { (window.__dl = window.__dl || []).push({c, m, f}); }; });
    return { ctx, page, errors, t0 };
  }
  const shot = async (page, name) => { if (shotDir !== '-') { await page.screenshot({ path: path.join(shotDir, name + '.png') }); } };

  // graph: keyboard, table, svg, csv
  {
    const { ctx, page, errors } = await open(graphFile);
    await page.waitForTimeout(1500);
    await page.focus('.wc-canvas');
    await page.keyboard.press('n');
    const r = {};
    r.status = await page.evaluate(() => document.getElementById('wc-status').textContent);
    r.selected = await page.evaluate(() => WCViz.graph.network.getSelectedNodes().length);
    await page.keyboard.press('Enter');
    r.details = await page.evaluate(() => !document.getElementById('wc-details').hidden);
    await page.click('button:has-text("Table")');
    r.tables = await page.evaluate(() => document.querySelectorAll('.wc-main table.wc-table').length);
    r.rows = await page.evaluate(() => document.querySelectorAll('.wc-main table.wc-table tbody tr').length);
    await shot(page, 'feat_graph_table');
    await page.click('button:has-text("Nodes CSV")');
    await page.click('button:has-text("Table")');
    await page.click('button:has-text("SVG")');
    await page.click('button:has-text("Cluster")');
    await page.waitForTimeout(600);
    r.clusters = await page.evaluate(() => Object.keys(WCViz.graph.network.body.nodes).filter((id) => WCViz.graph.network.isCluster(id)).length);
    await shot(page, 'feat_graph_cluster');
    r.downloads = await page.evaluate(() => (window.__dl || []).map((d) => ({ m: d.m, f: d.f, c: d.c.slice(0, 20000) })));
    r.csvCell = await page.evaluate(() => [WCViz.csvCell('=HYPERLINK("x")'), WCViz.csvCell('-12.5'), WCViz.csvCell('@SUM(A1)'), WCViz.csvCell('a,b')]);
    r.xss = await page.evaluate(() => window.__xss === undefined ? null : window.__xss);
    r.errors = errors;
    res.graph = r;
    await ctx.close();
  }
  // big aggregated graph
  {
    const { ctx, page, errors, t0 } = await open(bigFile);
    await page.waitForFunction(() => /nodes/.test(document.getElementById('wc-status').textContent) &&
      !/Laying out/.test(document.getElementById('wc-status').textContent), null, { timeout: 120000 });
    const r = { ms: Date.now() - t0, errors };
    r.status = await page.evaluate(() => document.getElementById('wc-status').textContent);
    r.nodes = await page.evaluate(() => WCViz.graph.nodes.length);
    r.physics = await page.evaluate(() => WCViz.graph.network.physics.options.enabled);
    await shot(page, 'feat_graph_big');
    res.big = r;
    await ctx.close();
  }
  // bar: aria, svg, patterns
  {
    const { ctx, page, errors } = await open(barFile);
    await page.waitForTimeout(800);
    const r = { errors };
    r.aria = await page.evaluate(() => WCViz.chart.getDom().getAttribute('aria-label') || '');
    await page.click('button:has-text("Patterns")');
    await page.click('button:has-text("SVG")');
    r.downloads = await page.evaluate(() => (window.__dl || []).map((d) => ({ m: d.m, c: d.c.slice(0, 200) })));
    await page.waitForTimeout(500);
    await shot(page, 'feat_bar_patterns');
    res.bar = r;
    await ctx.close();
  }
  // dashboard: per-widget tables, status not overwritten
  {
    const { ctx, page, errors } = await open(dashFile, 1280, 1700);
    await page.waitForTimeout(2500);
    const r = { errors };
    r.status = await page.evaluate(() => document.getElementById('wc-status').textContent);
    r.widgetTableButtons = await page.evaluate(() => document.querySelectorAll('.wc-widget-head button').length);
    await page.click('.wc-widget.bar .wc-widget-head button');
    r.widgetTable = await page.evaluate(() => !!document.querySelector('.wc-widget.bar table.wc-table'));
    r.sevBadgeContrast = await page.evaluate(() => Array.from(document.querySelectorAll('.wc-sev')).map((b) => {
      const cs = getComputedStyle(b); return WCViz.contrast(cs.color, cs.backgroundColor);
    }));
    await shot(page, 'feat_dashboard');
    res.dashboard = r;
    await ctx.close();
  }
  await browser.close();
  fs.writeFileSync(outFile, JSON.stringify(res, null, 2));
})();
