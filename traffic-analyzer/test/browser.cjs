const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require(process.env.PLAYWRIGHT_MODULE_PATH || 'playwright');
const base = process.env.APP_ORIGIN;
const output = process.env.QA_OUTPUT || '/tmp/crystal-qa';
fs.mkdirSync(output, {recursive: true});
function appendLog(requestPath, ip = '192.0.2.1', status = 200) {
  const d = new Date();
  const months = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
  const stamp = `${String(d.getUTCDate()).padStart(2,'0')}/${months[d.getUTCMonth()]}/${d.getUTCFullYear()}:${d.toISOString().slice(11,19)} +0000`;
  fs.appendFileSync(process.env.TEST_ACCESS_LOG, `${ip} - - [${stamp}] "GET ${requestPath} HTTP/1.1" ${status} 120 "-" "browser-fixture"\n`);
}
(async () => {
  const browser = await chromium.launch({headless: true, args: ['--disable-dev-shm-usage']});
  try {
    const context = await browser.newContext({viewport: {width: 1440, height: 1000}, reducedMotion: 'reduce'});
    await context.addInitScript(() => { const Native = window.WebSocket; window.WebSocket = class extends Native { constructor(...args) { super(...args); window.__testSocket = this; } }; });
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    page.on('console', message => { if (message.type() === 'error') errors.push(message.text()); });
    await page.goto(base + '/login');
    await page.locator('#username').fill('fixture');
    await page.locator('#password').fill('fixture-password-only');
    await page.getByRole('button', {name: 'Authenticate'}).click();
    try { await page.waitForURL(base + '/', {timeout: 5000}); } catch (error) { console.error('Login diagnostics:', await page.locator('body').innerText(), errors); throw error; }
    await page.waitForFunction(() => document.querySelector('#connection-text').textContent === 'Live');
    await page.waitForFunction(() => Number(document.querySelector('#total-requests').textContent) >= 41);
    const initial = Number(await page.locator('#total-requests').textContent());
    await page.screenshot({path: path.join(output, 'desktop-overview.png'), fullPage: true});
    await page.locator('[data-tab="tab-stream"]').click();
    await page.locator('#filter-input').fill('status:5xx path:/api');
    await page.waitForFunction(() => [...document.querySelectorAll('#stream-tbody tr')].length === 4);
    await page.locator('.filter-guide summary').click();
    await page.locator('#view-name').fill('API failures');
    await page.locator('#save-view').click();
    await page.locator('#filter-input').fill('no-match');
    await page.locator('#saved-views').selectOption('0');
    assert.equal(await page.locator('#filter-input').inputValue(), 'status:5xx path:/api');
    await page.waitForFunction(() => [...document.querySelectorAll('#stream-tbody tr')].length === 4);
    await page.locator('#btn-export').click();
    const downloaded = page.waitForEvent('download');
    await page.locator('#export-csv').click();
    const download = await downloaded;
    const csv = fs.readFileSync(await download.path(), 'utf8');
    assert.equal(csv.split('\r\n').length, 5);
    assert.ok(!csv.includes('fixture-secret') && !csv.includes('private-code'));
    await page.locator('#stream-tbody [data-ip]').first().click();
    await page.getByRole('dialog').waitFor();
    await page.locator('#watch-ip').click();
    await page.locator('#btn-filter-this-ip').click();
    assert.match(await page.locator('#filter-input').inputValue(), /^ip:/);
    await page.locator('[data-tab="tab-workspace"]').click();
    assert.equal(await page.locator('#watchlist [data-ip]').count(), 1);
    await page.locator('#alert-score').fill('90');
    await page.locator('#alert-errors').fill('100');
    await page.locator('#alert-rps').fill('10000');
    await page.locator('#alert-rules button[type="submit"]').click();
    await page.locator('#reset-filters').click();
    await page.locator('#btn-pause').click();
    appendLog('/paused-request?token=fixture-secret');
    await page.waitForFunction(() => document.querySelector('#tm-status').textContent.includes('queued'));
    assert.equal(Number(await page.locator('#total-requests').textContent()), initial);
    await page.locator('#return-live').click();
    await page.waitForFunction(count => Number(document.querySelector('#total-requests').textContent) === count + 1, initial);
    await page.locator('#tm-slider').evaluate(el => { el.value = '50'; el.dispatchEvent(new Event('input', {bubbles: true})); });
    await page.waitForFunction(() => document.querySelector('#connection-text').textContent === 'Paused');
    const historyCount = await page.locator('#stream-tbody tr').count();
    assert.ok(historyCount > 0 && historyCount < initial);
    await page.locator('#return-live').click();
    await page.locator('#replay-speed').selectOption('30');
    await page.locator('#btn-replay').click();
    await page.waitForFunction(() => document.querySelector('#connection-text').textContent === 'Live', {timeout: 10000});
    assert.equal(Number(await page.locator('#total-requests').textContent()), initial + 1);
    await page.evaluate(() => window.__testSocket.close());
    await page.waitForFunction(() => document.querySelector('#connection-text').textContent.includes('Reconnecting'));
    await page.waitForFunction(() => document.querySelector('#connection-text').textContent === 'Live');
    assert.equal(Number(await page.locator('#total-requests').textContent()), initial + 1);
    appendLog('/ping?cmd=%3Bid');
    await page.waitForFunction(() => Number(document.querySelector('#alert-count').textContent) >= 1);
    await page.locator('[data-tab="tab-workspace"]').click();
    await page.locator('#ack-all').click();
    assert.equal(await page.locator('#alert-count').textContent(), '0');
    appendLog('/unsafe/<img/src=x/onerror=window.__xss=1>');
    await page.waitForFunction(count => Number(document.querySelector('#total-requests').textContent) === count + 3, initial);
    assert.equal(await page.evaluate(() => window.__xss), undefined);
    await page.locator('#btn-report').click();
    await page.waitForFunction(() => document.querySelector('#report-content-text').textContent.includes('Executive Summary'));
    assert.ok(!(await page.locator('#report-content-text').textContent()).includes('fixture-secret'));
    await page.keyboard.press('Escape');
    await page.locator('#theme-selector').selectOption('matrix');
    assert.equal(await page.locator('html').getAttribute('data-theme'), 'matrix');
    await page.locator('#theme-selector').selectOption('nordic');
    for (const width of [320,390,768,1440]) {
      await page.setViewportSize({width, height: 1000});
      for (const tab of ['tab-charts','tab-stream','tab-security','tab-analytics','tab-workspace','tab-errors']) {
        await page.locator(`[data-tab="${tab}"]`).click();
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1);
        assert.equal(overflow, false, `Horizontal page overflow at ${width}px in ${tab}`);
      }
      if ([390,1440].includes(width)) {
        await page.locator('[data-tab="tab-workspace"]').click();
        await page.screenshot({path: path.join(output, width === 390 ? 'mobile-investigate.png' : 'desktop-investigate.png'), fullPage: true});
      }
    }
    assert.deepEqual(errors, [], 'Browser errors: ' + errors.join('\n'));
    // Browser persistence contains only bounded preferences/watchlist, not logs or credentials.
    const saved = await page.evaluate(() => JSON.stringify(localStorage));
    assert.ok(!saved.includes('fixture-secret') && !saved.includes('fixture-password-only'));
    await context.close();
    console.log('Browser: login, views, filtered export, IP watchlist, alerts, pause, history, replay, reconnect, report, themes and 24 responsive layouts passed.');
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
