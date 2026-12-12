import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';
const here = dirname(fileURLToPath(import.meta.url));
const python = process.env.DS_PYTHON || 'python3';
const config = {
  ...process.env,
  PYTHONPATH: '',
  PYTHONDONTWRITEBYTECODE: '1',
};
const modes = process.argv.slice(2);
if (!modes.length) modes.push('gzip');

function round(n) { return Math.round(n * 10) / 10; }

await withFixtureProcess(python, [resolve(here, 'starlette_fixture.py')], config, async ({ port, entry }) => {
  await withChrome(async browser => {
    for (const [index, mode] of modes.entries()) {
      const id = String(index);
      const origin = `http://127.0.0.1:${port}`;
      const url = `${origin}/render/${mode}?id=${id}`;
      const page = await openPage(browser);
      try {
        await page.debug.send('Page.addScriptToEvaluateOnNewDocument', {
          source: `(() => {
            const monitor = new MutationObserver(() => {
              if (document.querySelector('[data-row="899"]')) {
                monitor.disconnect();
                navigator.sendBeacon('/midpoint/${id}');
              }
            });
            monitor.observe(document, { subtree: true, childList: true });
          })();`,
        });
        await page.navigate(url);
        const state = await page.debug.evaluate(`({
          painted: performance.getEntriesByName('first-contentful-paint')[0]?.startTime ?? null,
          rows: [...document.querySelectorAll('[data-row]')].map(x => +x.dataset.row),
          size: performance.getEntriesByType('navigation')[0].encodedBodySize,
          complete: document.getElementById('complete').textContent,
          active: document.getElementById('status').dataset.client,
        })`);
        const documentRequest = Array.from(page.requests.values()).find(request => request.url === url);
        const entryRequests = Array.from(page.requests.values()).filter(request => request.url === origin + entry + '?id=' + id);
        let stage;
        for (let poll = 0; poll < 20; poll++) {
          stage = await (await fetch(`${origin}/observations/${id}`)).json();
          if (stage.midpoint_at) break;
          await delay(20);
        }
        console.log(JSON.stringify({
          mode, rows: state.rows.length, exactRowOrder: state.rows.every((row, i) => row === i),
          complete: state.complete, active: state.active,
          encodedBodyBytes: state.size, contentEncoding: documentRequest.encoding || 'identity',
          shellFcpMs: state.painted === null ? null : round(state.painted),
          firstToSecondServerYieldMs: round((stage.second_at - stage.first_at) * 1000),
          entryBeforeFirstData: stage.entry_at < stage.second_at,
          first900VisibleBeforeSecondData: stage.midpoint_at < stage.third_at,
          entryRequests: entryRequests.map(entryRequest => ({
            afterNavigationMs: round((entryRequest.started - documentRequest.started) * 1000),
            status: entryRequest.status, size: entryRequest.size, initiator: entryRequest.initiator,
          })),
        }));
      } finally {
        page.close();
      }
    }
  });
});
