import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';
const here = dirname(fileURLToPath(import.meta.url));
const python = process.env.DS_PYTHON || 'python3';
const env = {
  ...process.env,
  PYTHONPATH: process.env.AIOHTTP_SOURCE || process.env.PYTHONPATH || '',
  AIOHTTP_NO_EXTENSIONS: '1',
  PYTHONDONTWRITEBYTECODE: '1',
};
const modes = process.argv.slice(2);
if (!modes.length) modes.push('native');

for (const mode of modes) {
  await withFixtureProcess(python, [resolve(here, 'aiohttp_fixture.py')], env, async ({ port }) => {
    await withChrome(async browser => {
      const origin = `http://127.0.0.1:${port}`;
      const tab = await openPage(browser, { cached: true });
      try {
        const records = [];
        let changed;
        for (let index = 0; index < 6; index++) {
          if (index === 4) changed = await (await fetch(origin + '/activate', { method: 'POST' })).json();
          await tab.navigate(`${origin}/view/${mode}?id=${index}`);
          const before = await tab.debug.evaluate(`({
            urls: [...document.querySelectorAll('[data-rule]')].map(e => e.dataset.rule),
            shell: document.getElementById('status').dataset.client,
            ruleResourceCount: performance.getEntriesByType('resource').filter(x => x.name.includes('active-calibration')).length
          })`);
          await tab.debug.evaluate(`document.getElementById('inspect').click()`);
          for (let poll = 0; poll < 100; poll++) {
            if (await tab.debug.evaluate(`Boolean(document.body.dataset.revision)`)) break;
            await delay(30);
          }
          const after = await tab.debug.evaluate(`({
            visibleRevision: document.body.dataset.revision ?? null,
            dataSize: +(document.body.dataset.dataSize ?? 0),
            resources: performance.getEntriesByType('resource').map(
              x => ({name: x.name, size: x.transferSize, start: x.startTime})
            )
          })`);
          const stats = await (await fetch(origin + '/telemetry/' + index)).json();
          records.push({
            view: index, rowCount: before.urls.length, distinctUrls: new Set(before.urls).size, url: before.urls[0],
            shell: before.shell, prematureRequests: before.ruleResourceCount, ...after, stats,
          });
        }
        console.log(JSON.stringify({ mode, changed, records }));
      } finally {
        tab.close();
      }
    });
  });
}
