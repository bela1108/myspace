import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';
const here = dirname(fileURLToPath(import.meta.url));
const python = process.env.DS_PYTHON || 'python3';
const env = { ...process.env, PYTHONPATH: process.env.FLASK_SOURCE || process.env.PYTHONPATH || '', PYTHONDONTWRITEBYTECODE: '1' };
const modes = process.argv.slice(2);
if (!modes.length) modes.push('baseline');

for (const mode of modes) {
  await withFixtureProcess(python, [resolve(here, 'flask_fixture.py')], env, async ({port}) => {
    await withChrome(async browser => {
      const origin = `http://127.0.0.1:${port}`;
      const tab = await openPage(browser, { cached: true });
      try {
        await tab.navigate(origin + '/');
        const records = [];
        for (const [index, scheme] of ['light', 'light', 'dark', 'dark', 'light', 'dark'].entries()) {
          const marker = 'session-visit-' + index;
          await tab.debug.evaluate(`fetch('/change',{method:'POST', body:new URLSearchParams({scheme:'${scheme}', marker:'${marker}'})}).then(r=>r.status)`);
          await tab.navigate(`${origin}/view/${mode}/${index}`);
          const state = await tab.debug.evaluate(`({
            marker: document.getElementById('marker').textContent,
            themeColor: getComputedStyle(document.body).backgroundColor,
            bandColor: getComputedStyle(document.querySelector('.band')).borderTopColor,
            script: document.getElementById('status').dataset.client,
            resources: performance.getEntriesByType('resource').filter(r => r.name.includes('/styles/')).map(r => ({url:r.name, size:r.transferSize, body:r.encodedBodySize}))
          })`);
          const expected = scheme === 'light' ? 'rgb(253, 247, 236)' : 'rgb(23, 27, 40)';
          records.push({
            scheme, expectedMarker: marker, ...state, correct: state.themeColor === expected && state.marker === marker,
          });
        }
        console.log(JSON.stringify({mode, records}));
      } finally {
        tab.close();
      }
    });
  });
}
