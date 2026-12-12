import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';
const here = dirname(fileURLToPath(import.meta.url));
const python = process.env.DS_PYTHON || 'python3';
const env = {
  ...process.env,
  PYTHONPATH: process.env.FLASK_ADMIN_SOURCE || process.env.PYTHONPATH || '',
  PYTHONDONTWRITEBYTECODE: '1',
};
const modes = process.argv.slice(2);
if (!modes.length) modes.push('baseline');
await withFixtureProcess(python, [resolve(here, 'flaskadmin_fixture.py')], env, async ({port}) => {
  await withChrome(async browser => {
    for (const width of [390, 1280]) {
      for (const mode of modes) {
        const tab = await openPage(browser, { width, height: 760, cached: false });
        try {
          await tab.navigate(`http://127.0.0.1:${port}/admin/sheet/?mode=${mode}`);
          await delay(110);
          const initial = await tab.debug.evaluate(`({
            cls: window.__probeShifts.reduce((a,b)=>a+b,0),
            hidden: document.getElementById('preview-batch').hidden,
            media: performance.getEntriesByType('resource').filter(r=>r.name.includes('/media/')).map(r=>({url:r.name,transfer:r.transferSize})),
            visible: [...document.querySelectorAll('form > .sheet img')].map(i=>({w:i.getBoundingClientRect().width,h:i.getBoundingClientRect().height,nw:i.naturalWidth,nh:i.naturalHeight})),
          })`);
          await tab.debug.evaluate(`document.getElementById('reveal').click();`);
          await tab.debug.evaluate(`document.querySelector('#preview-batch .sheet:last-child').scrollIntoView()`);
          for (let poll = 0; poll < 80; poll++) {
            if (await tab.debug.evaluate(`document.querySelector('#preview-batch .sheet:last-child img').naturalWidth > 0`)) break;
            await delay(25);
          }
          const expanded = await tab.debug.evaluate(`({
            last: document.querySelector('#preview-batch .sheet:last-child img').naturalWidth,
            hidden: document.getElementById('preview-batch').hidden,
            label: document.getElementById('reference').textContent,
            checkbox: (()=>{const c = document.querySelector('[name="_tile_19-delete"]');if(c)c.click();return {name:c?.name, checked:c?.checked};})(),
          })`);
          console.log(JSON.stringify({ width, mode, initial, expanded }));
        } finally { tab.close(); }
      }
    }
  });
});
