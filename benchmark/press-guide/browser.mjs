import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const python = process.env.DS_PYTHON || 'python3';
const modes = process.argv.slice(2);
if (!modes.length) modes.push('baseline');

const snapshot = `(() => {
  const state = window.viewerState;
  if (!state?.revision) return null;
  return {
    ...state,
    memo: document.querySelector('#memo').value,
    rows: document.querySelector('#rows').children.length,
    current: document.querySelector('[data-current]')?.textContent,
    y: scrollY,
  };
})()`;
async function wait(debug, expression) {
  for (let attempts=0;attempts<100;attempts++) {
    try {
      const result = await debug.evaluate(expression);
      if (result) return result;
    } catch (error) {
      if (!String(error).includes('Cannot find context')) throw error;
    }
    await delay(25);
  }
  throw new Error('Timed out waiting for ' + expression);
}

await withChrome(async browser => {
  for (const mode of modes) {
    const env = {
      ...process.env,
      PYTHONPATH: process.env.AIOHTTP_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python, [resolve(here,'board.py')], env, async ({port}) => {
      const tab = await openPage(browser, {width:1280,height:800,cached:true});
      const d = tab.debug;
      const frames = [];
      const rejects = [];
      d.on('Page.backForwardCacheNotUsed', event => rejects.push(event));
      d.on('Network.webSocketFrameReceived', event => {
        if (event.response.opcode === 1) frames.push(Buffer.byteLength(event.response.payloadData));
      });
      try {
        await tab.navigate(`http://127.0.0.1:${port}/board`);
        const first = await wait(d, snapshot);
        await d.evaluate("document.querySelector('#memo').value='Recheck margins';window.scrollTo(0,830)");
        const before = await d.evaluate(snapshot);
        const cycles = [];
        for (const generation of [2,3,4]) {
          await d.evaluate("document.querySelector('#detail').click()");
          await wait(d, "document.querySelector('#advance')?.tagName");
          const action = generation === 3 ? '#calibrate' : '#advance';
          await d.evaluate(`document.querySelector(${JSON.stringify(action)}).click()`);
          const outcome = await wait(d, "document.querySelector('#result')?.textContent");
          await d.evaluate('history.back()');
          await wait(d, snapshot);
          await delay(250);
          cycles.push({generation, outcome, page:await d.evaluate(snapshot), frames:frames.slice()});
        }
        console.log(JSON.stringify({mode, first, before, cycles, frames, rejects}));
      } finally { tab.close(); }
    });
  }
});
