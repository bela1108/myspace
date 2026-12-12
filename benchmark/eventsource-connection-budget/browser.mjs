import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const python = process.env.DS_PYTHON || 'python3';
const modes = process.argv.slice(2);
if (!modes.length) modes.push('baseline');

async function poll(callback) {
  for (let index=0;index<140;index++) {
    const value=await callback();
    if (value) return value;
    await delay(25);
  }
  throw new Error('Timed out');
}

const conditions = `(() => ({
  panel:[...document.querySelectorAll('[data-channel]')].map(node=>node.textContent),
  calibration:document.getElementById('calibration').textContent,
}))()`;

await withChrome(async browser=>{
  for (const mode of modes) {
    const env={
      ...process.env,PYTHONPATH:process.env.AIOHTTP_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'board.py')],env,async({port})=>{
      const origin=`http://127.0.0.1:${port}`;
      const tab=await openPage(browser,{cached:true});
      const d=tab.debug;
      const trace=async()=>await (await fetch(origin+'/traces')).json();
      try {
        await tab.navigate(origin+'/');
        await poll(()=>d.evaluate("[...document.querySelectorAll('[data-channel]')].every(panel=>panel.textContent.includes('READY'))"));
        await d.evaluate("document.querySelector('#inspect').click()");
        await delay(240);
        const before={state:await (trace()),ui:await d.evaluate(conditions)};
        await fetch(origin+'/release',{method:'POST'});
        await poll(async()=> (await trace()).active===0);
        await poll(()=>d.evaluate("!!document.getElementById('calibration').textContent"));
        const after={state:await trace(),ui:await d.evaluate(conditions)};
        console.log(JSON.stringify({mode,before,after}));
      } finally {tab.close();}
    });
  }
});
