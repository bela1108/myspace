import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const python = process.env.DS_PYTHON || 'python3';
const modes=process.argv.slice(2);
if (!modes.length) modes.push('baseline');

async function poll(callback) {
  for (let attempt=0;attempt<200;attempt++) {
    try {
      const value = await callback();
      if (value) return value;
    } catch (error) {
      if (!String(error).includes('Cannot find context')) throw error;
    }
    await delay(25);
  }
  throw new Error('Timed out waiting for browser state');
}

await withChrome(async browser => {
  for (const mode of modes) {
    const env = {
      ...process.env,
      PYTHONPATH:process.env.AIOHTTP_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'guide.py')],env,async ({port})=>{
      const origin=`http://127.0.0.1:${port}`;
      const tab=await openPage(browser,{cached:true});
      const d=tab.debug;
      try {
        await tab.navigate(origin+'/setup');
        await poll(()=>d.evaluate("document.querySelector('#setup')?.dataset.ready"));
        const preload = await d.evaluate("(async()=> (await navigator.serviceWorker.ready).navigationPreload.getState())()");
        const phases=[];
        for (const token of ['online','unavailable','dropped']) {
          const path='/guide/cutting-table?token='+token+(token==='online'?'':'&'+token+'=1');
          const navigation=d.send('Page.navigate',{url:origin+path});
          const traces=async()=>await (await fetch(origin+'/traces/'+token)).json();
          await poll(async()=> (await traces()).policy);
          await delay(200);
          const before=await traces();
          await fetch(origin+'/release/'+token,{method:'POST'});
          const result=await navigation;
          if (!result.errorText) await poll(()=>d.evaluate(`location.href===${JSON.stringify(origin+path)} && document.readyState==='complete'`));
          phases.push({
            token,before,after:await traces(),
            body:result.errorText || await d.evaluate("document.body.innerText"),
          });
        }
        console.log(JSON.stringify({mode,preload,phases}));
      } finally {tab.close();}
    });
  }
});
