import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here=dirname(fileURLToPath(import.meta.url));
const python=process.env.DS_PYTHON || 'python3';
const modes=process.argv.slice(2);
if (!modes.length) modes.push('tee');

async function poll(debug, expression) {
  for(let attempt=0;attempt<200;attempt++) {
    const value=await debug.evaluate(expression);
    if(value) return value;
    await delay(25);
  }
  throw new Error('Timed out: '+expression);
}

await withChrome(async browser=>{
  for(const mode of modes) {
    const env={
      ...process.env,PYTHONPATH:process.env.STARLETTE_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'proof.py')],env,async({port,expected})=>{
      const origin=`http://127.0.0.1:${port}`;
      const tab=await openPage(browser,{cached:true});
      const d=tab.debug;
      try {
        await tab.navigate(origin+'/');
        await d.evaluate("document.getElementById('start').click()");
        await poll(d,"window.proofState?.read>0");
        await delay(260);
        const before=await d.evaluate("window.proofState");
        await d.evaluate("window.allowArchive()");
        await poll(d,"window.proofState?.done");
        const after=await d.evaluate("window.proofState");
        const digests=await d.evaluate("window.referenceDigests");
        const sourceExact=Object.fromEntries(Object.entries(digests).map(([name,list])=>[name,list.length===expected.length&&list.every((digest,index)=>digest===expected[index])]));
        const requests=[...tab.requests.values()].filter(request=>request.url.endsWith('/feed'));
        console.log(JSON.stringify({mode,before,after,sourceExact,requests:requests.length}));
      } finally {tab.close();}
    });
  }
});
