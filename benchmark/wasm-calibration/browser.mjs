import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here=dirname(fileURLToPath(import.meta.url));
const python=process.env.DS_PYTHON || 'python3';
const modes=process.argv.slice(2);
if(!modes.length)modes.push('baseline');

await withChrome(async browser=>{
  for(const mode of modes){
    const env={
      ...process.env,PYTHONPATH:process.env.AIOHTTP_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'board.py')],env,async({port})=>{
      const origin=`http://127.0.0.1:${port}`;
      const tab=await openPage(browser,{cached:true});
      const d=tab.debug;
      try{
        await tab.navigate(origin+'/');
        await d.evaluate("document.getElementById('run').click()");
        let metrics;
        for(let attempt=0;attempt<140;attempt++){
          metrics=await d.evaluate("window.wasmMetrics");
          if(metrics.finished)break;
          await delay(30);
        }
        if(!metrics.finished) throw new Error('Module workers did not finish: '+JSON.stringify(metrics));
        const {calls,expected}=await(await fetch(origin+'/traces')).json();
        const visible=await d.evaluate("[...document.querySelectorAll('#results li')].map(row=>row.textContent)");
        const correct=JSON.stringify(metrics.values)===JSON.stringify(expected);
        console.log(JSON.stringify({mode,metrics,calls,expected,visible,correct}));
      }finally{tab.close()}
    });
  }
});
