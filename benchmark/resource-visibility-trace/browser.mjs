import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here=dirname(fileURLToPath(import.meta.url));
const python=process.env.DS_PYTHON || 'python3';
const modes=process.argv.slice(2);
if(!modes.length)modes.push('baseline');

async function poll(debug,source){
  for(let attempt=0;attempt<140;attempt++){
    const value=await debug.evaluate(source);
    if(value)return value;
    await delay(25);
  }
  throw new Error('Timed out: '+source);
}

await withChrome(async browser=>{
  for(const mode of modes){
    const env={
      ...process.env,PYTHONPATH:process.env.AIOHTTP_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'desk.py')],env,async({port})=>{
      const origin=`http://127.0.0.1:${port}`;
      const tab=await openPage(browser,{cached:true});
      const d=tab.debug;
      try{
        const phases=[];
        for(const page of [1,2]){
          await tab.navigate(origin+'/page/'+page);
          const reports=await poll(d,'window.timingReports?.length===3 && window.timingReports');
          const trace=await(await fetch(origin+'/traces')).json();
          phases.push({page,reports,trace});
        }
        console.log(JSON.stringify({mode,phases}));
      }finally{tab.close()}
    });
  }
});
