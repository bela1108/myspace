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
      ...process.env,PYTHONPATH:process.env.STARLETTE_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'profiles.py')],env,async({port})=>{
      const origin=`http://127.0.0.1:${port}`;
      const tab=await openPage(browser,{cached:true});
      const d=tab.debug;
      try{
        await tab.navigate(origin+'/');
        await d.evaluate("document.getElementById('inspect').click()");
        let rows=[];
        for(let attempt=0;attempt<180;attempt++){
          rows=await d.evaluate("[...document.querySelectorAll('#windows li')].map(row=>row.dataset.digest)");
          if(rows.length===9) break;
          await delay(25);
        }
        const {calls,expected}=await(await fetch(origin+'/traces')).json();
        const correct=Object.values(expected).every((digest,index)=>digest===rows[index]);
        console.log(JSON.stringify({mode,rows:rows.length,correct,calls}));
      }finally{tab.close();}
    });
  }
});
