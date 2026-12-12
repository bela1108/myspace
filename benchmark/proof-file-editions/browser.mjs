import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here=dirname(fileURLToPath(import.meta.url));
const python=process.env.DS_PYTHON || 'python3';
const modes=process.argv.slice(2);
if(!modes.length)modes.push('baseline');

async function poll(check){
  for(let attempt=0;attempt<140;attempt++){
    const output=await check();
    if(output)return output;
    await delay(25);
  }
  throw new Error('Timed out waiting for publication');
}

await withChrome(async browser=>{
  for(const mode of modes){
    const env={
      ...process.env,PYTHONPATH:process.env.STARLETTE_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'desk.py')],env,async({port})=>{
      const origin=`http://127.0.0.1:${port}`;
      const tab=await openPage(browser,{cached:true});
      const d=tab.debug;
      try{
        await tab.navigate(origin+'/');
        const staged=[];
        for(const run of ['ochre','umber']){
          await d.evaluate(`document.getElementById('${run}').click()`);
          const stage=await poll(async()=>{
            const item=await(await fetch(origin+'/stage/'+run)).json();
            return item.written?item:null;
          });
          const observed=await d.evaluate(`fetch(${JSON.stringify(stage.asset)},{method:'HEAD'}).then(r=>({code:r.status,served:r.headers.get('x-proof-run')}))`);
          staged.push({run,...observed,complete:stage.complete});
          await fetch(origin+'/release/'+run,{method:'POST'});
          await poll(()=>d.evaluate(`Boolean(window.manifests['${run}'])`));
          if(run==='ochre'){
            await d.evaluate("document.getElementById('read-one').click()");
            await poll(()=>d.evaluate('window.partChecks.length===1'));
          }
        }
        await d.evaluate("document.getElementById('compare').click()");
        const read=await poll(()=>d.evaluate('window.partChecks.length===4 && window.partChecks'));
        const trace=await(await fetch(origin+'/trace')).json();
        console.log(JSON.stringify({mode,staged,read,trace}));
      }finally{tab.close()}
    });
  }
});
