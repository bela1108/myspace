import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here=dirname(fileURLToPath(import.meta.url));
const python=process.env.DS_PYTHON || 'python3';
const modes=process.argv.slice(2);
if(!modes.length)modes.push('baseline');

async function poll(callback){
  for(let attempt=0;attempt<160;attempt++){
    const answer=await callback();
    if(answer)return answer;
    await delay(25);
  }
  throw new Error('Timed out');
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
      const traces=async()=>await(await fetch(origin+'/trace')).json();
      try{
        await tab.navigate(origin+'/');
        await d.evaluate("document.getElementById('read').click()");
        await delay(240);
        const before={backend:await traces(),visible:await d.evaluate("document.getElementById('progress').textContent")};
        await fetch(origin+'/release',{method:'POST'});
        await poll(()=>d.evaluate('window.downloadState.finished'));
        const final=await traces();
        const result=await d.evaluate("window.downloadState.digest");
        console.log(JSON.stringify({mode,before,final,correct:result===final.hash}));
      }finally{tab.close()}
    });
  }
});
