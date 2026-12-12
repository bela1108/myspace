import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here=dirname(fileURLToPath(import.meta.url));
const python=process.env.DS_PYTHON || 'python3';
const modes=process.argv.slice(2);
if(!modes.length)modes.push('native');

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
      ...process.env,PYTHONPATH:process.env.FLASK_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'desk.py')],env,async({port})=>{
      const origin=`http://127.0.0.1:${port}`;
      const tab=await openPage(browser,{cached:true});
      const d=tab.debug;
      try{
        await tab.navigate(origin+'/');
        await d.evaluate("document.getElementById('read').click()");
        await poll(d,'window.proofs?.choices.length===6');
        const check=await(await fetch(origin+'/trace')).json();
        await d.evaluate("document.getElementById('choose').click()");
        await poll(d,'window.proofs?.chosen');
        const {choices,chosen}=await d.evaluate('window.proofs');
        const final=await(await fetch(origin+'/trace')).json();
        const matches=choices.map(row=>{
          const wanted=final.published[row.sheet+'/'+row.kind];
          return Object.entries(row.meta).every(([key,value])=>wanted[key]===value);
        });
        const selected=choices.find(row=>row.sheet==='bronze'&&row.kind==='zip');
        const consistent=Object.entries(selected.meta).every(([key,value])=>chosen.meta[key]===value)
          && selected.meta.ETag==='"'+chosen.tag+'"' && Number(selected.meta['Content-Length'])===chosen.bytes;
        console.log(JSON.stringify({mode,initial:check.trace,final:final.trace,matches,consistent,choices,chosen}));
      }finally{tab.close()}
    });
  }
});
