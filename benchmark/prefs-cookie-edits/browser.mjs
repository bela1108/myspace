import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here=dirname(fileURLToPath(import.meta.url));
const python=process.env.DS_PYTHON || 'python3';
const modes=process.argv.slice(2);
if(!modes.length)modes.push('baseline');

async function poll(debug,source){
  for(let attempt=0;attempt<130;attempt++){
    const value=await debug.evaluate(source);
    if(value)return value;
    await delay(25);
  }
  throw new Error('Timed out: '+source);
}

await withChrome(async browser=>{
  for(const mode of modes){
    const env={
      ...process.env,PYTHONPATH:process.env.STARLETTE_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'prefs.py')],env,async({port})=>{
      const origin=`http://127.0.0.1:${port}`;
      const tab=await openPage(browser,{cached:true});
      const d=tab.debug;
      try{
        await tab.navigate(origin+'/');
        await d.evaluate("(async()=>{ await fetch('/install',{method:'POST'}); return true; })()");
        const issue=async(id,index)=>{
          await d.evaluate(`document.getElementById('${id}').click()`);
          return await poll(d,`window.preferenceReports[${index}]`);
        };
        const reports=[];
        for(const id of ['read','read','read','read','apply','apply','apply','read','remove','remove','remove']){
          reports.push(await issue(id,reports.length));
        }
        await d.send('Page.reload');
        await poll(d,'window.preferenceReports?.length === 0');
        const reloaded=await issue('read',0);
        const trace=await(await fetch(origin+'/trace')).json();
        console.log(JSON.stringify({mode,reports,reloaded,trace}));
      }finally{tab.close()}
    });
  }
});
