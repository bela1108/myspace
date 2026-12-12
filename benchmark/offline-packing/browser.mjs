import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here=dirname(fileURLToPath(import.meta.url));
const python=process.env.DS_PYTHON || 'python3';
const modes=process.argv.slice(2);
if(!modes.length)modes.push('baseline');

async function poll(debug,source){
  for(let attempt=0;attempt<180;attempt++){
    const value=await debug.evaluate(source);
    if(value)return value;
    await delay(25);
  }
  throw new Error('Timed out: '+source);
}

async function network(tab,offline){
  await tab.debug.send('Network.emulateNetworkConditions',{
    offline,latency:0,downloadThroughput:-1,uploadThroughput:-1,
  });
}

await withChrome(async browser=>{
  for(const mode of modes){
    const env={
      ...process.env,PYTHONPATH:process.env.STARLETTE_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'plan.py')],env,async({port})=>{
      const origin=`http://127.0.0.1:${port}`;
      const tabs=await Promise.all([openPage(browser,{cached:true}),openPage(browser,{cached:true})]);
      try{
        for(const tab of tabs)await tab.navigate(origin+'/');
        await Promise.all(tabs.map(tab=>poll(tab.debug,'window.planState?.ready')));
        await Promise.all(tabs.map(tab=>network(tab,true)));
        const offline=[];
        for(const [index,field,text] of [[0,'north','Copper seal installed'],[1,'south','Foam replaced']]){
          const d=tabs[index].debug;
          await d.evaluate(`const input=document.getElementById('${field}');input.value=${JSON.stringify(text)};input.dispatchEvent(new Event('input',{bubbles:true}));`);
          await poll(d,'window.planState.stored===1');
          offline.push(await d.evaluate(`(async()=>{
            try{await fetch('/snapshot',{cache:'no-store'});return {failed:false}}
            catch{return {failed:true,value:document.getElementById('${field}').value,online:navigator.onLine}}
          })()`));
        }
        const before=await tabs[0].debug.evaluate('window.inspectPending()');
        await fetch(origin+'/review',{method:'POST'});
        await Promise.all(tabs.map(tab=>network(tab,false)));
        await Promise.all(tabs.map(tab=>tab.debug.evaluate("document.getElementById('sync').click()")));
        const synced=await Promise.all(tabs.map(tab=>poll(tab.debug,"window.planState?.sync !== 'writing' && window.planState.sync")));
        const after=await tabs[0].debug.evaluate('window.inspectPending()');
        const screens=await Promise.all(tabs.map(tab=>tab.debug.evaluate(`({
          north:document.getElementById('north').value,
          south:document.getElementById('south').value,
          review:document.getElementById('review').textContent,
        })`)));
        const observed=await (await fetch(origin+'/trace')).json();
        console.log(JSON.stringify({mode,offline,before:before.map(item=>item.field).sort(),synced,pending:after.map(item=>item.field).sort(),screens,...observed}));
      }finally{for(const tab of tabs)tab.close()}
    });
  }
});
