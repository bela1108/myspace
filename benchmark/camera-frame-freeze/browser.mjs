import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here=dirname(fileURLToPath(import.meta.url));
const python=process.env.DS_PYTHON || 'python3';
const modes=process.argv.slice(2);
if(!modes.length)modes.push('baseline');

const collect=`(() => {
  const image=document.getElementById('live');
  const ctx=document.createElement('canvas').getContext('2d');
  if(image.naturalWidth)ctx.drawImage(image,0,0,1,1);
  const live=[...ctx.getImageData(0,0,1,1).data].slice(0,3);
  const held=[...document.getElementById('held').getContext('2d').getImageData(0,0,1,1).data].slice(0,3);
  return {live,held,tag:document.getElementById('tag').textContent,frozen:document.getElementById('held-tag').textContent};
})()`;

async function poll(callback){
  for(let round=0;round<130;round++){
    try{
      const value=await callback();
      if(value)return value;
    }catch(error){if(!String(error).includes('Cannot find context'))throw error;}
    await delay(25);
  }
  throw new Error('Timed out waiting for camera');
}

await withChrome(async browser=>{
  for(const mode of modes){
    const env={
      ...process.env,PYTHONPATH:process.env.AIOHTTP_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'camera.py')],env,async({port})=>{
      const origin=`http://127.0.0.1:${port}`;
      const tab=await openPage(browser,{cached:true});
      const d=tab.debug;
      const trace=async()=>await(await fetch(origin+'/traces')).json();
      try{
        await d.send('Page.navigate',{url:origin+'/'});
        await poll(async()=> (await trace()).requests.length>0);
        await delay(260);
        const before=await d.evaluate(collect);
        await d.evaluate("document.getElementById('freeze').click()");
        await fetch(origin+'/release/0',{method:'POST'});
        await delay(160);
        const middle=await d.evaluate(collect);
        await fetch(origin+'/release/1',{method:'POST'});
        await poll(async()=> (await d.evaluate(collect)).live[2]===191);
        const final=await d.evaluate(collect);
        console.log(JSON.stringify({mode,before,middle,final,...await trace()}));
      }finally{tab.close()}
    });
  }
});
