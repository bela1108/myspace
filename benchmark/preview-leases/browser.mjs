import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here=dirname(fileURLToPath(import.meta.url));
const python=process.env.DS_PYTHON || 'python3';
const modes=process.argv.slice(2);
if(!modes.length)modes.push('baseline');

async function poll(callback){
  for(let attempt=0;attempt<140;attempt++){
    const result=await callback();
    if(result)return result;
    await delay(30);
  }
  throw new Error('Timed out waiting for browser');
}

const present=`(async()=>{
  const result=[];
  for(const item of window.proofState.created){
    try{
      const response=await fetch(item.url);
      result.push({index:item.index,size:(await response.blob()).size});
    }catch{}
  }
  return {result,shown:window.proofState.shown,width:document.getElementById('sheet').naturalWidth};
})()`;

await withChrome(async browser=>{
  for(const mode of modes){
    const env={
      ...process.env,PYTHONPATH:process.env.AIOHTTP_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'proof.py')],env,async({port,expected})=>{
      const tab=await openPage(browser,{cached:true});
      const d=tab.debug;
      const destination=await mkdtemp(join(tmpdir(),'local-proof-export-'));
      try{
        await d.send('Browser.setDownloadBehavior',{behavior:'allow',downloadPath:destination});
        await tab.navigate(`http://127.0.0.1:${port}/`);
        await poll(()=>d.evaluate("window.proofState?.shown===0"));
        await d.evaluate("document.getElementById('capture').click()");
        const snapshots=[];
        for(let index=1;index<=7;index++){
          await d.evaluate(`document.querySelector('[data-sheet="${index}"]').click()`);
          await poll(()=>d.evaluate(`window.proofState.shown===${index}`));
          snapshots.push(await d.evaluate(present));
        }
        await d.evaluate("document.getElementById('save').click()");
        const result=await poll(()=>d.evaluate("window.proofState.phase==='waiting'?null:window.proofState.phase"));
        let validDownload=false;
        if(result==='ready'){
          const bytes=await poll(async()=>{
            try{return await readFile(join(destination,'queued-sheet-0.png'));}
            catch(error){if(error.code==='ENOENT')return null;throw error;}
          });
          validDownload=createHash('sha256').update(bytes).digest('hex')===expected;
        }
        const after=await d.evaluate(present);
        console.log(JSON.stringify({mode,snapshots,result,validDownload,after}));
      }finally{
        tab.close();
        await rm(destination,{recursive:true,force:true,maxRetries:4});
      }
    });
  }
});
