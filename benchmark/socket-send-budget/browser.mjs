import { createHash } from 'node:crypto';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here=dirname(fileURLToPath(import.meta.url));
const python=process.env.DS_PYTHON || 'python3';
const modes=process.argv.slice(2);
if(!modes.length)modes.push('baseline');

function hash(index,count){
  let seed=index+104;
  let body='';
  const lex='abcdefghijklmnopqrstuvxyzABCDEFGHIJKLMNOPQRSTUVXYZ0123456789';
  for(let i=0;i<count;i++){
    seed=(Math.imul(seed,1664525)+1013904223)>>>0;
    body+=lex[(seed>>>16)%lex.length];
  }
  return createHash('sha256').update(body).digest('hex');
}
const wantedNotes=[16,24,40].map(index=>({id:'note-'+index,sha256:hash(index,12288)}));
const wantedLatest={front:{revision:46,sha256:hash(46,20480)},back:{revision:47,sha256:hash(47,20480)}};

async function poll(debug,source){
  for(let attempt=0;attempt<170;attempt++){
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
      const tab=await openPage(browser,{cached:true});
      const d=tab.debug;
      try{
        await tab.navigate(`http://127.0.0.1:${port}/`);
        await poll(d,'window.outboundState?.ready');
        await d.evaluate("document.getElementById('go').click()");
        const final=await poll(d,'window.outboundState?.result');
        const peak=await d.evaluate('window.outboundState.peak');
        const notes=JSON.stringify(final.notes)===JSON.stringify(wantedNotes);
        const previews=Object.entries(wantedLatest).every(([key,value])=>JSON.stringify(final.latest[key])===JSON.stringify(value));
        console.log(JSON.stringify({mode,peak,notes,previews,final}));
      }finally{tab.close()}
    });
  }
});
