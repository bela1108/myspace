import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here=dirname(fileURLToPath(import.meta.url));
const python=process.env.DS_PYTHON || 'python3';
const modes=process.argv.slice(2);
if(!modes.length)modes.push('baseline');

async function poll(debug,source){
  for(let attempt=0;attempt<150;attempt++){
    const value=await debug.evaluate(source);
    if(value)return value;
    await delay(25);
  }
  throw new Error('Timed out initializing proof sheet');
}
const colors=`window.swatches.map((item)=>{
  const computed=item.patch.ownerDocument.defaultView.getComputedStyle(item.patch);
  return [item.region,computed.backgroundColor,computed.borderTopWidth,computed.fontWeight];
})`;
await withChrome(async browser=>{
  for(const mode of modes){
    const env={
      ...process.env,PYTHONPATH:process.env.FLASK_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'view.py')],env,async({port})=>{
      const origin=`http://127.0.0.1:${port}`;
      const tab=await openPage(browser,{cached:true});
      const d=tab.debug;
      try{
        await tab.navigate(origin+'/');
        await poll(d,"Boolean(document.getElementById('proof').contentDocument.getElementById('cards'))");
        await d.evaluate("document.getElementById('build').click()");
        await poll(d,"window.styleStatus?.ready");
        const initial=await d.evaluate(colors);
        await d.evaluate("document.getElementById('change').click()");
        const after=await d.evaluate(colors);
        const requests=await(await fetch(origin+'/trace')).json();
        console.log(JSON.stringify({mode,initial,after,styles:await d.evaluate("window.styleStatus"),requests}));
      }finally{tab.close()}
    });
  }
});
