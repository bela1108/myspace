import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here=dirname(fileURLToPath(import.meta.url));
const python=process.env.DS_PYTHON || 'python3';
const modes=process.argv.slice(2);
if(!modes.length)modes.push('native');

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
      ...process.env,PYTHONPATH:process.env.FLASK_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'desk.py')],env,async({port})=>{
      const origin=`http://127.0.0.1:${port}`;
      const tab=await openPage(browser,{width:1000,height:740,cached:false});
      const d=tab.debug;
      try{
        await tab.navigate(origin+'/');
        await poll(d,'window.proofDrag?.ready');
        const early=await(await fetch(origin+'/trace')).json();
        const [originPoint,dropPoint]=await d.evaluate(`['[data-sheet="sheet-3"]','#drop'].map(selector=>{
          const box=document.querySelector(selector).getBoundingClientRect();
          return {x:box.x+box.width/2,y:box.y+box.height/2};
        })`);
        await d.send('Input.setInterceptDrags',{enabled:true});
        let dragData;
        d.on('Input.dragIntercepted',event=>{dragData=event.data});
        await d.send('Input.dispatchMouseEvent',{type:'mousePressed',button:'left',buttons:1,clickCount:1,...originPoint});
        for(let offset=4;offset<=32&&!dragData;offset+=4){
          await d.send('Input.dispatchMouseEvent',{type:'mouseMoved',button:'left',buttons:1,x:originPoint.x+offset,y:originPoint.y+offset});
          await delay(15);
        }
        if(!dragData)throw new Error('Chrome did not intercept a native drag');
        await delay(110);
        for(const type of ['dragEnter','dragOver','drop']){
          await d.send('Input.dispatchDragEvent',{type,...dropPoint,data:dragData});
        }
        const landed=await poll(d,"window.proofDrag.status!=='waiting' && window.proofDrag");
        const after=await(await fetch(origin+'/trace')).json();
        console.log(JSON.stringify({mode,early:early.calls,late:after.calls.slice(early.calls.length),
          types:dragData.items.map(item=>[item.mimeType,item.data.length]),status:landed.status,label:await d.evaluate("document.getElementById('drop').textContent"),
          correct:landed.digest===after.target}));
      }finally{tab.close()}
    });
  }
});
