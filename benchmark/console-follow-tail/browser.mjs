import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here=dirname(fileURLToPath(import.meta.url));
const python=process.env.DS_PYTHON || 'python3';
const modes=process.argv.slice(2);
if(!modes.length)modes.push('baseline');

const state=`(() => {
  const node=document.querySelector('.console-container');
  const replies=[...node.querySelectorAll('.response')];
  return {
    top:Math.round(node.scrollTop),
    gap:Math.round(node.scrollHeight-node.scrollTop-node.clientHeight),
    fx:$(node).queue('fx').length,
    realReplies:replies.filter(row=>row.textContent.includes('Current simulated reading')).length,
    tailVisible:replies.at(-1)?.getBoundingClientRect().bottom<=node.getBoundingClientRect().bottom+1,
  };
})()`;
async function poll(debug,source,max=180){
  for(let attempt=0;attempt<max;attempt++){
    const value=await debug.evaluate(source);
    if(value)return value;
    await delay(25);
  }
  throw new Error('Timed out: '+source);
}

await withChrome(async browser=>{
  for(const mode of modes){
    const env={
      ...process.env,PYTHONPATH:process.env.FLASK_ADMIN_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'console.py')],env,async({port})=>{
      const results=[];
      for(const scenario of ['follow','reader']){
        const tab=await openPage(browser,{width:1050,height:730,cached:true});
        const d=tab.debug;
        try{
          await tab.navigate(`http://127.0.0.1:${port}/admin/readings/`);
          await poll(d,"Boolean(document.querySelector('.response')) && $('.console-container').queue('fx').length===0");
          await d.evaluate(`(() => {
            const node=document.querySelector('.console-container');
            for(let index=0;index<35;index++){
              const line=document.createElement('div');
              line.className='entry';
              line.innerHTML='<div class="cmd">Historical calibration '+index+'</div><div class="response">Archived reading '+index+'</div>';
              node.append(line);
            }
            node.scrollTop=${scenario==='follow'?'node.scrollHeight':'220'};
          })()`);
          const before=await d.evaluate(state);
          await d.evaluate(`(() => {
            const input=document.querySelector('.console-line input');
            for(let index=0;index<12;index++){
              input.value='get proof-'+index;
              $(input.form).trigger('submit');
            }
          })()`);
          const afterBurst=await poll(d,`(() => {const value=${state};return value.realReplies===12?value:null;})()`);
          await poll(d,"$('.console-container').queue('fx').length===0");
          await delay(80);
          const after=await d.evaluate(state);
          results.push({scenario,before,afterBurst,after});
        }finally{tab.close()}
      }
      console.log(JSON.stringify({mode,results}));
    });
  }
});
