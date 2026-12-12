import { readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here=dirname(fileURLToPath(import.meta.url));
const python=process.env.DS_PYTHON || 'python3';
const known=["db20bdc2f2850bd9613ee31cb3f3a20f8383a2f14e06b887ffe0ed1839d08c31", "db20bdc2f2850bd9613ee31cb3f3a20f8383a2f14e06b887ffe0ed1839d08c31", "86e9ce09c87002a7a486df0b1b64090edb7d0a9954781787d6316af630f30272", "9027580f76aa1414d52518b9411fd338fb8b9a422dacddeea44c8818ce995b73"];
const modes=process.argv.slice(2);
if(!modes.length)modes.push('baseline');
async function poll(get){
  for(let attempt=0;attempt<140;attempt++){
    const value=await get();
    if(value)return value;
    await delay(25);
  }
  throw new Error('Timed out waiting for browser');
}

await withChrome(async browser=>{
  for(const mode of modes){
    const env={
      ...process.env,PYTHONPATH:process.env.STARLETTE_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'board.py')],env,async({port,trace,gate})=>{
      async function records(){
        return (await readFile(trace,'utf8')).split('\n').filter(Boolean).map(line=>JSON.parse(line));
      }
      const tab=await openPage(browser,{cached:true});
      const d=tab.debug;
      try{
        await tab.navigate(`http://127.0.0.1:${port}/`);
        await d.evaluate("document.getElementById('go').click()");
        await poll(async()=> (await records()).some(record=>record.kind==='started'));
        await d.evaluate("document.getElementById('view').click()");
        await delay(170);
        const before=await d.evaluate("document.getElementById('note').textContent");
        await writeFile(gate,'acknowledged');
        await poll(()=>d.evaluate("document.querySelectorAll('#checks li').length===4 && document.getElementById('note').textContent"));
        await poll(async()=>{
          const trace=await records();
          const starts=trace.filter(record=>record.kind==='started').length;
          return starts>0 && trace.filter(record=>record.kind==='done').length===starts;
        });
        const rows=await d.evaluate("[...document.querySelectorAll('#checks li')].map(row=>[row.textContent,row.dataset.verified==='true',row.dataset.digest])");
        const sourceCorrect=rows.every((row,index)=>row[2]===known[index]);
        console.log(JSON.stringify({mode,before,rows,sourceCorrect,records:await records()}));
      }finally{tab.close()}
    });
  }
});
