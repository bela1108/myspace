import { createHash } from 'node:crypto';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here=dirname(fileURLToPath(import.meta.url));
const python=process.env.DS_PYTHON || 'python3';
const modes=process.argv.slice(2);
if (!modes.length) modes.push('baseline');

const updates=[];
for (let index=0;index<27;index++) {
  const row=index%24;
  const text=`Proof record ${row}, revision ${index}, `+String.fromCharCode(65+row).repeat(4390);
  updates.push({row,text});
}
const expected=Array.from({length:24},(_,row)=>{
  const entries=updates.filter(item=>item.row===row);
  return {row:String(row),revision:entries.length,digest:createHash('sha256').update(entries.at(-1).text).digest('hex')};
});

async function poll(debug, expression, max=180) {
  for (let attempt=0;attempt<max;attempt++) {
    try {
      const value=await debug.evaluate(expression);
      if (value) return value;
    } catch (error) {
      if (!String(error).includes('Cannot find context')) throw error;
    }
    await delay(25);
  }
  throw new Error('Timed out: '+expression);
}

await withChrome(async browser=>{
  for (const mode of modes) {
    const env={
      ...process.env,PYTHONPATH:process.env.FLASK_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'editor.py')],env,async({port})=>{
      const base=`http://127.0.0.1:${port}`;
      const tab=await openPage(browser,{cached:true});
      const d=tab.debug;
      try {
        await tab.navigate(base+'/');
        await d.evaluate(`(() => {
          for (const item of ${JSON.stringify(updates)}) {
            const field=document.getElementById('f-'+item.row);
            field.value=item.text;
            field.dispatchEvent(new Event('input',{bubbles:true}));
          }
        })()`);
        const ordinary=await poll(d,`window.editorStats?.acknowledged === window.editorStats?.ordinary && window.editorStats`);
        const before=await (await fetch(base+'/inspection')).json();
        await d.evaluate("document.getElementById('leave').click()");
        await poll(d,"!!document.getElementById('finished')");
        let state;
        let previous;
        let identical=0;
        for (let poll=0;poll<60;poll++) {
          state=await (await fetch(base+'/inspection')).json();
          const next=JSON.stringify(state);
          identical=next===previous?identical+1:0;
          if (identical>=7) break;
          previous=next;
          await delay(40);
        }
        const bad=expected.filter(record=>!state.rows.some(row=>row.row===record.row && row.revision===record.revision && row.digest===record.digest));
        console.log(JSON.stringify({
          mode,ordinary,before:before.requests.length,correct:24-bad.length,bad:bad.map(item=>item.row),
          requests:state.requests,
        }));
      } finally {tab.close();}
    });
  }
});
