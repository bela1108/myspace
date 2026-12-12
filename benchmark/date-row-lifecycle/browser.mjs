import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const python = process.env.DS_PYTHON || 'python3';
const modes = process.argv.slice(2);
if (!modes.length) modes.push('baseline');

async function poll(d, expression) {
  for (let tries=0;tries<140;tries++) {
    try {
      const value=await d.evaluate(expression);
      if (value) return value;
    } catch (error) {
      if (!String(error).includes('Cannot find context')) throw error;
    }
    await delay(30);
  }
  throw new Error('Timeout for '+expression);
}

const values = `(() => {
  const inputs = [...document.querySelectorAll('.field-list input.field-date[name]')];
  return {
    calendars: document.querySelectorAll('body > .flatpickr-calendar').length,
    dates: inputs.map(input=>({value:input.value,name:input.name,picker:!!input._flatpickr?.config})),
  };
})()`;

async function snapshot(debug) {
  const state = await debug.evaluate(values);
  const owner = await debug.send('Runtime.evaluate',{expression:'document',objectGroup:'calendar-probe'});
  const {listeners} = await debug.send('DOMDebugger.getEventListeners',{objectId:owner.result.objectId});
  await debug.send('Runtime.releaseObjectGroup',{objectGroup:'calendar-probe'});
  return { ...state, documentListeners:listeners.length };
}

await withChrome(async browser => {
  for (const mode of modes) {
    const env = {
      ...process.env,
      PYTHONPATH: process.env.STARLETTE_ADMIN_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'schedule.py')],env,async ({port})=>{
      const origin = `http://127.0.0.1:${port}`;
      const tab=await openPage(browser,{width:1200,height:760,cached:true});
      const d=tab.debug;
      try {
        await d.send('Page.navigate',{url:origin+'/admin/plan/edit?pk=1'});
        await poll(d,"document.querySelectorAll('body > .flatpickr-calendar').length===3");
        const start=await snapshot(d);
        await d.evaluate(`(() => {
          const group=document.getElementById('inspection');
          for (let iteration=0;iteration<18;iteration++) {
            group.querySelector('.field-list-btn-add').click();
            const row=group.querySelector('.list-container > .field-list-item:last-child');
            row.querySelector('input[name]')._flatpickr?.open();
            row.querySelector('.field-list-btn-remove').click();
          }
        })()`);
        const cycled=await snapshot(d);
        await d.evaluate(`(() => {
          const first=document.querySelector('#inspection .list-container input[name]');
          if (first._flatpickr?.config) first._flatpickr.setDate('2027-01-09',true);
          const group=document.getElementById('inspection');
          group.querySelector('.field-list-btn-add').click();
          const last=group.querySelector('.list-container > .field-list-item:last-child input[name]');
          if (last._flatpickr?.config) last._flatpickr.setDate('2027-02-02',true);
        })()`);
        const edited=await snapshot(d);
        const submission=await d.evaluate(`(async () => {
          const form=document.querySelector('#inspection').closest('form');
          const result=await fetch(form.action,{method:'POST',body:new FormData(form),redirect:'manual'});
          return {status:result.status};
        })()`);
        const stored=await (await fetch(origin+'/saved')).json();
        console.log(JSON.stringify({mode,start,cycled,edited,submission,stored}));
      } finally {tab.close();}
    });
  }
});
