import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const python = process.env.DS_PYTHON || 'python3';
const modes = process.argv.slice(2);
if (!modes.length) modes.push('baseline');

async function poll(debug, expression) {
  for (let attempt=0;attempt<160;attempt++) {
    try {
      const value = await debug.evaluate(expression);
      if (value) return value;
    } catch (error) {
      if (!String(error).includes('Cannot find context')) throw error;
    }
    await delay(25);
  }
  throw new Error('Timeout for '+expression);
}

const current = `(() => {
  const inputs = [...document.querySelectorAll('select[multiple][data-initial]')];
  if (inputs.length !== 12 || inputs.some(el=>!el.selectedOptions.length)) return null;
  return Object.fromEntries(inputs.map(el=>[el.name,[...el.selectedOptions].map(o=>[Number(o.value),o.textContent.trim()])]));
})()`;

await withChrome(async browser => {
  for (const mode of modes) {
    const env = {
      ...process.env,
      PYTHONPATH:process.env.STARLETTE_ADMIN_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'relations.py')],env,async ({port})=>{
      const origin = `http://127.0.0.1:${port}`;
      const tab = await openPage(browser,{width:1200,height:820,cached:true});
      const d = tab.debug;
      try {
        await d.send('Page.navigate',{url:origin+'/admin/plan/edit?pk=1'});
        const populated = await poll(d,current);
        const initial = await (await fetch(origin+'/inspection')).json();
        await d.evaluate(`(() => {
          const el = document.querySelector('select[name="gauges_00"]');
          $(el).select2('open');
          const search = el.nextElementSibling.querySelector('.select2-search__field');
          search.value = 'Gauge 8';
          search.dispatchEvent(new Event('input',{bubbles:true}));
        })()`);
        await poll(d,`[...document.querySelectorAll('.select2-results__option')].some(o=>o.textContent==='Gauge 8')`);
        const search = await d.evaluate(`(() => {
          const results = [...document.querySelectorAll('.select2-results__option')];
          results.find(o=>o.textContent==='Gauge 8').dispatchEvent(new MouseEvent('mouseup',{bubbles:true}));
          return [...document.querySelector('select[name="gauges_00"]').selectedOptions].map(o=>Number(o.value));
        })()`);
        const submitted = await d.evaluate(`(async () => {
          const el = document.querySelector('select[name="gauges_00"]');
          $(el).val($(el).val().filter(id=>id!=='2')).trigger('change');
          const response = await fetch(el.form.action,{method:'POST',body:new FormData(el.form),redirect:'manual'});
          return {status:response.status};
        })()`);
        const after = await (await fetch(origin+'/inspection')).json();
        console.log(JSON.stringify({mode,initial,populated,search,submitted,after}));
      } finally {tab.close();}
    });
  }
});
