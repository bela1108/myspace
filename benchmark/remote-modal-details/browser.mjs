import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const python = process.env.DS_PYTHON || 'python3';
const modes = process.argv.slice(2);
if (!modes.length) modes.push('baseline');

async function wait(check) {
  for (let attempt=0;attempt<120;attempt++) {
    const value=await check();
    if (value) return value;
    await delay(30);
  }
  throw new Error('Timed out waiting for modal state');
}

await withChrome(async browser=>{
  for (const mode of modes) {
    const env={
      ...process.env,PYTHONPATH:process.env.FLASK_ADMIN_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'modal.py')],env,async({port})=>{
      const origin=`http://127.0.0.1:${port}`;
      const tab=await openPage(browser,{width:1120,height:770,cached:false});
      const d=tab.debug;
      const trace=async()=>await (await fetch(origin+'/trace')).json();
      const release=async key=>await fetch(origin+'/release/'+key,{method:'POST'});
      const card=async()=>await d.evaluate("document.querySelector('#fa_modal_window [data-card]')?.dataset.card || null");
      async function choose(side) {
        await d.evaluate(`new Promise(resolve=>{
          $('#fa_modal_window').one('shown.bs.modal',()=>resolve(true));
          document.querySelector('.open-${side}').click();
        })`);
      }
      async function close() {
        await d.evaluate(`new Promise(resolve=>{
          $('#fa_modal_window').one('hidden.bs.modal',()=>resolve(true)).modal('hide');
        })`);
      }
      try {
        await tab.navigate(origin+'/admin/sheets/');
        await choose('east');
        await wait(async()=> (await trace()).includes('east'));
        await close();
        await choose('west');
        await close();
        await choose('west');
        await delay(180);
        const before=await trace();
        await release('west');
        await delay(220);
        const faster=await card();
        await release('east');
        await delay(220);
        const final=await card();
        const open=await d.evaluate("document.querySelector('#fa_modal_window').classList.contains('show')");
        await close();
        console.log(JSON.stringify({mode,before,faster,final,open,closed:await d.evaluate("getComputedStyle(document.querySelector('#fa_modal_window')).display==='none'"),requests:await trace()}));
      } finally {tab.close();}
    });
  }
});
