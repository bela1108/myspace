import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const python = process.env.DS_PYTHON || 'python3';
const modes = process.argv.slice(2);
if (!modes.length) modes.push('baseline');

async function poll(debug, expression) {
  for (let attempts = 0; attempts < 120; attempts++) {
    try {
      const result = await debug.evaluate(expression);
      if (result) return result;
    } catch (error) {
      if (!String(error).includes('Cannot find context')) throw error;
    }
    await delay(30);
  }
  throw new Error('Timed out waiting for ' + expression);
}

async function upload(debug, path) {
  const {root} = await debug.send('DOM.getDocument');
  const {nodeId} = await debug.send('DOM.querySelector', {nodeId:root.nodeId,selector:'#import-file'});
  await debug.send('DOM.setFileInputFiles', {nodeId,files:[path]});
}

const submit = "document.querySelector('#import-submit').click()";
const label = `document.querySelector('#import-preview-sample')?.textContent?.match(/(?:Draft A|Final B) 00/)?.[0]`;
await withChrome(async browser => {
  for (const mode of modes) {
    const env = {
      ...process.env,
      PYTHONPATH: process.env.STARLETTE_ADMIN_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'catalog.py')],env,async ({port,route,paths}) => {
      const origin = `http://127.0.0.1:${port}`;
      const tab = await openPage(browser,{width:1100,height:760,cached:true});
      const d = tab.debug;
      try {
        await d.send('DOM.enable');
        await d.send('Page.navigate',{url:origin+route});
        await poll(d,`document.readyState !== 'loading' && !!document.querySelector('[data-bs-target="#modal-import"]')`);
        await d.evaluate(`document.querySelector('[data-bs-target="#modal-import"]').click()`);
        await poll(d,"document.querySelector('#modal-import').classList.contains('show')");
        await d.evaluate("document.querySelector('#import-format').value = 'csv'");
        await upload(d,paths[0]);
        await d.evaluate(submit);
        await poll(d,"!!document.querySelector('[data-sa-field=note]') && !document.querySelector('#import-submit').disabled");
        const first = await d.evaluate(label);
        await d.evaluate("document.querySelector('[data-sa-field=note]').click()");
        await poll(d,"!document.querySelector('#import-submit').disabled");
        await d.evaluate("document.querySelector('[data-sa-action=import-back]').click()");
        await upload(d,paths[1]);
        await d.evaluate(submit);
        await poll(d,"!!document.querySelector('[data-sa-field=note]') && !document.querySelector('#import-submit').disabled");
        const second = await d.evaluate(label);
        const duringPreview = await (await fetch(origin+'/stats')).json();
        await d.evaluate("document.querySelector('[data-sa-field=note]').click()");
        await poll(d,"!document.querySelector('#import-submit').disabled");
        const afterToggle = await d.evaluate(label);
        await d.evaluate("if(document.querySelector('[data-sa-field=note]').checked)document.querySelector('[data-sa-field=note]').click()");
        await poll(d,"!document.querySelector('#import-submit').disabled");
        const beforeConfirm = await (await fetch(origin+'/stats')).json();
        await d.evaluate(submit);
        await poll(d,"!document.querySelector('#import-submit').disabled");
        const committed = await (await fetch(origin+'/stats')).json();
        console.log(JSON.stringify({
          mode,first,second,afterToggle,priorRecords:[duringPreview.records.length,beforeConfirm.records.length],
          summary:await d.evaluate("document.querySelector('#import-result-summary').textContent.trim()"),
          error:await d.evaluate("document.querySelector('[data-sa-hook=import-error]').textContent.trim()"),
          ...committed,
        }));
      } finally {tab.close();}
    });
  }
});
