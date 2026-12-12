import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const python = process.env.DS_PYTHON || 'python3';
const vendorHook = `
window.__chartStarts = [];
let apex;
Object.defineProperty(globalThis, 'ApexCharts', {
  configurable: true,
  get() {return apex;},
  set(Target) {
    apex = new Proxy(Target, {
      construct(Target, input, constructor) {
        const [node, options] = input;
        __chartStarts.push({id:options.chart.id, visible:node.getBoundingClientRect().width > 0});
        return Reflect.construct(Target, input, constructor);
      },
    });
  }
});`;
const capture = `(() => {
  const hosts = [...document.querySelectorAll('.apex-chart')];
  return {
    keys: [...document.querySelectorAll('[data-tabs-storage-key]')].map(card=>({
      storage:sessionStorage.getItem(card.dataset.tabsStorageKey),
      options:[...card.querySelectorAll(':scope > .card-header [data-bs-toggle="tab"]')].map(node=>node.textContent.trim()),
    })),
    active: [...document.querySelectorAll('[data-bs-toggle="tab"].active')].map(t=>t.textContent.trim()),
    visible: hosts.filter(h=>h.getBoundingClientRect().width>0).map(h=>h.closest('.card').querySelector('.card-title').textContent.trim()),
    ready: hosts.filter(h=>h.getBoundingClientRect().width>0 && h.querySelector('.apexcharts-svg path')).map(h=>h.closest('.card').querySelector('.card-title').textContent.trim()),
    collapsed: hosts.reduce((n,h)=>n+h.querySelectorAll('.apexcharts-inactive-legend').length,0),
    starts: window.__chartStarts.slice(),
    svgNodes: hosts.filter(h=>h.getBoundingClientRect().width===0).map(h=>h.querySelectorAll('svg *').length).reduce((a,b)=>a+b,0),
  };
})()`;
async function click(debug, label) {
  const rect = await debug.evaluate(`(() => {
    const a = [...document.querySelectorAll('[data-bs-toggle="tab"]')].find(a=>a.textContent.trim()===${JSON.stringify(label)});
    a.scrollIntoView({block:'center'});
    const bounds = a.getBoundingClientRect();
    return {x:bounds.x+bounds.width/2,y:bounds.y+bounds.height/2};
  })()`);
  await debug.send('Input.dispatchMouseEvent', {type:'mousePressed', button:'left', clickCount:1, ...rect});
  await debug.send('Input.dispatchMouseEvent', {type:'mouseReleased', button:'left', clickCount:1, ...rect});
  await delay(250);
}
const modes = process.argv.slice(2);
if (!modes.length) modes.push('baseline');
await withChrome(async browser => {
  for (const mode of modes) {
    const env = {
      ...process.env,
      PYTHONPATH: process.env.STARLETTE_ADMIN_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python, [resolve(here,'dashboard.py')], env, async ({port}) => {
      const tab = await openPage(browser, {width:1024,height:770,cached:true});
      const d = tab.debug;
      try {
        await d.send('Page.addScriptToEvaluateOnNewDocument', {source:vendorHook});
        const url = `http://127.0.0.1:${port}/admin/`;
        await d.send('Page.navigate', {url});
        let detected;
        for (let attempt=0;attempt<140;attempt++) {
          try {
            detected = await d.evaluate("({url:location.href,ready:document.readyState,start:window.__chartStarts?.length,title:document.title})");
            if (detected.url === url && detected.ready !== 'loading' && detected.start > 0) break;
          } catch (error) {
            if (!String(error).includes('Cannot find context')) throw error;
          }
          await delay(40);
        }
        if (!detected?.start) throw new Error(JSON.stringify({detected, req:[...tab.requests.values()]}));
        await delay(350);
        const cold = await d.evaluate(capture);
        await click(d, 'Archive');
        await click(d, 'Diagnostics');
        const saved = await d.evaluate(capture);
        await d.send('Page.reload');
        for (let attempt=0;attempt<50;attempt++) {
          try {
            if (await d.evaluate("document.readyState === 'complete' && document.querySelector('[data-bs-toggle=tab].active[href]').textContent")) break;
          } catch (error) {
            if (!String(error).includes('Cannot find context')) throw error;
          }
          await delay(30);
        }
        await delay(400);
        const restored = await d.evaluate(capture);
        await d.evaluate(`document.querySelector('.tab-pane.active .tab-pane.active .apexcharts-legend-series')?.click()`);
        const legend = await d.evaluate(capture);
        await click(d, 'Overview');
        await click(d, 'Archive');
        const revisit = await d.evaluate(capture);
        console.log(JSON.stringify({
          mode, cold, saved, restored, legend, revisit,
          built: [...tab.requests.values()].filter(r=>r.url.includes('/apexcharts.min.js')).map(r=>({status:r.status, bytes:r.size})),
        }));
      } finally { tab.close(); }
    });
  }
});
