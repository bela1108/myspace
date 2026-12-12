import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const python = process.env.DS_PYTHON || 'python3';
const modes = process.argv.slice(2);
if (!modes.length) modes.push('baseline');

const picture = `(() => {
  const image = document.querySelector('#proof');
  if (!image || !image.complete || !image.naturalWidth) return null;
  const canvas = document.createElement('canvas');
  canvas.width = 1; canvas.height = 1;
  const ctx = canvas.getContext('2d');
  ctx.drawImage(image,0,0,1,1);
  return {src: image.currentSrc, rgb:[...ctx.getImageData(0,0,1,1).data].slice(0,3)};
})()`;

async function poll(debug, expression) {
  for (let attempt=0;attempt<100;attempt++) {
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

await withChrome(async browser => {
  for (const mode of modes) {
    const env = {
      ...process.env,
      PYTHONPATH: process.env.FLASK_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'picture.py')],env,async ({port})=>{
      const origin = `http://127.0.0.1:${port}`;
      for (const [width, scale] of [[390,1],[390,2],[1200,1],[1200,2]]) {
        const tab = await openPage(browser,{width,height:800,scale,cached:false});
        const token = `w${width}-d${scale}`;
        const assets = () => [...tab.requests.values()].filter(r=>/\/(compact|full)-.*\.png/.test(r.url));
        try {
          await tab.debug.send('Page.navigate',{url:origin+'/proof/'+token});
          await poll(tab.debug, "!!document.querySelector('#intro')");
          await delay(210);
          const early = assets().map(r=>r.url.split('/').at(-1));
          const bodyMissing = await tab.debug.evaluate("!document.querySelector('#proof')");
          await fetch(origin+'/release/'+token,{method:'POST'});
          const result = await poll(tab.debug,picture);
          await delay(150);
          const delivered = assets().map(r=>({name:r.url.split('/').at(-1),bytes:r.size,status:r.status}));
          console.log(JSON.stringify({mode,width,scale,early,bodyMissing,result,delivered}));
        } finally {tab.close();}
      }
    });
  }
});
