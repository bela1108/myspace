import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { openPage, withChrome, withFixtureProcess } from './chrome-probe.mjs';

const [python='python']=process.argv.slice(2);
const fixture=fileURLToPath(new URL('./vite-worker-fixture.py',import.meta.url));
const output=await withFixtureProcess(python,[fixture],process.env,
  ({origin,release})=>withChrome(async browser=>{
    const page=await openPage(browser);
    try {
      await page.navigate(origin+'/');
      for(let index=0;index<70;index++) {
        if (await page.debug.evaluate("document.querySelector('#result').textContent !== 'Opening'")) break;
        await delay(25);
      }
      const initial=await page.debug.evaluate("document.querySelector('#result').textContent");
      await page.debug.evaluate("document.querySelector('#detail').click()");
      for(let index=0;index<70;index++) {
        if (await page.debug.evaluate(`document.querySelector('#result').textContent !== ${JSON.stringify(initial)}`)) break;
        await delay(25);
      }
      const detail=await page.debug.evaluate("document.querySelector('#result').textContent");
      const boot=await page.debug.evaluate("document.querySelector('#board').dataset.boot");
      return {release,bytes:Object.values(release).reduce((a,b)=>a+b,0),initial,detail,boot,
              resources:[...page.requests.values()]};
    } finally {page.close();}
  }));
console.log(JSON.stringify(output,null,2));
