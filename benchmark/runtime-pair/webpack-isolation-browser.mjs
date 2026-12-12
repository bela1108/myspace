import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { openPage, withChrome, withFixtureProcess } from './chrome-probe.mjs';

const [python='python'] = process.argv.slice(2);
const fixture=fileURLToPath(new URL('./webpack-isolation-fixture.py',import.meta.url));
const report=await withFixtureProcess(python,[fixture],process.env,
  ({origin})=>withChrome(async browser=>{
    const cases=[];
    for (const order of [['north','south'],['south','north']]) {
      const page=await openPage(browser);
      try {
        await page.navigate(origin+'/');
        const references=()=>[...page.requests.values()].filter(x=>x.url.endsWith('.js'));
        const initial=references();
        for (const desk of order) {
          await page.debug.evaluate(`document.getElementById('${desk}').click()`);
          for (let index=0;index<60;index++) {
            if (await page.debug.evaluate(`document.getElementById('${desk}').dataset.detail`)) break;
            await delay(25);
          }
        }
        const panels=await page.debug.evaluate(`['north','south'].map(desk=>({
          desk,...document.getElementById(desk).dataset
        }))`);
        cases.push({order,panels,initial,resources:references(),
                    coldSize:initial.reduce((total,x)=>total+x.size,0)});
      } finally {page.close();}
    }
    return {cases};
  }));
console.log(JSON.stringify(report,null,2));
