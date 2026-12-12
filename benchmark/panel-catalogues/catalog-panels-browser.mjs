import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { openPage, withChrome, withFixtureProcess } from './chrome-probe.mjs';

const [python='python']=process.argv.slice(2);
const fixture=fileURLToPath(new URL('./catalog-panels-fixture.py',import.meta.url));
const record=await withFixtureProcess(python,[fixture],process.env,
  ({origin})=>withChrome(async browser=>{
    const cases=[];
    for(const order of [['laser','archive'],['archive','laser']]){
      const page=await openPage(browser);
      try{
        await page.navigate(origin+'/');
        for(let i=0;i<70;i++){
          if(await page.debug.evaluate("document.querySelector('#ready').textContent === 'Bereit'"))break;
          await delay(25);
        }
        const fromCatalog=()=>[...page.requests.values()].filter(x=>x.url.includes('/data/')||x.url.includes('/script/'));
        const cold=fromCatalog();
        for(const desk of order){
          await page.debug.evaluate(`document.getElementById('${desk}').click()`);
          for(let i=0;i<60;i++){
            if(await page.debug.evaluate(`document.getElementById('${desk}-text').textContent`))break;
            await delay(25);
          }
        }
        await page.debug.evaluate("document.getElementById('repeat').click()");
        const after=await page.debug.evaluate("['laser','archive'].map(key=>document.getElementById(key+'-text').textContent)");
        const all=fromCatalog();
        cases.push({order,after,coldBytes:cold.reduce((sum,row)=>sum+row.size,0),cold,all});
      } finally {page.close();}
    }
    return {cases};
  }));
console.log(JSON.stringify(record,null,2));
