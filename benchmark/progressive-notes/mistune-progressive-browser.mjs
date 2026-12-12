import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { openPage, withChrome, withFixtureProcess } from './chrome-probe.mjs';

const [python='python']=process.argv.slice(2);
const fixture=fileURLToPath(new URL('./mistune-progressive-fixture.py',import.meta.url));
const observed=await withFixtureProcess(python,[fixture],process.env,
  ({origin})=>withChrome(async browser=>{
    const page=await openPage(browser);
    const reading=`(() => ({finished:!!window.finished,heading:document.querySelector('h1')?.textContent,
        earlyText:document.querySelector('p')?.textContent,
        samples:[...document.querySelectorAll('p')].filter(p=>p.textContent.startsWith('Sample')).length,
        code:[...document.querySelectorAll('code')].map(p=>p.textContent),
        hrefs:[...document.querySelectorAll('a')].map(a=>a.getAttribute('href')),
        updates:window.framesSeen
    }))()`;
    try{
      await page.navigate(origin+'/');
      await delay(200);
      const before=await page.debug.evaluate(reading);
      await fetch(origin+'/release',{method:'POST'});
      for(let i=0;i<100;i++){
        if(await page.debug.evaluate("!!window.finished")) break;
        await delay(20);
      }
      const after=await page.debug.evaluate(reading);
      const usage=await fetch(origin+'/usage').then(response=>response.json());
      return {before,after,usage,requests:[...page.requests.values()]};
    } finally {page.close();}
  }));
console.log(JSON.stringify(observed,null,2));
