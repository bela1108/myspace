import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { openPage, withChrome, withFixtureProcess } from './chrome-probe.mjs';

const [python='python']=process.argv.slice(2);
const fixture=fileURLToPath(new URL('./inventory-preview.py',import.meta.url));
const result=await withFixtureProcess(python,[fixture],process.env,
 async({origin,inventoryCalls,pages})=>withChrome(async browser=>{
    const page=await openPage(browser);
    const rows=[];
    try {
      for(const path of pages){
        const url=origin+path;
        await page.navigate(url);
        const links=await page.debug.evaluate('[...document.querySelectorAll("p a")].filter(a=>["control","start","receipt"].includes(a.textContent)).map(a=>({name:a.textContent,url:a.href}))');
        const visited=[];
        for(const [index,link] of links.entries()){
          if(index>0)await page.navigate(url);
          await page.debug.evaluate('[...document.querySelectorAll("p a")].find(a=>a.textContent==='+JSON.stringify(link.name)+').click()');
          for(let step=0;step<60;step++) {
            if(await page.debug.evaluate('location.href').catch(()=>null)===link.url)break;
            await delay(20);
          }
          const actual=await page.debug.evaluate('location.href');
          const target=await page.debug.evaluate('document.querySelector(":target")?.id || ""');
          visited.push({name:link.name,path:new URL(actual).pathname,target});
        }
        rows.push({path,visited});
      }
      return {inventoryCalls,rows};
    } finally {page.close();}
  }));
console.log(JSON.stringify(result,null,2));
