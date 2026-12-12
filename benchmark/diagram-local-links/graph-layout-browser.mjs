import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { openPage, withChrome, withFixtureProcess } from './chrome-probe.mjs';

const [python='python']=process.argv.slice(2);
const fixture=fileURLToPath(new URL('./graph-layout-fixture.py',import.meta.url));
const report=await withFixtureProcess(python,[fixture],process.env,
  ({origin,invocations,layouts})=>withChrome(async browser=>{
    const page=await openPage(browser,{cached:true});
    const dimensions=[];
    try{
      for(let index=0;index<layouts.length;index++){
        const area='workroom-'+(index+1);
        await page.navigate(origin+'/'+area+'/diagram.html');
        for(let i=0;i<60;i++){
          if(await page.debug.evaluate("!!document.querySelector('object.graphviz')?.contentDocument?.querySelector('a')")) break;
          await delay(25);
        }
        const content=await page.debug.evaluate(`(() => {
          const embedded=document.querySelector('object.graphviz').contentDocument;
          const svg=embedded.documentElement;
          const a=svg.querySelector('a');
          const href=a.getAttributeNS('http://www.w3.org/1999/xlink','href');
          return {
            href:new URL(href,embedded.URL).href,
            objectPath:embedded.URL,
            box: svg.getAttribute('viewBox'),
            label:[...svg.querySelectorAll('text')].map(t=>t.textContent),
          };
        })()`);
        const expected=origin+'/'+area+'/guide.html#calibration';
        await page.debug.evaluate("(() => { const d = document.querySelector('object.graphviz').contentDocument; d.querySelector('a').dispatchEvent(new MouseEvent('click',{bubbles:true,cancelable:true,view:d.defaultView})); })()");
        for(let i=0;i<40;i++){
          const moved=await page.debug.evaluate("document.querySelector('object.graphviz')?.contentDocument?.body?.textContent.includes('Readings for workroom')");
          if(moved)break;
          await delay(25);
        }
        const normalized=await page.debug.evaluate("document.querySelector('object.graphviz').contentDocument.URL");
        dimensions.push({area,expected,content,normalized,correct:content.href===expected && normalized===expected});
      }
      return {invocations,layouts,dimensions};
    } finally {page.close();}
  }));
console.log(JSON.stringify(report,null,2));
