import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { openPage, withChrome, withFixtureProcess } from './chrome-probe.mjs';

const [python='python'] = process.argv.slice(2);
const fixture=fileURLToPath(new URL('./toolbar-timing-fixture.py',import.meta.url));
const root="(document.querySelector('#djDebugRoot')?.shadowRoot || document.querySelector('#djDebugRoot'))";
const inspect=`(() => {
  const root = ${root};
  return {
    loadEnd: performance.timing.loadEventEnd,
    complete: document.readyState,
    rows: [...root.querySelectorAll('#djDebugBrowserTimingTableBody tr')].map(tr => ({
      event: tr.cells[0].textContent,
      label: tr.cells[2].textContent,
      x: tr.querySelector('rect').getAttribute('x'),
      width: tr.querySelector('rect').getAttribute('width'),
    })),
  };
})()`;
const report=await withFixtureProcess(python,[fixture],process.env,
  ({origin})=>withChrome(async browser=>{
    const page=await openPage(browser);
    try {
      await page.debug.send('Page.navigate',{url:origin+'/samples/12/'});
      for(let i=0;i<100;i++){
        if(await page.debug.evaluate(`!!${root}?.querySelector('a[aria-controls="TimerPanel"]')`)) break;
        await delay(25);
      }
      const click = `${root}.querySelector('a[aria-controls="TimerPanel"]').click()`;
      await page.debug.evaluate(click);
      await delay(125);
      const early = await page.debug.evaluate(inspect);
      await fetch(origin+'/unlock/',{method:'POST'});
      for(let i=0;i<100;i++){
        if(await page.debug.evaluate("performance.timing.loadEventEnd > 0")) break;
        await delay(25);
      }
      await delay(80);
      const finished=await page.debug.evaluate(inspect);
      await page.debug.evaluate(click);
      await page.debug.evaluate(click);
      await delay(80);
      return {early,finished,repeat:await page.debug.evaluate(inspect)};
    } finally {page.close();}
  }));
console.log(JSON.stringify(report,null,2));
