import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { openPage, withChrome, withFixtureProcess } from './chrome-probe.mjs';

const [python = 'python'] = process.argv.slice(2);
const fixture = fileURLToPath(new URL('./toolbar-drag-fixture.py', import.meta.url));
const root = "(document.querySelector('#djDebugRoot')?.shadowRoot || document.querySelector('#djDebugRoot'))";
const common = `const root = ${root};
const button = root.querySelector('#djShowToolBarButton');
const handle = root.querySelector('#djDebugToolbarHandle');
const toolbar = root.querySelector('#djDebugToolbar');
const status = () => ({
 top: handle.offsetTop, height: handle.offsetHeight, viewport: innerHeight,
 saved: Number(localStorage.getItem('djdt.top')),
 open: toolbar.checkVisibility(),
});
const ev = (type,y) => new MouseEvent(type,{bubbles:true,cancelable:true,composed:true,clientY:y});`;
const readState = `(() => {${common} return status();})()`;

const result = await withFixtureProcess(
  python, [fixture], process.env, ({ origin }) => withChrome(async browser => {
    const page = await openPage(browser, {width:1024,height:740});
    try {
      await page.debug.send('Performance.enable');
      await page.navigate(origin + '/samples/12/');
      const getLayouts = async () => {
        const metrics = await page.debug.send('Performance.getMetrics');
        return metrics.metrics.find(item => item.name === 'LayoutCount').value;
      };
      const before = await getLayouts();
      const initial = await page.debug.evaluate(readState);
      const outcome = await page.debug.evaluate(`(() => {
        ${common}
        button.dispatchEvent(ev('mousedown', 85));
        for (let index = 0; index < 320; index++) {
          document.dispatchEvent(ev('mousemove', 110 + index * 1.8));
        }
        document.dispatchEvent(ev('mouseup', 685));
        button.click();
        return status();
      })()`);
      await delay(150);
      const after = await getLayouts();
      const parked = await page.debug.evaluate(readState);
      await page.navigate(origin + '/samples/12/?verify=1');
      const reloaded = await page.debug.evaluate(readState);
      return {initial,outcome,parked,reloaded,layoutCount:after-before};
    } finally {
      page.close();
    }
  }),
);
console.log(JSON.stringify(result,null,2));
