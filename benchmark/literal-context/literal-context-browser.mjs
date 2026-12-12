import { fileURLToPath } from 'node:url';
import { openPage, withChrome, withFixtureProcess } from './chrome-probe.mjs';

const [python='python'] = process.argv.slice(2);
const fixture = fileURLToPath(new URL('./literal-context-fixture.py',import.meta.url));
const expression = [
  '(() => {',
  ' const samples = [...document.querySelectorAll("[class*=slide-sample-]")];',
  ' return {',
  '   samples: samples.map(container => {',
  '     const source = container.querySelector("pre");',
  '     const focus = [...source.querySelectorAll("span")].find(e=>/blue|orange/.test(e.textContent));',
  '     const copy=source.cloneNode(true); copy.querySelectorAll(".linenos").forEach(e=>e.remove());',
  '     return {source: copy.textContent.trim(),',
  '             lineNums: [...source.querySelectorAll(".linenos")].map(e=>e.textContent.trim()),',
  '             token: focus.className, color: getComputedStyle(focus).color};',
  '   }),',
  '   sawNotes: document.body.textContent.includes("Workshop answer sheet"),',
  ' };',
  '})()',
].join('\n');

const result=await withFixtureProcess(python,[fixture],process.env,
 async ({origin,work,picks})=>withChrome(async browser=>{
    const page=await openPage(browser);
    try{
      await page.navigate(origin+'/index.html');
      return {work,picks,display:await page.debug.evaluate(expression)};
    }finally{page.close();}
 }));
console.log(JSON.stringify(result,null,2));
