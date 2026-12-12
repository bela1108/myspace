import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here=dirname(fileURLToPath(import.meta.url));
const python=process.env.DS_PYTHON || 'python3';
const modes=process.argv.slice(2);
if(!modes.length)modes.push('baseline');

const counter=`(() => {
  const table=document.querySelector('table.searchable');
  const schema=Object.getOwnPropertyDescriptor(Node.prototype,'textContent');
  window.filterCounts={reads:0,writes:0};
  const track=node=>node.nodeName==='TR'&&!!table.contains(node);
  Object.defineProperty(Node.prototype,'textContent',{
    configurable:true,get(){
      if(track(this)) filterCounts.reads++;
      return schema.get.call(this);
    },set:schema.set,
  });
  new MutationObserver(records=>{filterCounts.writes+=records.filter(record=>track(record.target)).length;})
    .observe(table,{attributes:true,attributeFilter:['style','hidden'],subtree:true});
})()`;

await withChrome(async browser=>{
  for(const mode of modes){
    const env={
      ...process.env,PYTHONPATH:process.env.FLASK_ADMIN_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'detail.py')],env,async({port})=>{
      const tab=await openPage(browser,{width:1050,height:760,cached:true});
      const d=tab.debug;
      try{
        await tab.navigate(`http://127.0.0.1:${port}/admin/manifests/details/?id=1`);
        await d.evaluate(counter);
        const checks=[];
        for(const query of ['deck-(blue|red)','deck-red','deck-red','deck-amber','amended','']){
          if(query==='deck-amber') await d.evaluate("document.querySelector('#revise').click()");
          const result=await d.evaluate(`new Promise((resolve)=>{
            filterCounts.reads=0;
            filterCounts.writes=0;
            const input=document.querySelector('#fa_filter');
            input.value=${JSON.stringify(query)};
            input.dispatchEvent(new KeyboardEvent('keyup',{bubbles:true}));
            requestAnimationFrame(()=>{
              const counts={...filterCounts};
              const regex=new RegExp(input.value,'i');
              const rows=[...document.querySelectorAll('.searchable tr')];
              const selected=rows.filter(row=>getComputedStyle(row).display!=='none');
              const wanted=rows.filter(row=>regex.test(row.textContent));
              const exact=selected.length===wanted.length&&selected.every((row,index)=>row===wanted[index]);
              resolve({counts,visible:selected.length,exact,last:selected.at(-1)?.lastElementChild?.textContent.trim()});
            });
          })`);
          checks.push({query,...result});
        }
        console.log(JSON.stringify({mode,checks}));
      }finally{tab.close();}
    });
  }
});
