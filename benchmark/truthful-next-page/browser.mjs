import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here=dirname(fileURLToPath(import.meta.url));
const python=process.env.DS_PYTHON || 'python3';
const modes=process.argv.slice(2);
if(!modes.length)modes.push('count');

const page=`(() => {
  const next=[...document.querySelectorAll('.pagination .page-link')].find(link=>link.textContent.trim()==='>');
  return {
    labels:[...document.querySelectorAll('tbody tr td.col-label')].map(cell=>cell.textContent.trim()),
    next:next&&!next.parentElement.classList.contains('disabled')?next.href:null,
    search:new URL(location.href).searchParams.get('search'),
  };
})()`;

await withChrome(async browser=>{
  for(const mode of modes){
    const env={
      ...process.env,PYTHONPATH:process.env.FLASK_ADMIN_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'packs.py')],env,async({port})=>{
      const origin=`http://127.0.0.1:${port}`;
      const tab=await openPage(browser,{cached:true});
      const d=tab.debug;
      const scenarios=[];
      try{
        for(const [query,size,wanted] of [['amber',6,12],['teal',5,11]]){
          const before=await(await fetch(origin+'/trace')).json();
          const pages=[];
          let url=origin+`/admin/packs/?search=${query}&page_size=${size}`;
          for(let attempt=0;attempt<5&&url;attempt++){
            await tab.navigate(url);
            const current=await d.evaluate(page);
            pages.push(current);
            url=current.next;
          }
          const queries=(await(await fetch(origin+'/trace')).json()).slice(before.length);
          const labels=pages.flatMap(item=>item.labels);
          const matched=JSON.stringify(labels)===JSON.stringify(Array.from({length:wanted},(_,index)=>query+'-'+String(index+1).padStart(2,'0')));
          scenarios.push({query,pages,queries,matched});
        }
        console.log(JSON.stringify({mode,scenarios}));
      }finally{tab.close()}
    });
  }
});
