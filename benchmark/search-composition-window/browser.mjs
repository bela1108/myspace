import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here=dirname(fileURLToPath(import.meta.url));
const python=process.env.DS_PYTHON||'python3';
const mode='native';

async function poll(debug,source){
  for(let attempt=0;attempt<120;attempt++){
    try{
      const value=await debug.evaluate(source);
      if(value)return value;
    }catch(error){if(!String(error).includes('Cannot find context'))throw error;}
    await delay(25);
  }
  throw new Error('Timed out: '+source);
}

await withChrome(async browser=>{
    const env={
      ...process.env,
      ...(process.env.STARLETTE_ADMIN_SOURCE ? {PYTHONPATH:process.env.STARLETTE_ADMIN_SOURCE} : {}),
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'listing.py')],env,async({port})=>{
      const origin=`http://127.0.0.1:${port}`;
      const trace=async()=>await(await fetch(origin+'/trace')).json();
      const samples=[];
      for(const scenario of ['composition','plain']){
        const first=(await trace()).length;
        const tab=await openPage(browser,{width:1050,height:770,cached:true});
        const d=tab.debug;
        const events=[];
        try{
          await d.send('Runtime.enable');
          await d.send('Network.setBlockedURLs',{urls:['https://rsms.me/*']});
          d.on('Runtime.consoleAPICalled',event=>{
            const [label,record]=event.args;
            if(label?.value==='ime-test')events.push(JSON.parse(record.value));
          });
          await d.send('Page.addScriptToEvaluateOnNewDocument',{source:`
            for(const name of ['compositionstart','compositionend','input']){
              document.addEventListener(name,event=>{
                if(event.target.name==='q')console.log('ime-test',JSON.stringify({type:name,data:event.data,composing:!!event.isComposing}));
              },true);
            }`});
          await d.send('Page.navigate',{url:origin+'/admin/label/list'});
          await poll(d,"!!document.querySelector('input[name=q]') && typeof initAutoSearch === 'function' && document.readyState!=='loading'");
          await d.evaluate("document.querySelector('input[name=q]').focus()");
          let intermediate=[];
          if(scenario==='composition'){
            await d.send('Input.insertText',{text:'E'});
            await d.send('Input.imeSetComposition',{text:'東',selectionStart:1,selectionEnd:1,replacementStart:0,replacementEnd:1});
            await delay(620);
            intermediate=(await trace()).slice(first).filter(Boolean);
            if(intermediate.length){
              await poll(d,"!!document.querySelector('input[name=q]') && typeof initAutoSearch === 'function' && document.readyState!=='loading'");
              await d.evaluate("document.querySelector('input[name=q]').select()");
            }
            await d.send('Input.insertText',{text:'東京'});
          }else{
            await d.send('Input.insertText',{text:'Harbor'});
          }
          await delay(640);
          const view=await poll(d,`(() => {
            if(document.readyState==='loading'||!document.querySelector('input[name=q]'))return null;
            return {url:location.href,rows:[...document.querySelectorAll('tbody tr')].map(row=>row.textContent.trim())};
          })()`);
          samples.push({scenario,intermediate,requests:(await trace()).slice(first).filter(Boolean),view,events});
        }finally{tab.close()}
      }
      console.log(JSON.stringify({mode,samples}));
    });
});
