import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { withChrome, withFixtureProcess, openPage } from './chrome-probe.mjs';

const here=dirname(fileURLToPath(import.meta.url));
const python=process.env.DS_PYTHON || 'python3';
const styles=process.argv[2]||'swap';

async function poll(callback){
  for(let attempt=0;attempt<150;attempt++){
    const value=await callback();
    if(value)return value;
    await delay(25);
  }
  throw new Error('Timed out waiting for fonts');
}

const inspect=`[...document.querySelectorAll('[data-paper]')].map(panel=>{
  const key=panel.dataset.paper;
  const title=panel.querySelector('h1');
  const range=document.createRange();
  range.selectNodeContents(title);
  const box=title.getBoundingClientRect();
  return {key,lines:range.getClientRects().length,height:box.height,
    contentTop:panel.querySelector('p').getBoundingClientRect().top,
    primary:document.fonts.check('44px Primary'+key),
    clip:{x:box.x,y:box.y,width:Math.floor(box.width),height:Math.ceil(box.height),scale:1}};
})`;

async function snapshot(d){
  const panels=await d.evaluate(inspect);
  for(const panel of panels){
    const shot=await d.send('Page.captureScreenshot',{format:'png',clip:panel.clip});
    panel.ink=await d.evaluate(`(async()=>{
      const image=new Image();
      image.src=${JSON.stringify('data:image/png;base64,'+shot.data)};
      await image.decode();
      const canvas=document.createElement('canvas');
      canvas.width=image.naturalWidth;canvas.height=image.naturalHeight;
      const context=canvas.getContext('2d');
      context.drawImage(image,0,0);
      const rgba=context.getImageData(0,0,canvas.width,canvas.height).data;
      let dark=0;
      for(let i=0;i<rgba.length;i+=4)if(rgba[i]<80&&rgba[i+1]<80&&rgba[i+2]<80)dark++;
      return dark;
    })()`);
  }
  return {panels,cls:await d.evaluate("window.__probeShifts.reduce((a,b)=>a+b,0)")};
}

await withChrome(async browser=>{
  for(const width of [390,860]){
    const env={
      ...process.env,PYTHONPATH:process.env.FLASK_SOURCE || process.env.PYTHONPATH || '',
      PYTHONDONTWRITEBYTECODE:'1',
    };
    await withFixtureProcess(python,[resolve(here,'desk.py')],env,async({port})=>{
      const origin=`http://127.0.0.1:${port}`;
      const tab=await openPage(browser,{width,height:1250,cached:false});
      const d=tab.debug;
      try{
        await d.send('Page.navigate',{url:origin+'/'});
        await poll(async()=>{
          const assets=await(await fetch(origin+'/trace')).json();
          return ['a/primary.ttf','b/primary.ttf'].every(file=>assets.includes(file));
        });
        await d.evaluate("Promise.all(['a','b'].map(key=>document.fonts.load('44px Fallback'+key))).then(()=>true)");
        await delay(100);
        const before=await snapshot(d);
        await fetch(origin+'/release/a',{method:'POST'});
        await d.evaluate("document.fonts.load('44px Primarya').then(()=>true)");
        await delay(85);
        const halfway=await snapshot(d);
        await fetch(origin+'/release/b',{method:'POST'});
        await d.evaluate("document.fonts.load('44px Primaryb').then(()=>true)");
        await delay(105);
        const final=await snapshot(d);
        console.log(JSON.stringify({styles,width,before,halfway,final}));
      }finally{tab.close()}
    });
  }
});
