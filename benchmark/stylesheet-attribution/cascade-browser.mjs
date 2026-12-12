import { openPage, withChrome, withFixtureProcess } from './chrome-probe.mjs';
import { fileURLToPath } from 'node:url';

const [python='python',release='../release']=process.argv.slice(2);
const host=fileURLToPath(new URL('./cascade-serve.py',import.meta.url));
const evidence=await withFixtureProcess(python,[host,release],process.env,({origin})=>withChrome(async browser=>{
  const samples=[];
  for(const width of [480,900]){
    const page=await openPage(browser,{width});
    const d=page.debug;
    try {
      await d.send('DOM.enable');
      await d.send('CSS.enable');
      await page.navigate(origin+'/index.html');
      const {root}=await d.send('DOM.getDocument');
      const {nodeIds}=await d.send('DOM.querySelectorAll',{nodeId:root.nodeId,selector:'.card'});
      const stylesheets=await d.evaluate('[...document.styleSheets].map(sheet=>sheet.href)');
      const layers=(await d.send('CSS.getLayersForNode',{nodeId:nodeIds[0]})).rootLayer;
      const color=await d.evaluate('getComputedStyle(document.querySelector(".card")).color');
      const records=[];
      for(const id of nodeIds){
        const matches=(await d.send('CSS.getMatchedStylesForNode',{nodeId:id})).matchedCSSRules;
        const candidates=matches.flatMap(({rule})=>rule.style.cssProperties.filter(property=>property.name==='color' && property.range).map(
         (property)=>({value:property.value,important:!!property.important,range:property.range,
           media:(rule.media||[]).flatMap(m=>m.mediaList?.map(q=>({active:q.active,text:m.text}))||[]),
           layer:rule.layers?.[0]?.text||null, stylesheet:rule.styleSheetId})));
        records.push(candidates);
      }
      samples.push({width,color,stylesheets,layers,records});
    }finally{page.close();}
  }
  return {samples};
}));
console.log(JSON.stringify(evidence,null,2));
