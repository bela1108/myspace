import baseHref from './base.css?url';

const status={parses:{main:0,frame:0},errors:[],ready:false};
const colors=['#c34e46','#16a36a','#344bd2','#8757ac','#c88d26'];
const items=[];
window.styleStatus=status;
window.swatches=items;

async function css(owner,region){
  const sheet=new owner.defaultView.CSSStyleSheet();
  const text=await (await fetch(baseHref)).text();
  await sheet.replace(text);
  status.parses[region]++;
  return sheet;
}

function colorize(item,color){
  item.sheet.insertRule(':host { --paper:'+color+'; }',item.sheet.cssRules.length);
}

async function mount(owner,region,index){
  const host=owner.createElement('article');
  const root=host.attachShadow({mode:'open'});
  const patch=owner.createElement('div');
  patch.className='patch marker-'+(index+1);
  patch.textContent='Proof '+(index+1);
  root.append(patch);
  owner.getElementById('cards').append(host);
  try{
    const sheet=await css(owner,region);
    root.adoptedStyleSheets=[sheet];
    const item={host,patch,sheet,region};
    items[index]=item;
    colorize(item,colors[index]);
  }catch(error){
    items[index]={host,patch,region};
    status.errors.push({region,name:error.name});
  }
}

document.getElementById('build').addEventListener('click',async()=>{
  const frame=document.getElementById('proof').contentDocument;
  for(let index=0;index<5;index++){
    const region=index<3?'main':'frame';
    await mount(region==='main'?document:frame,region,index);
  }
  status.ready=true;
});
document.getElementById('change').addEventListener('click',()=>colorize(items[0],'#15574b'));
