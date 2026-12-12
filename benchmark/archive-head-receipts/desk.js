const choices=[];
const state={choices,chosen:null};
window.proofs=state;
function metadata(response){
  return Object.fromEntries(['Content-Length','Content-Type','Content-Disposition','ETag','Vary']
    .map(key=>[key,response.headers.get(key)]));
}
async function readBytes(response){
  return await response.arrayBuffer();
}
document.getElementById('read').addEventListener('click',async()=>{
  for(const sheet of ['violet','bronze','teal']){
    for(const [kind,mime] of [['png','image/png'],['zip','application/zip']]){
      const response=await fetch('/proof/'+sheet,{method:'HEAD',headers:{Accept:mime}});
      const meta=metadata(response);
      const bytes=(await readBytes(response)).byteLength;
      choices.push({sheet,kind,meta,bytes});
      const item=document.createElement('li');
      item.textContent=sheet+' '+meta['Content-Type']+' '+meta['Content-Length'];
      document.getElementById('choices').append(item);
    }
  }
});
document.getElementById('choose').addEventListener('click',async()=>{
  const response=await fetch('/proof/bronze',{headers:{Accept:'application/zip'}});
  const bytes=await readBytes(response);
  const tag=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)))
    .map(value=>value.toString(16).padStart(2,'0')).join('');
  state.chosen={meta:metadata(response),bytes:bytes.byteLength,tag};
  document.getElementById('asset').textContent=state.chosen.meta['Content-Disposition'];
});
