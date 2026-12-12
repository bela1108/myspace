const {inline}=JSON.parse(document.getElementById('config').textContent);
const state={ready:false,status:'waiting',digest:null};
window.proofDrag=state;
const drop=document.getElementById('drop');

for(const node of document.querySelectorAll('[data-sheet]')){
  node.addEventListener('dragstart',event=>{
    const key=node.dataset.sheet;
    event.dataTransfer.setData('text/plain',key);
    event.dataTransfer.setData('application/x-proof-data',inline[key]);
  });
}
drop.addEventListener('dragover',event=>event.preventDefault());
drop.addEventListener('drop',async event=>{
  event.preventDefault();
  const title=event.dataTransfer.getData('text/plain');
  const contents=event.dataTransfer.getData('application/x-proof-data');
  if(!contents){
    state.status='missing';
    drop.textContent='Proof contents unavailable';
    return;
  }
  const bytes=new TextEncoder().encode(contents);
  state.digest=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)))
    .map(byte=>byte.toString(16).padStart(2,'0')).join('');
  state.status='landed';
  drop.textContent=title+' loaded';
});
state.ready=true;
