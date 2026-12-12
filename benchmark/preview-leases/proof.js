const screen=document.getElementById('sheet');
const feedback=document.getElementById('operation');
const created=[];
const state={created,shown:null,phase:'waiting'};
window.proofState=state;
let current;
let queued;

async function show(index){
  const response=await fetch('/sheet/'+index);
  const blob=await response.blob();
  const next={index,url:URL.createObjectURL(blob),bytes:blob.size};
  created.push(next);
  current=next;
  screen.src=next.url;
  await screen.decode();
  state.shown=index;
}

for(const button of document.querySelectorAll('[data-sheet]')){
  button.addEventListener('click',()=>show(Number(button.dataset.sheet)));
}
document.getElementById('capture').addEventListener('click',()=>{
  queued=current;
  feedback.textContent='Queued sheet '+queued.index;
});
document.getElementById('save').addEventListener('click',async()=>{
  const item=queued;
  try{
    const response=await fetch(item.url);
    const blob=await response.blob();
    const output=URL.createObjectURL(blob);
    const anchor=document.createElement('a');
    anchor.href=output;
    anchor.download='queued-sheet-'+item.index+'.png';
    anchor.click();
    setTimeout(()=>URL.revokeObjectURL(output),600);
    state.phase='ready';
    feedback.textContent='Exported sheet '+item.index;
  }catch{
    state.phase='failed';
    feedback.textContent='Queued sheet is no longer available';
  }finally{
    queued=null;
  }
});
show(0);
