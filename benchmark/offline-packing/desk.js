const state={ready:false,stored:0,sync:'idle'};
window.planState=state;
const status=document.getElementById('status');

function openDatabase() {
  return new Promise((resolve,reject)=>{
    const request=indexedDB.open('packing-review',1);
    request.onupgradeneeded=()=>request.result.createObjectStore('outbox',{keyPath:'id'});
    request.onsuccess=()=>resolve(request.result);
    request.onerror=()=>reject(request.error);
  });
}

const db=await openDatabase();

function change(write){
  return new Promise((resolve,reject)=>{
    const transaction=db.transaction('outbox','readwrite');
    write(transaction.objectStore('outbox'));
    transaction.oncomplete=resolve;
    transaction.onerror=()=>reject(transaction.error);
  });
}

function pending(){
  return new Promise((resolve,reject)=>{
    const request=db.transaction('outbox').objectStore('outbox').getAll();
    request.onsuccess=()=>resolve(request.result);
    request.onerror=()=>reject(request.error);
  });
}
window.inspectPending=pending;

async function current(){
  return (await fetch('/snapshot',{cache:'no-store'})).json();
}
function render(snapshot){
  for(const field of ['north','south']) document.getElementById(field).value=snapshot[field];
  document.getElementById('review').textContent=snapshot.review;
}
const initial=await current();
render(initial);
for(const field of ['north','south']){
  const input=document.getElementById(field);
  input.addEventListener('input',async()=>{
    await change(store=>store.put({id:crypto.randomUUID(),field,text:input.value,created:Date.now()}));
    state.stored++;
  });
}
state.ready=true;
status.textContent='Ready';

async function drain(){
  const entries=await pending();
  if(!entries.length){
    render(await current());
    state.sync='empty';
    return;
  }
  const start=await current();
  const operations=entries;
  const outcome=await fetch('/sync',{
    method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({generation:start.generation,operations}),
  });
  if(!outcome.ok){
    state.sync='conflict';
    status.textContent='Plan has changed';
    return;
  }
  const next=await outcome.json();
  await change(store=>{for(const item of entries)store.delete(item.id)});
  render(next);
  status.textContent='Synced';
  state.sync='done';
}
document.getElementById('sync').addEventListener('click',async()=>{
  state.sync='writing';
  await drain();
});
