const size=64*1024;
const state={preview:0,stored:0,read:0,maximumPending:0,done:false,correct:false};
window.proofState=state;
const saveGate=new Promise(resolve=>{window.allowArchive=resolve});
const digests=[];
const live=document.getElementById('preview');
const completed=document.getElementById('archive');

async function* frames(body) {
  let buffer=new Uint8Array(size);
  let offset=0;
  for await (const part of body) {
    let start=0;
    while(start<part.byteLength) {
      const added=Math.min(size-offset,part.byteLength-start);
      buffer.set(part.subarray(start,start+added),offset);
      offset+=added;
      start+=added;
      if (offset===size) {
        yield buffer;
        buffer=new Uint8Array(size);
        offset=0;
      }
    }
  }
  if (offset!==0) throw new Error('Incomplete final record');
}

function measuredSource(body) {
  const source=frames(body);
  return new ReadableStream({
    async pull(controller) {
      const {value,done}=await source.next();
      if (done) {
        controller.close();
      } else {
        state.read+=1;
        state.maximumPending=Math.max(state.maximumPending,(state.read-state.stored)*size);
        controller.enqueue(value);
      }
    },
  },{highWaterMark:0});
}

function openDatabase() {
  return new Promise((resolve,reject)=>{
    const request=indexedDB.open('workshop-reference-cache',1);
    request.onupgradeneeded=()=>request.result.createObjectStore('frames');
    request.onsuccess=()=>resolve(request.result);
    request.onerror=()=>reject(request.error);
  });
}

function saveFrame(db,frame) {
  const id=new DataView(frame.buffer).getUint32(0);
  return new Promise((resolve,reject)=>{
    const transaction=db.transaction('frames','readwrite');
    transaction.objectStore('frames').put(frame,id);
    transaction.oncomplete=()=>{
      state.stored+=1;
      completed.textContent=state.stored;
      resolve();
    };
    transaction.onerror=()=>reject(transaction.error);
  });
}

async function hash(frame) {
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',frame)))
    .map(byte=>byte.toString(16).padStart(2,'0')).join('');
}

async function show(frame){
  digests[new DataView(frame.buffer).getUint32(0)]=await hash(frame);
  state.preview+=1;
  live.textContent=state.preview;
}

function allFrames(db) {
  return new Promise((resolve,reject)=>{
    const request=db.transaction('frames').objectStore('frames').getAll();
    request.onsuccess=()=>resolve(request.result);
    request.onerror=()=>reject(request.error);
  });
}

document.querySelector('#start').addEventListener('click',async()=>{
  const response=await fetch('/feed');
  const source=measuredSource(response.body);
  const database=await openDatabase();

  const [viewer,archive]=source.tee();
  const viewTask=(async()=>{for await (const frame of viewer) await show(frame)})();
  const saveTask=(async()=>{await saveGate;for await (const frame of archive) await saveFrame(database,frame)})();
  await Promise.all([viewTask,saveTask]);
  const archived=await allFrames(database);
  const storedDigests=await Promise.all(archived.map(hash));
  state.correct=storedDigests.length===56 && storedDigests.every((digest,index)=>digest===digests[index]);
  window.referenceDigests={preview:digests,archive:storedDigests};
  state.done=true;
});
