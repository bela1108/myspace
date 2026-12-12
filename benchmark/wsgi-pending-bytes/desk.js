window.downloadState={digest:'',finished:false};
document.getElementById('read').addEventListener('click',async()=>{
  const response=await fetch('/legacy/file');
  const parts=[];
  let received=0;
  for await(const part of response.body){
    parts.push(part);
    received+=part.byteLength;
    document.getElementById('progress').textContent=received+' bytes';
  }
  const combined=await new Blob(parts).arrayBuffer();
  window.downloadState.digest=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',combined)))
    .map(value=>value.toString(16).padStart(2,'0')).join('');
  window.downloadState.finished=true;
});
