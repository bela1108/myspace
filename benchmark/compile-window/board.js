const requested=[['ink','r1'],['ink','r1'],['ink','r2'],['flow','r1']];
const checks=document.getElementById('checks');

async function check(group,revision){
  const response=await fetch('/compile/'+group+'/'+revision,{method:'POST'});
  const descriptor=await response.json();
  if(response.status!==200)return {label:descriptor.status,verified:false};
  const output=await (await fetch(descriptor.path)).arrayBuffer();
  const digest=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',output)))
    .map(byte=>byte.toString(16).padStart(2,'0')).join('');
  const artifact=JSON.parse(new TextDecoder().decode(output));
  return {
    digest,
    label:artifact.group+' '+artifact.revision,
    verified:artifact.group===group&&artifact.revision===revision
      &&artifact.values.length===4800&&digest===descriptor.hash,
  };
}

document.getElementById('go').addEventListener('click',async()=>{
  const items=await Promise.all(requested.map(parts=>check(...parts)));
  for(const item of items){
    const row=document.createElement('li');
    row.textContent=item.label;
    row.dataset.verified=String(item.verified);
    if(item.digest)row.dataset.digest=item.digest;
    checks.append(row);
  }
});

document.getElementById('view').addEventListener('click',async()=>{
  const paper=await (await fetch('/paper-note')).json();
  document.getElementById('note').textContent=paper.label;
});
