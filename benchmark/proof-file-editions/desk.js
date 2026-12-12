const manifests={};
const results=[];
window.manifests=manifests;
window.partChecks=results;
function digest(data){
  return crypto.subtle.digest('SHA-256',data).then(buffer=>Array.from(new Uint8Array(buffer))
    .map(byte=>byte.toString(16).padStart(2,'0')).join(''));
}
async function read(run,part){
  const wanted=manifests[run].parts[part];
  const response=await fetch(wanted.url);
  const data=await response.arrayBuffer();
  const body=JSON.parse(new TextDecoder().decode(data));
  results.push({run,part,served:body.run,correct:body.run===run&&await digest(data)===wanted.digest});
  const line=document.createElement('li');
  line.textContent=run+' '+part+' '+body.run;
  document.getElementById('parts').append(line);
}
for(const run of ['ochre','umber']){
  document.getElementById(run).addEventListener('click',async()=>{
    manifests[run]=await(await fetch('/create/'+run,{method:'POST'})).json();
  });
}
document.getElementById('read-one').addEventListener('click',()=>read('ochre','overview'));
document.getElementById('compare').addEventListener('click',async()=>{
  await read('ochre','readings');
  await read('umber','overview');
  await read('umber','readings');
});
