const {views}=JSON.parse(document.getElementById('config').textContent);
const list=document.getElementById('windows');

function groupViews() {
  return views.map(view=>({...view,views:[view]}));
}

async function digest(bytes){
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)))
    .map(byte=>byte.toString(16).padStart(2,'0')).join('');
}

document.getElementById('inspect').addEventListener('click',async()=>{
  const digests={};
  for(const group of groupViews()){
    const options={headers:{Range:`bytes=${group.start}-${group.end-1}`}};
    const response=await fetch('/profile/'+group.source,options);
    if(response.status!==206) throw new Error('Unexpected profile status '+response.status);
    const data=await response.arrayBuffer();
    const start=group.start;
    for(const view of group.views){
      digests[view.name]=await digest(data.slice(view.start-start,view.end-start));
    }
  }
  for(const view of views){
    const row=document.createElement('li');
    row.dataset.digest=digests[view.name];
    row.textContent=view.name+' '+digests[view.name].slice(0,12);
    list.append(row);
  }
});
