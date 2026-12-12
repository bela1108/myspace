const {origin}=JSON.parse(document.getElementById('config').textContent);
const names=['catalog','annotation','marker'];
const reports=[];
window.timingReports=reports;

function classify(entry){
  return entry.transferSize===0?'cache':'network';
}
for(const name of names){
  const uri=origin+'/sample/'+name;
  const response=await fetch(uri);
  const body=await response.arrayBuffer();
  await new Promise(resolve=>requestAnimationFrame(resolve));
  const timing=performance.getEntriesByName(uri,'resource').at(-1);
  const item={
    name,body:body.byteLength,transfer:timing.transferSize,
    decoded:timing.decodedBodySize,encoded:timing.encodedBodySize,
    label:classify(timing),
  };
  reports.push(item);
  const row=document.createElement('li');
  row.textContent=name+' '+item.label;
  document.getElementById('attempts').append(row);
}
