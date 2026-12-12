const {plan,names}=JSON.parse(document.getElementById('config').textContent);
const metrics={finished:false,compiled:0,instances:0,values:[]};
window.wasmMetrics=metrics;

function send(request){
  const lane=new Worker(new URL('./lane.js',import.meta.url),{type:'module'});
  return new Promise((resolve,reject)=>{
    lane.onmessage=event=>{
      const payload=event.data;
      if(payload.kind==='compiled'){
        metrics.compiled++;
      }else if(payload.kind==='failed'){
        lane.terminate();
        reject(new Error(payload.error));
      }else{
        metrics.instances++;
        lane.terminate();
        resolve(payload.results);
      }
    };
    lane.onerror=reject;
    lane.postMessage(request);
  });
}

document.getElementById('run').addEventListener('click',async()=>{
  metrics.values=(await Promise.all(plan.map(inputs=>send({lanes:[inputs]})))).flat();
  for(const [index,values] of metrics.values.entries()){
    const row=document.createElement('li');
    row.textContent=names[index]+' '+values.join(', ');
    document.getElementById('results').append(row);
  }
  metrics.finished=true;
});
