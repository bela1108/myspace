const address=new URL('/feed',location.href);
address.protocol='ws:';
const feed=new WebSocket(address);
const state={ready:false,peak:0,result:null};
window.outboundState=state;

feed.addEventListener('open',()=>{state.ready=true});
feed.addEventListener('message',event=>{
  const message=JSON.parse(event.data);
  if(message.kind==='complete'){
    state.result=message;
    document.getElementById('result').textContent=message.notes.length+' notes and '+Object.keys(message.latest).length+' previews';
    return;
  }
});

function sample(index,count){
  let seed=index+104;
  let body='';
  const lex='abcdefghijklmnopqrstuvxyzABCDEFGHIJKLMNOPQRSTUVXYZ0123456789';
  for(let i=0;i<count;i++){
    seed=(Math.imul(seed,1664525)+1013904223)>>>0;
    body+=lex[(seed>>>16)%lex.length];
  }
  return body;
}

function messages(){
  const burst=[];
  for(let revision=0;revision<48;revision++){
    burst.push({kind:'preview',id:'preview-'+revision,channel:revision%2===0?'front':'back',revision,body:sample(revision,20480)});
    if([16,24,40].includes(revision)){
      burst.push({kind:'note',id:'note-'+revision,channel:'review',revision,body:sample(revision,12288)});
    }
  }
  return burst;
}

function send(row){
  feed.send(JSON.stringify(row));
  state.peak=Math.max(state.peak,feed.bufferedAmount);
}

document.getElementById('go').addEventListener('click',()=>{
  for(const row of messages())send(row);
  send({kind:'done'});
});
