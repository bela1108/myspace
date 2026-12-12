const image=document.getElementById('live');
const tag=document.getElementById('tag');
const frozen=document.getElementById('held');
const frozenTag=document.getElementById('held-tag');
const decoder=new TextDecoder();

class Parts {
  buffer=new Uint8Array();
  async push(chunk,deliver){
    const merged=new Uint8Array(this.buffer.length+chunk.length);
    merged.set(this.buffer);
    merged.set(chunk,this.buffer.length);
    this.buffer=merged;
    while(this.buffer.length){
      const text=decoder.decode(this.buffer.slice(0,220));
      const end=text.indexOf('\r\n\r\n');
      if(end<0)return;
      const header=text.slice(0,end);
      const id=header.match(/X-Frame-Id: ([^\r\n]+)/)?.[1];
      const length=Number(header.match(/Content-Length: (\d+)/)?.[1]);
      const start=end+4;
      if(!id||!length||this.buffer.length<start+length)return;
      const data=this.buffer.slice(start,start+length);
      this.buffer=this.buffer.slice(start+length);
      await deliver(id,data);
    }
  }
}

let previous;
async function show(id,bytes){
  const url=URL.createObjectURL(new Blob([bytes],{type:'image/png'}));
  image.src=url;
  await image.decode();
  if(id)tag.textContent=id;
  if(previous)URL.revokeObjectURL(previous);
  previous=url;
}

document.getElementById('freeze').addEventListener('click',()=>{
  if(!image.naturalWidth)return;
  frozen.getContext('2d').drawImage(image,0,0);
  frozenTag.textContent=tag.textContent;
});
const response=await fetch('/camera');
const parser=new Parts();
await parser.push(new Uint8Array(await response.arrayBuffer()),show);
