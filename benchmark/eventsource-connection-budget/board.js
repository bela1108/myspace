const panels=[...document.querySelectorAll('[data-channel]')];

for (const panel of panels) {
  const stream=new EventSource('/channel/'+panel.dataset.channel);
  stream.addEventListener('reading',event=>{
    const data=JSON.parse(event.data);
    panel.textContent=data.reading;
  });
  stream.addEventListener('complete',()=>stream.close());
}

document.querySelector('#inspect').addEventListener('click',async()=>{
  const response=await fetch('/calibration');
  const file=await response.json();
  document.querySelector('#calibration').textContent=file.label;
});
