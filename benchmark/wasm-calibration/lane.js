self.addEventListener('message',async event=>{
  const request=event.data;
  try{
    const compiled=await WebAssembly.compileStreaming(fetch('/calibration.wasm'));
    self.postMessage({kind:'compiled'});
    const instance=await WebAssembly.instantiate(compiled);
    const results=request.lanes.map(inputs=>inputs.map(index=>instance.exports.add(index)));
    self.postMessage({kind:'result',results,independent:request.lanes.length===1});
  }catch(error){
    self.postMessage({kind:'failed',error:String(error)});
  }
});
