import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';

const vitePath=process.env.DS_VITE_PACKAGE ||
  join(import.meta.dirname,'node_modules/vite/package.json');
const {build}=await import(pathToFileURL(join(dirname(vitePath),'dist/node/index.js')).href);
const [destination]=process.argv.slice(2);
const source=await mkdtemp(join(tmpdir(),'field-worker-vite-'));
try{
  for(const board of ['preview','audit']){
    const data=Array.from({length:board==='preview'?96:20000},(_,index)=>(index*7919)%99841);
    await writeFile(join(source,board+'.js'),`
      const node = document.querySelector('#board');
      const worker = new Worker(new URL('./${board}-worker.js', import.meta.url), {type:'module'});
      worker.onmessage = event => document.querySelector('#result').textContent = event.data;
      worker.onerror = () => document.querySelector('#result').textContent = 'Cannot open part';
      document.querySelector('#detail').onclick = () => worker.postMessage('detail');
      node.dataset.boot = '${board}';
    `);
    await writeFile(join(source,board+'-worker.js'),`
      self.postMessage('${board}-ready');
      self.addEventListener('message',async event=>{
        if(event.data==='detail'){
          const data=await import('./${board}-detail.js');
          self.postMessage('${board}-detail-'+data.describe());
        }
      });
    `);
    await writeFile(join(source,board+'-detail.js'), `
      const calibrations=${JSON.stringify(data)};
      export const describe=()=>calibrations[(calibrations.length-1)%3]+':' + calibrations.length;
    `);
  }
  await mkdir(destination,{recursive:true});
  await build({root:source,base:'/',configFile:false,logLevel:'silent',
    build:{
      manifest:true,outDir:destination,emptyOutDir:true,
      rollupOptions:{input:{preview:join(source,'preview.js'),audit:join(source,'audit.js')}},
    },
    worker:{format:'es'},
  });
}finally{
  await rm(source,{recursive:true,force:true});
}
