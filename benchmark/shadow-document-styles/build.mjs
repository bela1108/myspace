import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
const {build}=await import(process.env.VITE_MODULE||'vite');
const here=fileURLToPath(new URL('.',import.meta.url));
await build({
  root:here,base:'/built/',configFile:false,logLevel:'info',
  build:{emptyOutDir:true,assetsInlineLimit:0,manifest:true,outDir:resolve(here,'dist'),
    rollupOptions:{input:{viewer:resolve(here,'viewer.js')}}},
});
