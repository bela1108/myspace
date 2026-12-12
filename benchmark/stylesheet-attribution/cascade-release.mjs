import { mkdir, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
const esbuild = await import(process.env.DS_ESBUILD || 'esbuild');
const root = resolve(process.argv[2]);
const input=join(root,'src');
const builtin=join(root,'release');
await mkdir(input, {recursive:true});
await mkdir(builtin, {recursive:true});
const sources={
  'theme.css':'@layer base, personal;\n@import "./base.css";\n@import "./personal.css";\n@import "./entry.css";\n',
  'base.css':'/* Compact editorial mode */\n@layer base {\n @media (max-width: 699px) {\n   .card {color:#123 !important}\n }\n}\n',
  'personal.css':'/* Standard personal theme */\n@layer personal {\n .card {color:#123 !important}\n}\n',
  'entry.css':'/* Intended as a normal unlayered override */\n.card {color:#123}\n',
};
for (const [name, text] of Object.entries(sources)) await writeFile(join(input,name),text);
await esbuild.build({entryPoints:[join(input,'theme.css')],bundle:true,
  minify:true,sourcemap:'external',outfile:join(builtin,'application.css')});
const cards=Array.from({length:12},(_,index)=>'<p class="card" id="card-'+index+'">Guide '+(index+1)+'</p>').join('');
await writeFile(join(builtin,'index.html'),'<!doctype html><meta charset=utf-8><link rel=stylesheet href=application.css>'+cards);
console.log(builtin);
