#!/usr/bin/env node
import {appendFile, writeFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {join, resolve} from 'node:path';
import {pathToFileURL} from 'node:url';

const args=process.argv.slice(2);
const output=args.find(arg=>arg.startsWith('-o'))?.slice(2);
const format=args.find(arg=>arg.startsWith('-T'))?.slice(2);
if(format!=='svg'||!output) throw Error('This fixture expects dot SVG output');
let input='';
for await (const buffer of process.stdin) input+=buffer;
const identity=createHash('sha256').update(input).digest('hex');
const moduleRoot=process.env.DS_GRAPHVIZ_MODULE ||
  resolve(import.meta.dirname,'runtime/graphviz/node_modules/@viz-js/viz');
const {instance}=await import(pathToFileURL(join(moduleRoot,'dist/viz.js')).href);
const runtime=await instance();
const svg=runtime.renderString(input,{format:'svg',engine:'dot'});
await appendFile(process.env.DS_LAYOUT_LOG,identity+'\n');
await writeFile(output,svg);
