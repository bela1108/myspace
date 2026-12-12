import { mkdir, writeFile } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';
const root = resolve(process.argv[2]);
const vite = await import(pathToFileURL(resolve(process.argv[3], 'dist/node/index.js')));
const packageName = 'fixture-catalogue';
const src = join(root,'app');
const pkg = join(src,'node_modules',packageName);
await mkdir(pkg,{recursive:true});
await writeFile(join(pkg,'package.json'), JSON.stringify({
  name: packageName, version: '1.0.0', type:'module', sideEffects:true,
  exports: {'.':'./index.js','./format':'./format.js','./shell':'./shell.js','./details':'./details.js','./audit':'./audit.js'},
}));
await writeFile(join(pkg,'index.js'),
  'import "./shell.js"; export {format} from "./format.js";\n' +
  'export {open as detail} from "./details.js"; export {open as audit} from "./audit.js";\n');
await writeFile(join(pkg,'format.js'),'export function format(value){ return "Catalogue: " + value; }\n');
await writeFile(join(pkg,'shell.js'),
  'globalThis.fixtureRegistry ??= {};\n' +
  'globalThis.fixtureRegistry.shell = (globalThis.fixtureRegistry.shell || 0) + 1;\n');
for (const [index,name] of ['details','audit'].entries()) {
  const rows = Array.from({length:512},(_, i) =>
    ['letter-group-' + name + '-' + i, (i * 7907 + 837 * index) % 104729]);
  await writeFile(join(pkg,'register-'+name+'.js'),
    'globalThis.fixtureRegistry ??= {};\n' +
    'globalThis.fixtureRegistry.' + name + ' = ' + JSON.stringify(rows) + ';\n');
  await writeFile(join(pkg,name+'.js'),
    'import "./register-'+name+'.js";\n' +
    'export function open(){document.querySelector("#detail").textContent=' +
    '(globalThis.fixtureRegistry?.'+name+'?.length ?? "missing") + " '+name+' records";}\n');
}
const imports = 'import {format} from "fixture-catalogue";\n';
await writeFile(join(src,'main.ts'),imports+
  'document.querySelector("#ready")!.textContent = format(globalThis.fixtureRegistry?.shell===1?"ready":"shell missing");\n'+
  'document.querySelector("#details")!.addEventListener("click",async()=>{(await import("fixture-catalogue/details")).open();});\n'+
  'document.querySelector("#audit")!.addEventListener("click",async()=>{(await import("fixture-catalogue/audit")).open();});\n');
await writeFile(join(src,'index.html'), '<!doctype html><title>Compiled catalogue</title><script type="module" src="/main.ts"></script>');
await vite.build({
  root:src, base:'./', configFile:false, logLevel:'error',
  build:{outDir:join(root,'site'), emptyOutDir:true, manifest:true,
    rollupOptions:{output:{entryFileNames:'assets/[name]-[hash].js', chunkFileNames:'assets/[name]-[hash].js'}}},
});
