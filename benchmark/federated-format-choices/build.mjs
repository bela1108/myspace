import { mkdir, realpath, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const work = await realpath(resolve(process.argv[2]));
const webpack = (await import(pathToFileURL(process.env.DS_WEBPACK))).default;
const {ModuleFederationPlugin} = webpack.container;
const profiles = {coast:'1.0.0', inland:'1.1.0', central:'2.0.0'};
const assets = {}, charts = {}, definitions = {};
const compile = options => new Promise((accept,reject) => webpack(options,(error,stats)=>{
  if(error) reject(error);
  else if(stats.hasErrors()) reject(new Error(stats.toString({all:false,errors:true})));
  else accept(stats);
}));

for (const [name,version] of Object.entries(profiles)) {
  const source = join(work,name);
  const output = join(work,'release',name);
  const packageRoot = join(source,'node_modules','calibration-format');
  await mkdir(packageRoot,{recursive:true});
  await writeFile(join(packageRoot,'package.json'),JSON.stringify({name:'calibration-format',version,main:'index.js'}));
  let seq = 13297 + Number(version[0]);
  const vocabulary = Array.from({length:5000}, () => {
    seq = (seq*1664525+1013904223) >>> 0;
    return seq.toString(36);
  }).join('-');
  const prefix = version[0] === '1' ? 'legacy/' : 'current/';
  const multiplier = version[0] === '1' ? 10 : 100;
  await writeFile(join(packageRoot,'index.js'),`
    const words=${JSON.stringify(vocabulary)};
    globalThis.loadedCalibrationFormats ??= [];
    globalThis.loadedCalibrationFormats.push(${JSON.stringify(version)});
    exports.format = value => ${JSON.stringify(prefix)} + value * ${multiplier} + ':' + words.slice(value, value+5);
  `);
  await writeFile(join(source,'widget.js'),`
    import {format} from 'calibration-format';
    export const station = ${JSON.stringify(name)};
    export function reading(value) { return format(value); }
  `);
  const remoteFile = name + '-remote.js';
  const container = 'catalog_'+name;
  const stats = await compile({
    mode:'production', context:source, entry:{},
    output:{path:output, uniqueName:'release_'+name, publicPath:'/runtime/'+name+'/', chunkFilename:'part-[id]-[contenthash:8].js'},
    optimization:{minimize:false},
    plugins:[new ModuleFederationPlugin({
      name:container, filename:remoteFile,
      library:{type:'var',name:container},
      exposes:{'./inspection':'./widget.js'},
      shared:{'calibration-format':{singleton:true,strictVersion:true,requiredVersion:'^'+version[0]+'.0.0'}},
    })],
  });
  charts[name] = [remoteFile];
  definitions[name] = {container, version};
  for (const item of stats.compilation.getAssets()) {
    const key = item.name === remoteFile ? remoteFile : name+'/'+item.name;
    assets[key] = {name:key,path:join(output,item.name),publicPath:'/runtime/'+name+'/'+item.name};
  }
}
await writeFile(join(work,'webpack-stats.json'),JSON.stringify({status:'done',chunks:charts,assets,definitions}));
