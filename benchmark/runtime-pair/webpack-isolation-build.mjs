import { createRequire } from 'node:module';
import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

const packagePath = process.env.DS_WEBPACK_PACKAGE ||
  join(import.meta.dirname, 'node_modules/webpack/package.json');
const webpack = createRequire(packagePath)('webpack');

function compile(config) {
  const compiler = webpack(config);
  return new Promise((resolve,reject) => compiler.run((error, result) => {
    compiler.close(closeError => {
      if (error || closeError) reject(error || closeError);
      else if (result.hasErrors()) reject(Error(result.toString({errors:true})));
      else resolve(result.toJson({all:false,assets:true,entrypoints:true}));
    });
  }));
}

const [root] = process.argv.slice(2);
const vendor = Array.from({length:11000},(_,i) => (i * 7297 + 593) % 91291);
const common = `export function count(index) {
  const data = ${JSON.stringify(vendor)};
  return data[index];
}`;
for (const desk of ['north','south']) {
  const inputs=join(root,desk);
  const path=join(root,'public',desk);
  await mkdir(inputs,{recursive:true});
  await writeFile(join(inputs,'app.js'), `
    import { count } from './common';
    const open = document.querySelector('#${desk}');
    open.dataset.number = count(Number(open.dataset.index));
    open.addEventListener('click', async () => {
      let loader = await import(/* webpackChunkName:"detail" */ './detail');
      open.dataset.detail = loader.read();
    });
  `);
  await writeFile(join(inputs,'detail.js'), `export const read=()=>"${desk.toUpperCase()} field values";`);
  await writeFile(join(inputs,'common.js'), common);
  const summary=await compile({
    mode:'production', context:inputs, entry:{board:'./app.js'},
    output: {path, filename:'[name].js', chunkFilename:'[name].js',
             publicPath:'/static/'+desk+'/', uniqueName:'field-board'},
    optimization:{moduleIds:'named',chunkIds:'named',concatenateModules:false},
  });
  const chunks=Object.fromEntries(Object.entries(summary.entrypoints)
    .map(([key,set])=>[key,set.assets.map(asset=>asset.name)]));
  const assets=Object.fromEntries(summary.assets.map(asset=>
    [asset.name,{name:asset.name,publicPath:'/static/'+desk+'/'+asset.name}]));
  await writeFile(join(root,desk+'.json'),JSON.stringify({status:'done',assets,chunks}));
}
