import { writeFile, mkdir, realpath } from 'node:fs/promises';
import { basename, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
const root = await realpath(resolve(process.argv[2]));
const webpack = (await import(pathToFileURL(process.env.DS_WEBPACK))).default;
const intended = {
  edge: { prefix: '/delivery/edge/', width: 31, fill: '#9272d9' },
  local: { prefix: '/station/cal/', width: 42, fill: '#244a30' },
  shared: { prefix: '/releases/cohort/', width: 53, fill: '#e9cd66' },
};
const imports = [], make = [];
for (const [family, config] of Object.entries(intended)) {
  await mkdir(join(root, family), {recursive:true});
  const label = `<svg xmlns="http://www.w3.org/2000/svg" width="${config.width}" height="14" viewBox="0 0 ${config.width} 14"><rect width="100%" height="100%" fill="${config.fill}"/></svg>`;
  await writeFile(join(root, family, 'dial.svg'), label);
  imports.push(`import ${family} from './${family}/dial.svg';`);
  make.push(`const i_${family}=new Image();i_${family}.id='runtime-${family}';i_${family}.src=${family};document.body.append(i_${family});`);
}
await writeFile(join(root, 'entry.js'), imports.join('\n') + '\n' + make.join('\n'));
const out = join(root, 'release');
const stats = await new Promise((complete, fail) => webpack({
  mode:'production',
  context:root,
  entry:{panel:'./entry.js'},
  output:{path:out, filename:'[name]-[contenthash:8].js', publicPath:'/releases/cohort/'},
  module:{rules:Object.entries(intended).map(([family, config]) => ({
    test:/\.svg$/,
    include:join(root, family),
    type:'asset/resource',
    generator:{filename:`${family}-[name]-[contenthash:8][ext]`,publicPath:config.prefix},
  }))},
}, (error, stats) => {
  if (error) fail(error);
  else if (stats.hasErrors()) fail(new Error(stats.toString({all:false,errors:true})));
  else complete(stats);
}));
const panel = [...stats.compilation.entrypoints.get('panel').getFiles()];
const assets = {};
for (const asset of stats.compilation.getAssets()) {
  const entry = {name:asset.name,path:join(out,asset.name)};
  if (asset.info.sourceFilename) {
    entry.sourceFilename = asset.info.sourceFilename.replaceAll(String.fromCharCode(92), '/');
    if (asset.name.startsWith('edge-')) entry.publicPath = intended.edge.prefix + asset.name;
    if (asset.name.startsWith('local-')) entry.publicPath = 'auto';
  } else {
    entry.publicPath = '/releases/cohort/' + basename(asset.name);
  }
  assets[asset.name] = entry;
}
await writeFile(join(root,'webpack-stats.json'), JSON.stringify({
  status:'done', publicPath:'/releases/cohort/', assets, chunks:{panel},
}, null, 2));
