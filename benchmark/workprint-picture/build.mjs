import { readdir, readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
const { build } = await import(process.env.VITE_MODULE || 'vite');
const here = dirname(fileURLToPath(import.meta.url));
const source = resolve(here, 'art');
const variants = {};
await build({
  root: here, configFile: false, logLevel: 'info',
  plugins: [{
    name: 'picture-variants',
    async buildStart() {
      for (const filename of (await readdir(source)).sort()) {
        const key = filename.slice(0, -4);
        variants[key] = this.emitFile({
          type: 'asset', name: filename, source: await readFile(resolve(source, filename)),
        });
      }
    },
    generateBundle(_, bundle) {
      const entry = Object.values(bundle).find(chunk => chunk.type === 'chunk' && chunk.isEntry);
      const files = Object.fromEntries(
        Object.entries(variants).map(([key, ref]) => [key, this.getFileName(ref)]),
      );
      this.emitFile({type: 'asset', fileName: 'pictures.json', source: JSON.stringify({...files,entry:entry.fileName})});
    },
  }],
  build: {
    emptyOutDir: true, outDir: resolve(here, 'dist'),
    rollupOptions: { input: { ready: resolve(here, 'ready.js') } },
  },
});
