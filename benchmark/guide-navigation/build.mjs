import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
const { build } = await import(process.env.VITE_MODULE || 'vite');
const here = fileURLToPath(new URL('.', import.meta.url));
await build({
  root: here, configFile: false, logLevel: 'info',
  build: {
    assetsInlineLimit: 0, emptyOutDir: true, manifest: true, outDir: resolve(here,'dist'),
    rollupOptions: {input:{worker:resolve(here,'worker.js')}},
  },
});
