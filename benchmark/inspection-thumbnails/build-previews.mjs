import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
const { build } = await import(process.env.VITE_MODULE || 'vite');
const here = fileURLToPath(new URL('.', import.meta.url));
await build({
  root: resolve(here, 'client'), configFile: false, logLevel: 'info',
  build: {
    emptyOutDir: true, manifest: true, outDir: resolve(here, 'previews-dist'),
    rollupOptions: { input: { previews: resolve(here, 'client/previews.js') } },
  },
});
