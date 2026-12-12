const { build } = await import(process.env.VITE_MODULE || "vite");
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, 'client');
await build({
  root, configFile: false, logLevel: 'info', base: '/assets/',
  build: {
    emptyOutDir: true, outDir: resolve(here, 'dist'), manifest: true,
    rollupOptions: { input: { signal: resolve(root, 'signal.js'), light: resolve(root, 'light.css'), dark: resolve(root, 'dark.css') } },
  },
});
