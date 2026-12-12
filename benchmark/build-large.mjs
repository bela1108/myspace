const { build } = await import(process.env.VITE_MODULE || "vite");
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
const here = fileURLToPath(new URL('.', import.meta.url));
let content = '';
for (let index = 0; content.length < 6 * 1024 * 1024; index++) {
  content += `r${index.toString(36).padStart(6, '0')}:group${index % 33};`;
}
await build({
  root: here, configFile: false, logLevel: 'info', base: '/assets/',
  plugins: [{
    name: 'calibration-rules-fixture-data',
    resolveId(id) { if (id.startsWith('virtual:rule-')) return '\0' + id; },
    load(id) {
      if (!id.startsWith('\0virtual:rule-')) return;
      return `export const revision = "${id.at(-1)}"; export const rules = ${JSON.stringify(content)};`;
    },
  }],
  build: {
    emptyOutDir: true, outDir: resolve(here, 'large-dist'), manifest: true,
    reportCompressedSize: false,
    rollupOptions: { input: { amber: 'virtual:rule-A', blue: 'virtual:rule-B' }, preserveEntrySignatures: 'strict' },
  },
});
