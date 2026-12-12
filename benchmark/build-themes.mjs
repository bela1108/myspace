const { build } = await import(process.env.VITE_MODULE || "vite");
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
const here = fileURLToPath(new URL('.', import.meta.url));
const palettes = {
  light: ['#fdf7ec', '#352427', 0x9e3700],
  dark: ['#171b28', '#eae8f3', 0x985c00],
};
await build({
  root: here, configFile: false, logLevel: 'info',
  plugins: [{
    name: 'viewer-theme-lab',
    resolveId(id) { if (id.startsWith('virtual:theme-')) return '\0' + id; },
    load(id) {
      if (!id.startsWith('\0virtual:theme-')) return;
      const theme = id.split('-').at(-1).split('.')[0];
      if (id.endsWith('.js')) return `import 'virtual:theme-${theme}.css';`;
      const [paper, ink, hue] = palettes[theme];
      const styles = Array.from({ length: 240 }, (_, index) => {
        const color = (hue + index * 97).toString(16).padStart(6, '0');
        return `#viewer .band[data-band="${index}"]{border-color:#${color};color:${ink}}`;
      });
      const css = [`body{background-color:${paper};color:${ink}}`, ...styles].join('\n');
      return css;
    },
  }],
  build: {
    emptyOutDir: true, outDir: resolve(here, 'theme-dist'), cssMinify: true, manifest: true,
    rollupOptions: { input: { light: 'virtual:theme-light.js', dark: 'virtual:theme-dark.js' } },
  },
});
