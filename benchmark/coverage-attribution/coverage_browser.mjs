import { openPage, withChrome, withFixtureProcess } from './chrome-probe.mjs';
import { resolve } from 'node:path';
import { readFile } from 'node:fs/promises';

const dir = import.meta.dirname;
const executable = resolve(process.env.DS_ESBUILD ?? resolve(dir, 'node_modules/.bin/esbuild'));
const fixture = resolve(dir, 'coverage_fixture.py');
const output = resolve(process.argv[2] ?? 'captured-build');
const results = await withFixtureProcess('python3', [fixture, '--esbuild', executable, '--output', output, '--serve'],
  process.env, async ({ origin, bundle }) => await withChrome(async browser => {
    const tab = await openPage(browser);
    const url = origin + '/listing.js';
    try {
      await tab.debug.send('Profiler.enable');
      await tab.debug.send('Profiler.startPreciseCoverage', { callCount: true, detailed: true });
      await tab.navigate(origin + '/');
      const report = phase => async ({ result }) => ({
        phase,
        status: await tab.debug.evaluate('document.querySelector("#status").textContent'),
        functions: result.find(item => item.url === url)?.functions ?? [],
      });
      const cold = await tab.debug.send('Profiler.takePreciseCoverage').then(report('cold'));

      // Restart coverage without reloading so the observation includes only
      // code executed by opening the detail view, conditional on the loaded page.
      await tab.debug.evaluate('document.querySelector("#details").click()');
      const interaction = await tab.debug.send('Profiler.takePreciseCoverage').then(report('interaction'));
      await tab.debug.send('Profiler.stopPreciseCoverage');
      const js = await readFile(bundle, 'utf8');
      const sidecarStatus = (await fetch(url + '.map')).status;
      return { cold, interaction, length16: js.length, utf8Size: Buffer.byteLength(js), sidecarStatus };
    } finally {
      tab.close();
    }
  }));
console.log(JSON.stringify(results, null, 2));
