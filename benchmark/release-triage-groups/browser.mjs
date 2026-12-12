import { openPage, withChrome, withFixtureProcess } from './chrome-probe.mjs';
import { resolve } from 'node:path';

const dir = import.meta.dirname;
const data = await withChrome(async browser => {
  const out = {};
  for (const release of ['north', 'south']) {
    out[release] = await withFixtureProcess('python3', [resolve(dir, 'serve.py'), resolve(process.argv[2] ?? 'builds', release, 'site')],
      process.env, async ({ origin }) => {
        const page = await openPage(browser);
        try {
          await page.navigate(origin + '/');
          const captured = await page.debug.evaluate(`(() => {
            document.querySelector('#east').click();
            document.querySelector('#west').click();
            return { samples, src: document.querySelector('script').src };
          })()`);
          const mapStatus = (await fetch(captured.src + '.map')).status;
          return { mapStatus, ...captured };
        } finally {
          page.close();
        }
      });
  }
  return out;
});
console.log(JSON.stringify(data, null, 2));
