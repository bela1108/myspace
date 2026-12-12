import { fileURLToPath } from 'node:url';
import { openPage, withChrome, withFixtureProcess } from './chrome-probe.mjs';

const [python = 'python'] = process.argv.slice(2);
const fixture = fileURLToPath(new URL('./django-static-cycle-fixture.py', import.meta.url));

async function read(browser, origin, version, entry, width) {
  const page = await openPage(browser, { width });
  try {
    await page.navigate(`${origin}/${version}/${entry}.html`);
    const css = await page.debug.evaluate(`(() => {
      const body = getComputedStyle(document.body);
      const mark = getComputedStyle(document.querySelector('#mark'));
      return { color: body.color, background: body.backgroundColor, image: mark.backgroundImage };
    })()`);
    const assets = [...page.requests.values()].filter(row => /\.css$|\.svg$/.test(row.url));
    return { version, entry, width, css, assets };
  } finally {
    page.close();
  }
}

async function warmIndependent(browser, origin) {
  const page = await openPage(browser, { cached: true });
  try {
    await page.navigate(origin + '/a/standalone.html');
    const first = new Set(page.requests.keys());
    await page.navigate(origin + '/b/standalone.html');
    return [...page.requests.entries()].filter(([id, row]) =>
      !first.has(id) && row.url.endsWith('.css')
    ).map(([, row]) => row);
  } finally {
    page.close();
  }
}

const result = await withFixtureProcess(
  python, [fixture], process.env, async ({ origin, releases }) => {
    let chrome = { pages: [], warmStandalone: [] };
    if (Object.values(releases).every(release => release.status === 'ready')) {
      chrome = await withChrome(async browser => ({
        warmStandalone: await warmIndependent(browser, origin),
        pages: [
          await read(browser, origin, 'a', 'arrival', 900),
          await read(browser, origin, 'a', 'arrival', 500),
          await read(browser, origin, 'a', 'handover', 900),
          await read(browser, origin, 'a', 'standalone', 900),
          await read(browser, origin, 'b', 'arrival', 900),
          await read(browser, origin, 'b', 'handover', 900),
          await read(browser, origin, 'b', 'standalone', 900),
        ],
      }));
    }
    return { releases, ...chrome };
  },
);

console.log(JSON.stringify(result, null, 2));
