import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { openPage, withChrome, withFixtureProcess } from './chrome-probe.mjs';

const [python = 'python', builder = 'dirhtml'] = process.argv.slice(2);
const fixture = fileURLToPath(new URL('./sphinx-search-fixture.py', import.meta.url));

async function readSearch(browser, origin, query, expected) {
  const page = await openPage(browser);
  try {
    const source = builder === 'dirhtml' ? '/manual/search/' : '/manual/search.html';
    await page.navigate(origin + source + '?q=' + query);
    const listExpression = `[...document.querySelectorAll('.search li')].map(item => ({
      href: item.querySelector('a').getAttribute('href'),
      title: item.querySelector('a').textContent,
      preview: item.querySelector('.context')?.textContent || null
    }))`;
    let results = [];
    for (let index = 0; index < 100; index++) {
      results = await page.debug.evaluate(listExpression);
      const title = await page.debug.evaluate("document.querySelector('#search-results h2')?.textContent");
      if (results.length === expected && title === 'Search Results') break;
      await delay(25);
    }
    for (let index = 0; index < 60 && results.some(row => !row.preview); index++) {
      await delay(25);
      results = await page.debug.evaluate(listExpression);
    }
    const searchTraffic = [...page.requests.values()]
      .filter(request => request.url.startsWith(origin) && request.type === 'Fetch');
    const articleHits = searchTraffic.filter(request => new URL(request.url).pathname.startsWith('/manual/checks/'));
    const indexRequests = [...page.requests.values()].filter(request => request.url.endsWith('/searchindex.js'));
    const target = await page.debug.evaluate("document.querySelector('.search li a')?.href");
    await page.navigate(target);
    const linkWorks = await page.debug.evaluate(`document.querySelector('[role=main]')?.textContent.includes(${JSON.stringify(query)})`);
    return {
      query, results, linkWorks, articleHits,
      previewBytes: searchTraffic.reduce((total, request) => total + request.size, 0),
      indexBytes: indexRequests.reduce((total, request) => total + request.size, 0),
      matchesInPreview: results.filter(row => row.preview?.includes(query)).length,
    };
  } finally {
    page.close();
  }
}

const report = await withFixtureProcess(
  python, [fixture, '--builder', builder], process.env,
  ({ origin }) => withChrome(async browser => ({
    builder,
    queries: [
      await readSearch(browser, origin, 'hygrometer', 10),
      await readSearch(browser, origin, 'galvanometer', 5),
    ],
  })),
);
console.log(JSON.stringify(report, null, 2));
