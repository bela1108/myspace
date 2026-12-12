import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { openPage, withChrome, withFixtureProcess } from './chrome-probe.mjs';

const [python = 'python'] = process.argv.slice(2);
const fixture = fileURLToPath(new URL('./mkdocs-preview-fixture.py', import.meta.url));
const fixtureState = `['north','south'].map(id => {
  const frame = document.getElementById(id);
  const doc = frame.contentDocument;
  return {
    id, marker: frame.contentWindow.marker || null,
    heading: doc.querySelector('h1')?.textContent,
    color: frame.contentWindow.getComputedStyle(doc.querySelector('.relay-badge')).color,
    draft: doc.querySelector('#draft').value
  };
})`;

const data = await withFixtureProcess(
  python, [fixture], process.env, ({ origin }) => withChrome(async browser => {
    const page = await openPage(browser);
    try {
      await page.navigate(origin + '/fixture/wall');
      await page.debug.evaluate(`for (const id of ['north','south']) {
        const frame = document.getElementById(id);
        frame.contentWindow.marker = id + '-original-instance';
        frame.contentDocument.querySelector('#draft').value = id + '-draft';
      }`);
      await delay(200);
      const before = await page.debug.evaluate(fixtureState);
      const transitions = [];
      for (const [index, action] of ['recolor','replace-north','restore-color'].entries()) {
        const former = new Set(page.requests.keys());
        const changed = await fetch(origin + '/fixture/' + action, {method:'POST'});
        if (changed.status !== 204) throw new Error('Could not trigger ' + action);
        for (let i = 0; i < 70; i++) {
          const builds = await fetch(origin + '/fixture/builds').then(response => response.json());
          if (builds.length >= index + 2) break;
          await delay(40);
        }
        await delay(600);
        transitions.push({
          action, state: await page.debug.evaluate(fixtureState),
          resources: [...page.requests.entries()].filter(([id,row]) =>
            !former.has(id) && ['Document','Stylesheet'].includes(row.type)
          ).map(([,row]) => row),
        });
      }
      return { before, transitions };
    } finally {
      page.close();
    }
  }),
);
console.log(JSON.stringify(data, null, 2));
