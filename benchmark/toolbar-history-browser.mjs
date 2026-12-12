import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { openPage, withChrome, withFixtureProcess } from './chrome-probe.mjs';

const [python = 'python'] = process.argv.slice(2);
const fixture = fileURLToPath(new URL('./toolbar-history-fixture.py', import.meta.url));
const root = "(document.querySelector('#djDebugRoot')?.shadowRoot || document.querySelector('#djDebugRoot'))";
const common = `const root = ${root};
const rows = [...root.querySelectorAll('#djdtHistoryRequests > tr[data-request-id]')];
const target = rows.find(row => row.textContent.includes('/run/16/')); `;
const report = await withFixtureProcess(
  python, [fixture], process.env, async ({ origin }) => {
    for (let i = 1; i < 28; i++) {
      const response = await fetch(origin + '/run/' + i + '/?channel=reference');
      await response.text();
    }
    return withChrome(async browser => {
      const page = await openPage(browser);
      try {
        await page.navigate(origin + '/run/28/?channel=reference');
        await page.debug.evaluate(`${root}.querySelector('a[aria-controls="HistoryPanel"]').click()`);
        for (let i = 0; i < 100; i++) {
          if (await page.debug.evaluate(`${root}.querySelectorAll('#djdtHistoryRequests > tr').length === 28`)) break;
          await delay(25);
        }
        await delay(120);
        await page.debug.evaluate(`(() => {
          ${common}
          window.oldHistoryRow = target;
          target.querySelector('.djToggleSwitch').click();
          target.querySelector('.switchHistory').focus();
        })()`);
        const refresh = async (label) => {
          const old = new Set(page.requests.keys());
          await page.debug.evaluate(`${root}.querySelector('.refreshHistory').click()`);
          for (let i = 0; i < 100; i++) {
            if ([...page.requests.entries()].some(([id,row]) => !old.has(id) && row.url.includes('history_refresh') && row.finished)) break;
            await delay(25);
          }
          await delay(75);
          const state = await page.debug.evaluate(`(() => {
            ${common}
            return {rowCount: rows.length, oldNode: target === window.oldHistoryRow,
                expanded: target.querySelector('.djToggleSwitch').textContent === '-',
                focused: root.activeElement === target.querySelector('.switchHistory'),
                listed: rows.map(r => r.textContent.match(/\\/run\\/(\\d+)\\//)?.[1]),
                status: root.querySelector('#djdtStatus').textContent };
          })()`);
          return { label, state, requests: [...page.requests.entries()]
            .filter(([id,row]) => !old.has(id) && row.url.includes('history_refresh'))
            .map(([,row]) => row) };
        };
        const steady = await refresh('steady');
        for (const number of [29,30]) {
          const response = await fetch(origin + '/run/' + number + '/?channel=reference');
          await response.text();
        }
        const changed = await refresh('two-new');
        return { steady, changed };
      } finally {
        page.close();
      }
    });
  },
);
console.log(JSON.stringify(report, null, 2));
