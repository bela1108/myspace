import { spawn } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';

const chrome = process.env.DS_CHROME ||
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';

export async function withFixtureProcess(python, args, env, f) {
  const child = spawn(python, args, { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = '';
  child.stderr.setEncoding('utf8').on('data', message => { log += message; });
  const lines = createInterface({ input: child.stdout });
  try {
    const raw = await Promise.race([
      new Promise((resolve, reject) => {
        lines.once('line', resolve);
        child.once('error', reject);
        child.once('exit', code => reject(new Error(`Fixture stopped (${code}): ${log}`)));
      }),
      delay(12000, 'timeout', { ref: false }).then(message => { throw new Error(message); }),
    ]);
    return await f(JSON.parse(raw));
  } finally {
    lines.close();
    child.kill();
    if (child.pid && child.exitCode === null && child.signalCode === null) {
      await new Promise(resolve => child.once('exit', resolve));
    }
  }
}

async function readPort(profile, child) {
  for (let count = 0; count < 100; count++) {
    if (child.exitCode !== null) throw new Error(`Chrome exited ${child.exitCode}`);
    try {
      const value = await readFile(join(profile, 'DevToolsActivePort'), 'utf8');
      return Number(value.split('\n')[0]);
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
    await delay(50);
  }
  throw new Error('Chrome DevTools port was not published');
}

export async function withChrome(f) {
  const profile = await mkdtemp(join(tmpdir(), 'myspace-browser-'));
  const child = spawn(chrome, [
    '--headless=new', '--remote-debugging-port=0',
    '--remote-debugging-address=127.0.0.1', `--user-data-dir=${profile}`,
    '--disable-background-networking', '--disable-extensions', '--no-first-run',
    '--disable-sync', '--no-default-browser-check', 'about:blank',
  ], { stdio: 'ignore' });
  try {
    const port = await readPort(profile, child);
    return await f(new URL(`http://127.0.0.1:${port}`));
  } finally {
    child.kill();
    if (child.exitCode === null && child.signalCode === null) {
      await new Promise(resolve => child.once('exit', resolve));
    }
    await rm(profile, { recursive: true, force: true, maxRetries: 4 });
  }
}

class DebugConnection {
  constructor(socket) {
    this.socket = socket;
    this.next = 1;
    this.pending = new Map();
    this.events = new Map();
    socket.addEventListener('message', ({ data }) => {
      const response = JSON.parse(data);
      if (response.method) {
        for (const process of this.events.get(response.method) || []) {
          process(response.params);
        }
        return;
      }
      const pending = this.pending.get(response.id);
      if (!pending) return;
      this.pending.delete(response.id);
      clearTimeout(pending.timeout);
      if (response.error) pending.reject(new Error(JSON.stringify(response.error)));
      else pending.resolve(response.result);
    });
  }

  on(method, callback) {
    if (!this.events.has(method)) this.events.set(method, []);
    this.events.get(method).push(callback);
  }

  send(method, params = {}) {
    const id = this.next++;
    return new Promise((resolve, reject) => {
      const timeout = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Chrome timed out: ${method}`));
      }, 12000);
      this.pending.set(id, { resolve, reject, timeout });
      this.socket.send(JSON.stringify({ id, method, params }));
    });
  }

  async evaluate(expression) {
    const response = await this.send('Runtime.evaluate', {
      expression, awaitPromise: true, returnByValue: true,
    });
    if (response.exceptionDetails) {
      throw new Error(JSON.stringify(response.exceptionDetails));
    }
    return response.result.value;
  }
}

export async function openPage(browser, { cached = false, width = 1280, height = 800, scale = 1 } = {}) {
  const created = await fetch(new URL('/json/new?about:blank', browser), { method: 'PUT' });
  if (!created.ok) throw new Error(`Chrome tab setup failed: ${created.status}`);
  const target = await created.json();
  const socket = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    socket.addEventListener('open', resolve, { once: true });
    socket.addEventListener('error', reject, { once: true });
  });
  const debug = new DebugConnection(socket);
  const requests = new Map();
  debug.on('Network.requestWillBeSent', event => {
    requests.set(event.requestId, {
      url: event.request.url, size: 0, type: event.type,
      started: event.timestamp, initiator: event.initiator.type,
    });
  });
  debug.on('Network.responseReceived', event => {
    const request = requests.get(event.requestId);
    if (request) Object.assign(request, {
      status: event.response.status,
      type: event.type,
      cached: event.response.fromDiskCache || false,
      encoding: Object.entries(event.response.headers).find(([key]) => key.toLowerCase() === 'content-encoding')?.[1],
    });
  });
  debug.on('Network.loadingFinished', event => {
    const request = requests.get(event.requestId);
    if (request) Object.assign(request, { size: event.encodedDataLength, finished: event.timestamp });
  });
  debug.on('Network.loadingFailed', event => {
    const request = requests.get(event.requestId);
    if (request) Object.assign(request, { error: event.errorText });
  });
  await Promise.all([debug.send('Page.enable'), debug.send('Network.enable')]);
  await debug.send('Network.setCacheDisabled', { cacheDisabled: !cached });
  await debug.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: scale, mobile: false });
  await debug.send('Page.addScriptToEvaluateOnNewDocument', {
    source: `
      window.__probeShifts = [];
      new PerformanceObserver(list => {
        for (const entry of list.getEntries()) {
          if (!entry.hadRecentInput) window.__probeShifts.push(entry.value);
        }
      }).observe({ type: 'layout-shift', buffered: true });
    `,
  });
  return {
    debug,
    requests,
    async navigate(url) {
      if (!['127.0.0.1', 'localhost'].includes(new URL(url).hostname)) {
        throw new Error('The probe expects a local fixture');
      }
      const navigated = await debug.send('Page.navigate', { url });
      if (navigated.errorText) throw new Error(navigated.errorText);
      for (let count = 0; count < 80; count++) {
        try {
          if (await debug.evaluate(`location.href === ${JSON.stringify(url)} && document.readyState === "complete"`)) {
            return;
          }
        } catch (error) {
          if (!String(error).includes('Cannot find context')) throw error;
        }
        await delay(25);
      }
      throw new Error(`Page did not finish loading: ${url}`);
    },
    close() {
      socket.close();
    },
  };
}
