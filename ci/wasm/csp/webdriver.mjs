// A client of the W3C WebDriver protocol, as much of it as the test of the
// content security policy needs: it starts the driver of a browser
// (chromedriver or geckodriver), opens a session with the browser headless,
// goes to an address, runs a script in the page, and quits. It depends on
// nothing but Node.js: the browsers are the ones that the machine has.
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';

const kinds = {
  chrome: {
    driverArgs: (port) => [`--port=${port}`],
    // The sandbox of Chrome needs what a container or a runner does not give.
    capabilities: {
      browserName: 'chrome',
      'goog:chromeOptions': {
        args: ['--headless', '--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu'],
      },
    },
  },
  firefox: {
    driverArgs: (port) => ['--port', String(port), '--host', '127.0.0.1'],
    capabilities: {
      browserName: 'firefox',
      'moz:firefoxOptions': { args: ['-headless'] },
    },
  },
};

function freePort() {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

/**
 * Starts the driver at `driverPath` for the browser `name` (`chrome` or
 * `firefox`), and opens a session. Gives `version`, `navigate(url)`,
 * `waitFor(script)`, which runs a script until it returns something other than
 * `null`, and `close()`, which quits the browser and stops the driver.
 */
export async function openBrowser(name, driverPath) {
  const kind = kinds[name];
  if (kind === undefined) throw new Error(`No browser is called ${name}.`);

  const port = await freePort();
  const driver = spawn(driverPath, kind.driverArgs(port), { stdio: ['ignore', 'pipe', 'pipe'] });
  let output = '';
  driver.stdout.on('data', (chunk) => (output += chunk));
  driver.stderr.on('data', (chunk) => (output += chunk));
  let stopped = false;
  const exited = new Promise((resolve) =>
    driver.once('exit', () => {
      stopped = true;
      resolve();
    }),
  );
  driver.once('error', (error) => {
    output += String(error);
    stopped = true;
  });

  const base = `http://127.0.0.1:${port}`;
  async function call(method, path, body) {
    const response = await fetch(base + path, {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const { value } = await response.json();
    if (!response.ok) throw new Error(`${name}: ${method} ${path}: ${value.error}: ${value.message}`);
    return value;
  }

  async function stop() {
    if (!stopped) driver.kill();
    await exited;
  }

  let session;
  try {
    for (let tries = 0; ; tries += 1) {
      if (stopped) throw new Error(`${name}: the driver stopped before it was ready:\n${output}`);
      if (tries >= 150) throw new Error(`${name}: the driver was not ready in 15 s:\n${output}`);
      try {
        if ((await fetch(`${base}/status`)).ok) break;
      } catch {
        // Not listening yet.
      }
      await sleep(100);
    }
    const created = await call('POST', '/session', { capabilities: { alwaysMatch: kind.capabilities } });
    session = `/session/${created.sessionId}`;
    return {
      version: `${created.capabilities.browserName} ${created.capabilities.browserVersion}`,
      navigate: (url) => call('POST', `${session}/url`, { url }),
      async waitFor(script, milliseconds = 20_000) {
        const deadline = Date.now() + milliseconds;
        for (;;) {
          const value = await call('POST', `${session}/execute/sync`, { script, args: [] });
          if (value !== null) return value;
          if (Date.now() > deadline) throw new Error(`${name}: the page gave nothing in ${milliseconds} ms`);
          await sleep(50);
        }
      },
      async close() {
        try {
          await call('DELETE', session);
        } finally {
          await stop();
        }
      },
    };
  } catch (error) {
    await stop();
    throw error;
  }
}
