// The two origins that the page under test uses, on two ports of the loopback
// address: the page's, which serves the page and the package, with the
// `Content-Security-Policy` header that a variant asks for; and the KAS's, a
// stand-in that answers over HTTP, with the CORS headers of a KAS that allows
// the page, or without them, as the platform does by default. Both keep out
// what the page does not need: only the files of the two folders are served.
import { randomBytes } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';

const types = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.wasm': 'application/wasm',
};
const typeOf = (name) => types[name.slice(name.lastIndexOf('.'))] ?? 'application/octet-stream';

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${server.address().port}`));
  });
}

async function readBody(request) {
  const chunks = [];
  for await (const chunk of request) chunks.push(chunk);
  return Buffer.concat(chunks);
}

/**
 * Starts the servers. `kas` is a stand-in KAS (`makeKas` of
 * crates/ztdf-wasm/tests/standin-kas.js), `pageDir` the folder of the page and
 * `packageDir` the one of the package. `policyFor({ variant, kind, nonce })`
 * gives the policy that the response of the page (`kind` is `document`) or of
 * its worker (`worker`) has for a variant, or `undefined` for none.
 *
 * It gives the two origins, `setCors(headers)`, which sets the CORS headers
 * that the KAS answers with (an object, or `null` for a KAS that has none, as
 * the platform has by default), `setRedirects(value)`, which has the KAS answer
 * every request with a redirect to another path of its own, where it answers as
 * a KAS does, and `takeKasLog()`, which gives the requests that the KAS had since
 * the last call: `{ method, route, origin }`.
 */
export async function startServers({ kas, pageDir, packageDir, policyFor }) {
  const files = {
    page: { dir: pageDir, names: new Set(readdirSync(pageDir)) },
    package: { dir: packageDir, names: new Set(readdirSync(packageDir)) },
  };
  let cors = null;
  let redirects = false;
  let kasLog = [];

  const page = createServer((request, response) => {
    const url = new URL(request.url, 'http://127.0.0.1');
    const [, area, name] = url.pathname.split('/');
    const folder = Object.hasOwn(files, area) ? files[area] : undefined;
    if (request.method !== 'GET' || folder === undefined || !folder.names.has(name ?? '')) {
      response.writeHead(404).end();
      return;
    }
    const headers = { 'Content-Type': typeOf(name), 'Cache-Control': 'no-store' };
    const variant = url.searchParams.get('v');
    const nonce = randomBytes(16).toString('base64');
    const kind = area === 'page' && name === 'index.html' ? 'document' : area === 'page' && name === 'worker.js' ? 'worker' : null;
    const policy = kind === null ? undefined : policyFor({ variant, kind, nonce });
    if (policy !== undefined) headers['Content-Security-Policy'] = policy;
    let body = readFileSync(join(folder.dir, name));
    if (kind === 'document') {
      // The script tag has a nonce only when the policy of the variant names it.
      const uses = policy !== undefined && policy.includes(`'nonce-${nonce}'`);
      body = body.toString('utf8').replace(' nonce="__NONCE__"', uses ? ` nonce="${nonce}"` : '');
    }
    response.writeHead(200, headers).end(body);
  });

  const kasServer = createServer(async (request, response) => {
    const url = new URL(request.url, 'http://127.0.0.1');
    const moved = url.pathname.startsWith('/elsewhere/');
    const route = `${moved ? 'elsewhere/' : ''}${url.pathname.split('/').pop()}`;
    const origin = request.headers.origin;
    kasLog.push({ method: request.method, route, origin });

    // The platform's default is to answer a preflight with a success and no
    // CORS header at all.
    const headers = { Vary: 'Origin', ...cors };
    if (cors !== null) {
      // Without a cache of the preflight, every call is seen.
      headers['Access-Control-Max-Age'] = '0';
    }
    if (request.method === 'OPTIONS') {
      response.writeHead(cors === null ? 200 : 204, headers).end();
      return;
    }
    if (redirects && !moved) {
      // 307 keeps the method and the body: a page that follows it goes on as if
      // the KAS were there.
      response.writeHead(307, { ...headers, Location: `/elsewhere${url.pathname}` }).end();
      return;
    }
    const answer = await kas.fetch(url.href, {
      method: request.method,
      headers: request.headers,
      body: await readBody(request),
    });
    response
      .writeHead(answer.status, { ...headers, 'Content-Type': answer.headers.get('Content-Type') ?? 'text/plain' })
      .end(Buffer.from(await answer.arrayBuffer()));
  });

  const pageOrigin = await listen(page);
  const kasOrigin = await listen(kasServer);
  return {
    pageOrigin,
    kasOrigin,
    setCors(headers) {
      cors = headers;
    },
    setRedirects(value) {
      redirects = value;
    },
    takeKasLog() {
      const log = kasLog;
      kasLog = [];
      return log;
    },
    async close() {
      for (const server of [page, kasServer]) {
        server.closeAllConnections();
        await new Promise((resolve) => server.close(resolve));
      }
    },
  };
}
