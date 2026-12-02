import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { JSDOM } from 'jsdom';

test('the sign-in demo handles HTTP challenge failures before requesting authentication', async (t) => {
  const html = await readFile(new URL('../examples/sign-in.html', import.meta.url), 'utf8');
  const { window: page } = new JSDOM(html, { url: 'http://127.0.0.1:17447/' });
  const globals = { window: page, document: page.document };
  for (const [key, value] of Object.entries(globals)) {
    const previous = Object.getOwnPropertyDescriptor(globalThis, key);
    Object.defineProperty(globalThis, key, { configurable: true, value });
    t.after(() => {
      if (previous) Object.defineProperty(globalThis, key, previous);
      else Reflect.deleteProperty(globalThis, key);
    });
  }
  t.after(() => page.close());

  const button = page.document.querySelector<HTMLButtonElement>('#connect')!;
  const status = page.document.querySelector<HTMLElement>('#status')!;
  const requests: string[] = [];
  page.postMessage = (request) => {
    requests.push(request.method);
    const answer = request.method === 'provider.info'
      ? { result: { version: 1, methods: ['authenticate'] } }
      : { code: 'protocol.invalid_params', error: 'Invalid or expired service challenge.' };
    const event = new page.MessageEvent('message', {
      data: { type: 'overnet:response', id: request.id, ...answer },
      origin: page.location.origin,
      source: page as unknown as Window,
    });
    queueMicrotask(() => page.dispatchEvent(event));
  };
  let code = 429;
  const received = t.mock.method(globalThis, 'fetch', async () =>
    new Response('{"error":"Synthetic service failure"}', { status: code }));
  await import('../examples/site.ts');
  for (const [http, message] of [
    [429, 'The sign-in service is busy. Try again in a moment.'],
    [503, 'Could not get a sign-in challenge (HTTP 503).'],
  ] as const) {
    code = http;
    button.click();
    await new Promise(setImmediate);
    assert.equal(status.textContent, message);
    assert.equal(status.dataset.state, 'failed');
    assert.equal(button.disabled, false);
  }
  assert.deepEqual(requests, ['provider.info', 'provider.info']);
  assert.deepEqual(received.mock.calls.map(({ arguments: args }) => args), [['/challenge'], ['/challenge']]);
});
