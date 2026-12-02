import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { cp, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

test('the loopback demo reports a missing bundle and serves it once built', { timeout: 10_000 }, async (t) => {
  const root = fileURLToPath(new URL('../', import.meta.url));
  // Keep the fixture under the checkout so imports resolve the installed dependencies.
  const fixture = await mkdtemp(join(root, '.demo-test-'));
  t.after(() => rm(fixture, { recursive: true, force: true }));
  await cp(join(root, 'examples'), join(fixture, 'examples'), { recursive: true });
  await cp(join(root, 'src'), join(fixture, 'src'), { recursive: true });

  const server = spawn(process.execPath, ['examples/server.ts'], { cwd: fixture, stdio: ['ignore', 'pipe', 'inherit'] });
  const stopped = once(server, 'close');
  const lines = createInterface({ input: server.stdout });
  try {
    const [banner] = await once(lines, 'line', { signal: AbortSignal.timeout(5_000) });
    const origin = /^Open (http:\/\/127[.]0[.]0[.]1:[0-9]+)\//.exec(banner)?.[1];
    assert.ok(origin, `missing demo startup URL: ${banner}`);

    const missing = await fetch(`${origin}/client.js`, { signal: AbortSignal.timeout(2_000) });
    assert.equal(missing.status, 503);
    assert.match(missing.headers.get('content-type') ?? '', /^application\/json/);
    assert.match(await missing.text(), /npm run build:firefox/);

    const bundle = 'console.log("demo fixture");\n';
    await mkdir(join(fixture, 'dist'));
    await writeFile(join(fixture, 'dist/example.js'), bundle);
    const built = await fetch(`${origin}/client.js`, { signal: AbortSignal.timeout(2_000) });
    assert.equal(built.status, 200);
    assert.match(built.headers.get('content-type') ?? '', /^text\/javascript/);
    assert.equal(await built.text(), bundle);
  } finally {
    lines.close();
    server.kill();
    await stopped;
  }
});
