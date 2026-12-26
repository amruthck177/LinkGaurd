import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { once } from 'node:events';

async function start(nodeEnv) {
  const portServer = createServer();
  portServer.listen(0, '127.0.0.1');
  await once(portServer, 'listening');
  const port = portServer.address().port;
  await new Promise(resolve => portServer.close(resolve));
  const origin = 'http://127.0.0.1:' + port;
  const child = spawn(process.execPath, ['server/index.js'], {
    env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', NODE_ENV: nodeEnv,
      VIRUSTOTAL_API_KEY: '', GOOGLE_SAFE_BROWSING_KEY: '', URLSCAN_API_KEY: '' },
    stdio: 'ignore',
  });
  const stop = async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit');
      child.kill();
      await exited;
    }
  };
  for (let i = 0; i < 60; i++) {
    try { if ((await fetch(origin + '/api/health')).ok) return { origin, stop }; } catch {}
    if (child.exitCode !== null) break;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  await stop();
  throw Error('Isolated local server did not start');
}

function setKeys(origin, body, headers = {}) {
  return fetch(origin + '/api/keys', { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body) });
}

test('local API rejects cross-origin key changes and returns only a fixed mask', async t => {
  const app = await start('development');
  t.after(app.stop);
  const dummy = 'synthetic-test-credential';
  const blocked = await setKeys(app.origin, { virusTotal: dummy }, { Origin: 'https://untrusted.example' });
  assert.equal(blocked.status, 403);
  assert.equal(blocked.headers.has('access-control-allow-origin'), false);
  const good = await setKeys(app.origin, { virusTotal: dummy }, { Origin: app.origin });
  assert.equal(good.status, 200);
  const result = await good.json();
  assert.equal(result.virusTotal.configured, true);
  assert.equal(result.virusTotal.masked, '••••••••');
  assert.equal(JSON.stringify(result).includes(dummy), false);
  assert.equal((await setKeys(app.origin, { virusTotal: 42 })).status, 400);
  const state = await (await fetch(app.origin + '/api/keys')).json();
  assert.equal(state.virusTotal.configured, true);
});

test('production mode refuses runtime API key mutation', async t => {
  const app = await start('production');
  t.after(app.stop);
  assert.equal((await setKeys(app.origin, { virusTotal: 'synthetic-test-credential' })).status, 403);
});
