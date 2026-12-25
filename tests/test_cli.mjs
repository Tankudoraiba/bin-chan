import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { encrypt, encode } from '../static/js/crypto.js';

const execFileAsync = promisify(execFile);
const cli = fileURLToPath(new URL('../binchan-cli.mjs', import.meta.url));

async function servePaste(t, keyMode, envelope) {
  const requests = [];
  const server = createServer((request, response) => {
    requests.push(request.url);
    response.setHeader('Content-Type', 'application/json');
    if (request.url.endsWith('/info')) response.end(JSON.stringify({ key_mode: keyMode, expires_at: 9999999999 }));
    else response.end(JSON.stringify({ ...envelope, key_mode: keyMode }));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  return { origin: `http://127.0.0.1:${server.address().port}`, requests };
}

const envelopeFrom = value => ({ ciphertext: encode(value.ciphertext), iv: encode(value.iv), salt: value.salt ? encode(value.salt) : null, password_protected: Boolean(value.salt) });

test('terminal client decrypts custom-name links locally', async t => {
  const id = 'console-command';
  const sealed = await encrypt('echo from paste', '', id);
  const service = await servePaste(t, 'name', envelopeFrom(sealed));
  const result = await execFileAsync(process.execPath, [cli, `${service.origin}/${id}`]);
  assert.equal(result.stdout, 'echo from paste');
  assert.deepEqual(service.requests, [`/api/pastes/${id}/info`, `/api/pastes/${id}`]);
});

test('terminal client decrypts random-key links without sending the fragment', async t => {
  const id = 'a'.repeat(32);
  const sealed = await encrypt('random key paste', '');
  const service = await servePaste(t, 'fragment', envelopeFrom(sealed));
  const result = await execFileAsync(process.execPath, [cli, `${service.origin}/${id}#${encode(sealed.urlKey)}`]);
  assert.equal(result.stdout, 'random key paste');
  assert.deepEqual(service.requests, [`/api/pastes/${id}/info`, `/api/pastes/${id}`]);
});

test('terminal client refuses a missing fragment before retrieving ciphertext', async t => {
  const id = 'b'.repeat(32);
  const service = await servePaste(t, 'fragment', {});
  await assert.rejects(() => execFileAsync(process.execPath, [cli, `${service.origin}/${id}`]), error => {
    assert.match(error.stderr, /missing its fragment key/);
    return true;
  });
  assert.deepEqual(service.requests, [`/api/pastes/${id}/info`]);
});

test('terminal client asks for a password before retrieving a protected paste', async t => {
  const id = 'password-paste';
  const service = await servePaste(t, 'password', {});
  await assert.rejects(() => execFileAsync(process.execPath, [cli, `${service.origin}/${id}`]), error => {
    assert.match(error.stderr, /interactive terminal/);
    return true;
  });
  assert.deepEqual(service.requests, [`/api/pastes/${id}/info`]);
});
