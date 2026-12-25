#!/usr/bin/env node
import { decrypt, decode } from './static/js/crypto.js';

function readPassword() {
  const input = process.stdin;
  if (!input.isTTY || typeof input.setRawMode !== 'function') {
    throw new Error('Password-protected pastes need an interactive terminal so the password can be hidden.');
  }
  process.stderr.write('Password: ');
  input.setRawMode(true);
  input.resume();
  return new Promise((resolve, reject) => {
    let password = '';
    let decoder = new TextDecoder();
    const finish = (error) => {
      input.off('data', onData);
      input.setRawMode(false);
      input.pause();
      process.stderr.write('\n');
      if (error) reject(error); else resolve(password);
    };
    const onData = chunk => {
      const text = decoder.decode(chunk, { stream: true });
      for (const char of text) {
        if (char === '\u0003') return finish(new Error('Cancelled.'));
        if (char === '\r' || char === '\n') return finish();
        if (char === '\u007f' || char === '\b') password = Array.from(password).slice(0, -1).join('');
        else if (char >= ' ') password += char;
      }
    };
    input.on('data', onData);
  });
}

async function main() {
  const rawUrl = process.argv[2];
  if (!rawUrl) throw new Error('Usage: node binchan-cli.mjs <complete-paste-url>');
  let link;
  try { link = new URL(rawUrl); } catch { throw new Error('Paste URL is invalid.'); }
  if (!['http:', 'https:'].includes(link.protocol)) throw new Error('Paste URL must use HTTP or HTTPS.');
  const id = decodeURIComponent(link.pathname.split('/').filter(Boolean).at(-1) || '');
  if (!id) throw new Error('Paste URL has no paste identifier.');
  const base = link.origin;
  const infoResponse = await fetch(`${base}/api/pastes/${encodeURIComponent(id)}/info`, { cache: 'no-store' });
  if (!infoResponse.ok) throw new Error(infoResponse.status === 404 ? 'Paste not found, expired, or already opened.' : `Paste info request failed (${infoResponse.status}).`);
  const info = await infoResponse.json();

  let urlKey = null;
  let password = '';
  if (info.key_mode === 'fragment') {
    if (!link.hash) throw new Error('This paste URL is missing its fragment key. Use the complete share URL.');
    try { urlKey = decode(link.hash.slice(1)); } catch { throw new Error('Paste URL fragment key is malformed.'); }
    if (urlKey.length !== 32) throw new Error('Paste URL fragment key is malformed.');
  } else if (info.key_mode === 'password') {
    password = await readPassword();
    if (!password) throw new Error('Password cannot be empty.');
    if (password.length > 1024) throw new Error('Password is longer than the 1024 character limit.');
  } else if (info.key_mode !== 'name') {
    throw new Error('Paste has an unknown encryption mode.');
  }

  const pasteResponse = await fetch(`${base}/api/pastes/${encodeURIComponent(id)}`, { cache: 'no-store' });
  if (!pasteResponse.ok) throw new Error(pasteResponse.status === 404 ? 'Paste not found, expired, or already opened.' : `Paste request failed (${pasteResponse.status}).`);
  const envelope = await pasteResponse.json();
  if (envelope.key_mode !== info.key_mode) throw new Error('Paste metadata changed during retrieval.');
  const plaintext = await decrypt(envelope, urlKey, password, info.key_mode === 'name' ? id : '');
  process.stdout.write(plaintext);
}

main().catch(error => {
  process.stderr.write(`bin-chan: ${error.message}\n`);
  process.exitCode = 1;
});
