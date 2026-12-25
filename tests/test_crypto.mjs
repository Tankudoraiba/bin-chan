import test from 'node:test';
import assert from 'node:assert/strict';
const { encrypt, decrypt } = await import('../static/js/crypto.js');

test('AES-GCM encrypts and decrypts without a password, including empty text', async () => {
  for (const text of ['', 'local browser plaintext ✓']) {
    const sealed = await encrypt(text, '');
    const envelope = { ciphertext: toB64(sealed.ciphertext), iv: toB64(sealed.iv), salt: null, password_protected: false };
    assert.equal(await decrypt(envelope, sealed.urlKey), text);
    assert.equal(sealed.urlKey.length, 32);
    assert.equal(sealed.iv.length, 12);
  }
});

test('Argon2id plus HKDF password encryption round trips and rejects incorrect password', async () => {
  const sealed = await encrypt('password protected', 'correct horse battery staple');
  assert.equal(sealed.urlKey, null, 'password mode has no fragment key, allowing a short path');
  const envelope = { ciphertext: toB64(sealed.ciphertext), iv: toB64(sealed.iv), salt: toB64(sealed.salt), password_protected: true };
  assert.equal(await decrypt(envelope, null, 'correct horse battery staple'), 'password protected');
  await assert.rejects(() => decrypt(envelope, null, 'incorrect password'));
});

test('custom link name enables short passwordless links and is intentionally public key material', async () => {
  const name = 'proxmox-restart';
  const sealed = await encrypt('systemctl restart demo', '', name);
  assert.equal(sealed.urlKey, null);
  const envelope = { ciphertext: toB64(sealed.ciphertext), iv: toB64(sealed.iv), salt: null, password_protected: false };
  assert.equal(await decrypt(envelope, null, '', name), 'systemctl restart demo');
  await assert.rejects(() => decrypt(envelope, null, '', 'wrong-name'));
});

test('modified ciphertext and IV fail authentication', async () => {
  const sealed = await encrypt('tamper test', '');
  const base = { ciphertext: toB64(sealed.ciphertext), iv: toB64(sealed.iv), salt: null, password_protected: false };
  const bytes = sealed.ciphertext.slice(); bytes[0] ^= 1;
  await assert.rejects(() => decrypt({ ...base, ciphertext: toB64(bytes) }, sealed.urlKey));
  const iv = sealed.iv.slice(); iv[0] ^= 1;
  await assert.rejects(() => decrypt({ ...base, iv: toB64(iv) }, sealed.urlKey));
});

function toB64(bytes) { return Buffer.from(bytes).toString('base64url'); }
