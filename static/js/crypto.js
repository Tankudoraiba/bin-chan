import loadArgon2 from './vendor/argon2id.mjs';

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const b64 = bytes => {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
};
const unb64 = value => {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('Malformed encrypted data.');
  const raw = atob(value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4));
  return Uint8Array.from(raw, c => c.charCodeAt(0));
};

export const encode = b64;
export const decode = unb64;

export async function makeKey(urlKey, password, salt, linkName = '') {
  if (!password && linkName) {
    const material = await crypto.subtle.importKey('raw', encoder.encode(linkName), 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: encoder.encode('bin-chan public link mode v1'), info: encoder.encode('bin-chan named paste key') }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  if (!password) return crypto.subtle.importKey('raw', urlKey, 'AES-GCM', false, ['encrypt', 'decrypt']);
  const argon2 = await loadArgon2();
  const passwordBytes = encoder.encode(password);
  const passwordKey = await argon2({ password: passwordBytes, salt, parallelism: 1, passes: 3, memorySize: 65536, tagLength: 32 });
  passwordBytes.fill(0);
  const material = urlKey ? new Uint8Array(urlKey.length + passwordKey.length) : passwordKey.slice();
  if (urlKey) { material.set(urlKey); material.set(passwordKey, urlKey.length); }
  const hkdfKey = await crypto.subtle.importKey('raw', material, 'HKDF', false, ['deriveKey']);
  material.fill(0); passwordKey.fill(0);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: encoder.encode('bin-chan paste key v1') }, hkdfKey, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

export async function encrypt(text, password, linkName = '') {
  const urlKey = password || linkName ? null : crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const salt = password ? crypto.getRandomValues(new Uint8Array(16)) : null;
  const key = await makeKey(urlKey, password, salt, linkName);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, tagLength: 128 }, key, encoder.encode(text)));
  return { urlKey, iv, salt, ciphertext };
}

export async function decrypt(envelope, urlKey, password = '', linkName = '') {
  if (!envelope.password_protected && ((!urlKey || urlKey.length !== 32) && !linkName)) throw new Error('The URL encryption key is missing or malformed.');
  const iv = unb64(envelope.iv), ciphertext = unb64(envelope.ciphertext);
  const salt = envelope.salt ? unb64(envelope.salt) : null;
  if (iv.length !== 12 || ciphertext.length < 16 || (envelope.password_protected && (!salt || salt.length !== 16))) throw new Error('The encrypted paste is malformed.');
  if (envelope.password_protected && !password) throw new Error('Password required.');
  const key = await makeKey(urlKey, password, salt, linkName);
  const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, tagLength: 128 }, key, ciphertext);
  return decoder.decode(plaintext);
}
