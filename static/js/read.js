import { decrypt, decode } from './crypto.js';
import { copyToClipboard } from './clipboard.js';

const id = document.body.dataset.pasteId;
const notice = document.querySelector('#status');
const form = document.querySelector('#unlock-form');
const output = document.querySelector('#paste-content');
const actions = document.querySelector('#paste-actions');
const countdown = document.querySelector('#countdown-timer');
let envelope;
let urlKey;
let keyMode;

function showNotice(message) {
  notice.textContent = message;
  notice.classList.add('visible');
}

function showCountdown(expiresAt) {
  countdown.hidden = false;
  const timer = document.querySelector('#timer');
  const update = () => {
    let remaining = Math.max(0, Math.floor(expiresAt - Date.now() / 1000));
    const days = Math.floor(remaining / 86400); remaining %= 86400;
    const hours = Math.floor(remaining / 3600); remaining %= 3600;
    const minutes = Math.floor(remaining / 60); const seconds = remaining % 60;
    timer.textContent = `${days ? `${days}d ` : ''}${hours ? `${hours}h ` : ''}${String(minutes).padStart(2, '0')}m ${String(seconds).padStart(2, '0')}s`;
    if (expiresAt <= Date.now() / 1000) showNotice('This paste has expired.');
  };
  update();
  setInterval(update, 1000);
}

function showPlaintext(text) {
  output.textContent = text;
  output.hidden = false;
  form.hidden = true;
  actions.hidden = false;
  form.reset();
  notice.classList.remove('visible');
  showCountdown(envelope.expires_at);
}

async function attempt(password = '', linkName = '') {
  try { showPlaintext(await decrypt(envelope, urlKey, password, linkName)); }
  catch (error) {
    const message = error.name !== 'OperationError'
      ? 'The paste data is malformed or cannot be decoded.'
      : envelope.password_protected
        ? 'Incorrect password or damaged paste.'
        : urlKey
          ? 'Wrong URL key or damaged paste.'
          : 'This custom link name does not match the encrypted paste.';
    showNotice(message);
  }
}

async function retrieve(password = '') {
  try {
    const response = await fetch(`/api/pastes/${encodeURIComponent(id)}`, { cache: 'no-store' });
    if (response.status === 404) { window.location.replace('/not-found'); return; }
    if (!response.ok) throw new Error('Could not retrieve paste. Please try again.');
    envelope = await response.json();
    if (envelope.key_mode !== keyMode) throw new Error('Paste metadata did not match.');
    await attempt(password, keyMode === 'name' ? id : '');
  } catch (error) { showNotice(error.message || 'Could not retrieve paste.'); }
}

async function start() {
  try {
    const response = await fetch(`/api/pastes/${encodeURIComponent(id)}/info`, { cache: 'no-store' });
    if (response.status === 404) { window.location.replace('/not-found'); return; }
    if (!response.ok) throw new Error('Could not retrieve paste. Please try again.');
    const info = await response.json();
    keyMode = info.key_mode;
    if (keyMode === 'password') { form.hidden = false; return; }
    if (keyMode === 'fragment') {
      const fragment = window.location.hash.slice(1);
      if (!fragment) { showNotice('This URL is missing its decryption key. Ask the sender for the complete share link.'); return; }
      try { urlKey = decode(fragment); if (urlKey.length !== 32) throw new Error(); }
      catch { showNotice('The URL key is malformed.'); return; }
    } else if (keyMode !== 'name') {
      throw new Error('Unknown encryption mode.');
    }
    await retrieve();
  } catch (error) { showNotice(error.message || 'Could not retrieve paste.'); }
}

function flash(button) {
  button.classList.add('green-bg', 'no-hover');
  setTimeout(() => button.classList.remove('green-bg', 'no-hover'), 500);
}

form.addEventListener('submit', event => { event.preventDefault(); void retrieve(document.querySelector('#password').value); });
document.querySelector('#copy-text').addEventListener('click', async event => {
  const button = event.currentTarget;
  try { await copyToClipboard(output.textContent); flash(button); }
  catch { showNotice('Could not copy text. Select it and copy manually.'); }
});
document.querySelector('#copy-link').addEventListener('click', async event => {
  const button = event.currentTarget;
  try { await copyToClipboard(window.location.href); flash(button); }
  catch { showNotice('Could not copy link. Select the complete address manually.'); }
});
void start();
