import { encrypt, encode } from './crypto.js';
import { copyToClipboard } from './clipboard.js';

const form = document.querySelector('#textForm');
const textInput = document.querySelector('#pasteText');
const count = document.querySelector('#charCount');
const popup = document.querySelector('#errorPopup');
const burnControl = document.querySelector('#burn');
const burnHelpTrigger = document.querySelector('#burn-help-trigger');
const shareResult = document.querySelector('#shareResult');
const shareUrlInput = document.querySelector('#shareUrl');
let popupTimer;

burnControl.addEventListener('click', () => {
  const enabled = burnControl.getAttribute('aria-pressed') !== 'true';
  burnControl.setAttribute('aria-pressed', String(enabled));
  burnControl.setAttribute('aria-label', `Burn after first retrieval, ${enabled ? 'on' : 'off'}`);
});

burnHelpTrigger.addEventListener('click', () => {
  burnHelpTrigger.setAttribute('aria-expanded', String(burnHelpTrigger.getAttribute('aria-expanded') !== 'true'));
});
document.addEventListener('click', event => {
  if (!burnHelpTrigger.contains(event.target)) burnHelpTrigger.setAttribute('aria-expanded', 'false');
});
burnHelpTrigger.addEventListener('keydown', event => {
  if (event.key === 'Escape') {
    burnHelpTrigger.setAttribute('aria-expanded', 'false');
    burnHelpTrigger.blur();
  }
});

function showError(message) {
  popup.textContent = message;
  popup.classList.add('visible');
  clearTimeout(popupTimer);
  popupTimer = setTimeout(() => popup.classList.remove('visible'), 5000);
}

function expirySeconds(value) {
  const input = value.trim().toLowerCase();
  const pattern = /(\d+)\s*(days?|d|hours?|hrs?|h|minutes?|mins?|m)/g;
  const units = { d: 86400, day: 86400, days: 86400, h: 3600, hr: 3600, hrs: 3600, hour: 3600, hours: 3600, m: 60, min: 60, mins: 60, minute: 60, minutes: 60 };
  let total = 0, end = 0, match;
  while ((match = pattern.exec(input))) {
    if (input.slice(end, match.index).trim().replaceAll(',', '')) throw new Error('Enter an expiry like 10m, 90 minutes, or 2h 30m.');
    total += Number(match[1]) * units[match[2]];
    end = pattern.lastIndex;
  }
  if (!total || input.slice(end).trim().replaceAll(',', '') || total < 60 || total > 604800) throw new Error('Expiry must be between 1 minute and 7 days.');
  return total;
}

textInput.addEventListener('input', () => {
  count.textContent = `${textInput.value.length}/6000`;
  count.classList.toggle('limit-reached', textInput.value.length >= 6000);
});

form.addEventListener('submit', async event => {
  event.preventDefault();
  const button = form.querySelector('button[type="submit"]');
  const originalLabel = button.textContent;
  button.disabled = true;
  button.textContent = 'Sharing...';
  popup.classList.remove('visible');
  try {
    const text = textInput.value;
    if (new TextEncoder().encode(text).length > 524288) throw new Error('Paste is larger than the configured size limit.');
    const expiresIn = expirySeconds(document.querySelector('#expiryOption').value);
    const password = document.querySelector('#password').value;
    const customId = document.querySelector('#customId').value.trim();
    if (password && password.length < 12) throw new Error('Password must be at least 12 characters.');
    const keyMode = password ? 'password' : customId ? 'name' : 'fragment';
    const encrypted = await encrypt(text, password, keyMode === 'name' ? customId : '');
    const response = await fetch('/api/pastes', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ciphertext: encode(encrypted.ciphertext), iv: encode(encrypted.iv), salt: encrypted.salt ? encode(encrypted.salt) : null, password_protected: Boolean(password), key_mode: keyMode, expires_in: expiresIn, burn_after_reading: burnControl.getAttribute('aria-pressed') === 'true', custom_id: customId })
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || 'Could not reach the server. Please try again.');
    const shareUrl = new URL(`/${result.id}`, window.location.origin);
    if (encrypted.urlKey) shareUrl.hash = encode(encrypted.urlKey);
    shareUrlInput.value = shareUrl.href;
    form.reset();
    burnControl.setAttribute('aria-pressed', 'false');
    burnControl.setAttribute('aria-label', 'Burn after first retrieval, off');
    burnHelpTrigger.setAttribute('aria-expanded', 'false');
    count.textContent = '0/6000';
    count.classList.remove('limit-reached');
    form.hidden = true;
    shareResult.hidden = false;
    popup.classList.remove('visible');
  } catch (error) {
    showError(error.message || 'Could not reach the server. Please try again.');
    button.disabled = false;
    button.textContent = originalLabel;
  }
});

document.querySelector('#copy-share-link').addEventListener('click', async event => {
  const button = event.currentTarget;
  try {
    await copyToClipboard(shareUrlInput.value);
    button.textContent = 'Copied!';
    setTimeout(() => { button.textContent = 'Copy Link'; }, 1200);
  } catch (error) { showError(error.message); }
});

document.querySelector('#new-paste').addEventListener('click', () => {
  shareResult.hidden = true;
  form.hidden = false;
  burnControl.setAttribute('aria-pressed', 'false');
  burnControl.setAttribute('aria-label', 'Burn after first retrieval, off');
  burnHelpTrigger.setAttribute('aria-expanded', 'false');
  const button = form.querySelector('button[type="submit"]');
  button.disabled = false;
  button.textContent = 'Share Text';
  textInput.focus();
});
