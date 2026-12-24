document.addEventListener('DOMContentLoaded', () => {
  const addCopyAction = (link) => {
    if (link.dataset.copyReady || !/^\/[A-Za-z0-9_-]{3,40}$/.test(link.pathname)) return;
    link.dataset.copyReady = 'true';
    const copy = document.createElement('button');
    copy.type = 'button';
    copy.className = 'copy-share-link';
    copy.textContent = 'Copy link';
    copy.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(link.href);
        copy.textContent = 'Copied';
        window.setTimeout(() => { copy.textContent = 'Copy link'; }, 1600);
      } catch (_) {
        window.prompt('Copy this share link:', link.href);
      }
    });
    link.insertAdjacentElement('afterend', copy);
  };
  const scanShareLinks = () => document.querySelectorAll('a[href]').forEach(addCopyAction);
  if (document.querySelector('form textarea[name="text"]')) {
    scanShareLinks();
    new MutationObserver(scanShareLinks).observe(document.body, { childList: true, subtree: true });
  }

  document.querySelectorAll('input[readonly], input.share-url').forEach((field) => {
    const copy = document.createElement('button');
    copy.type = 'button';
    copy.className = 'copy-share-link';
    copy.textContent = 'Copy link';
    copy.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(field.value);
        copy.textContent = 'Copied';
        window.setTimeout(() => { copy.textContent = 'Copy link'; }, 1600);
      } catch (_) {
        field.focus();
        field.select();
        copy.textContent = 'Select and copy';
      }
    });
    field.insertAdjacentElement('afterend', copy);
  });

  const textBox = document.querySelector('textarea[name="text"]');
  if (!textBox) return;

  textBox.maxLength = 6000;
  const count = document.createElement('small');
  count.className = 'character-count';
  count.setAttribute('aria-live', 'polite');
  count.style.display = 'block';
  count.style.textAlign = 'right';
  count.style.marginTop = '.35rem';
  textBox.insertAdjacentElement('afterend', count);

  const updateCount = () => {
    const remaining = 6000 - textBox.value.length;
    count.textContent = `${remaining} characters remaining`;
    count.classList.toggle('error', remaining === 0);
  };
  textBox.addEventListener('input', updateCount);
  updateCount();
});
