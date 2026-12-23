'use strict';
const menu = document.querySelector('#menu');
function closeMenu() { menu.setAttribute('aria-expanded', 'false'); }
menu.addEventListener('click', () => {
  menu.setAttribute('aria-expanded', String(menu.getAttribute('aria-expanded') !== 'true'));
});
document.querySelector('#navLinks').addEventListener('click', closeMenu);
document.addEventListener('keydown', event => {
  if (event.key === 'Escape' && menu.getAttribute('aria-expanded') === 'true') {
    closeMenu();
    menu.focus();
  }
});
document.documentElement.classList.add('js');

for (const copy of document.querySelectorAll('.copy')) {
  let reset;
  copy.addEventListener('click', async () => {
    const code = copy.closest('.code').querySelector('code');
    const label = copy.querySelector('span');
    clearTimeout(reset);
    try {
      await navigator.clipboard.writeText(code.textContent);
      label.textContent = 'Copied';
    } catch {
      const range = document.createRange();
      range.selectNodeContents(code);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      label.textContent = 'Selected · copy manually';
    }
    reset = setTimeout(() => { label.textContent = 'Copy'; }, 3000);
  });
}

const zoom = document.querySelector('#zoom');
if (zoom) {
  const dialog = document.querySelector('dialog');
  const shots = [...document.querySelectorAll('.dots button')];
  let index = 0;
  function show(next) {
    index = (next + shots.length) % shots.length;
    const active = shots[index];
    for (const button of shots) button.setAttribute('aria-pressed', String(button === active));
    for (const img of document.querySelectorAll('#screenshot,#large')) {
      img.src = active.dataset.src;
      img.alt = active.dataset.alt;
    }
    zoom.href = active.dataset.src;
    for (const label of document.querySelectorAll('.shotName')) label.textContent = active.title;
    for (const count of document.querySelectorAll('.position')) count.textContent = (index + 1) + ' / ' + shots.length;
  }
  shots.forEach((button, i) => button.addEventListener('click', () => show(i)));
  for (const button of document.querySelectorAll('[data-step]')) {
    button.addEventListener('click', () => show(index + Number(button.dataset.step)));
  }
  zoom.addEventListener('click', event => {
    if (!dialog.showModal || event.ctrlKey || event.metaKey || event.shiftKey) return;
    event.preventDefault();
    dialog.showModal();
  });
  dialog.querySelector('.close').addEventListener('click', () => dialog.close());
  dialog.addEventListener('click', event => { if (event.target === dialog) dialog.close(); });
  dialog.addEventListener('keydown', event => {
    if (event.key === 'ArrowLeft') show(index - 1);
    if (event.key === 'ArrowRight') show(index + 1);
  });
}
