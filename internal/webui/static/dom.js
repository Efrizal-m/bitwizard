// Helpers for building the page. Strings always become text nodes, never markup, so
// nothing stored in the vault can turn into HTML.

const properties = new Set(['value', 'checked', 'disabled', 'open', 'hidden']);

/** Creates an element: h('p', { class: 'x', onclick: fn }, 'text', otherElement). */
export function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) continue;
    if (key === 'class') el.className = value;
    else if (key.startsWith('on')) el.addEventListener(key.slice(2), value);
    else if (properties.has(key)) el[key] = value;
    else el.setAttribute(key, value === true ? '' : value);
  }
  el.append(...children.flat(Infinity).filter((c) => c !== undefined && c !== null && c !== false));
  return el;
}

let serial = 0;

/** A labelled input. Returns the wrapper and the input itself. */
export function field(label, props = {}, { hint, tag = 'input' } = {}) {
  const id = `f${++serial}`;
  const hintID = hint ? `${id}h` : undefined;
  const input = h(tag, { id, 'aria-describedby': hintID, autocomplete: 'off', ...props });
  const row = h('div', { class: 'field' },
    h('label', { for: id }, label),
    h('div', { class: 'control' }, input, hint && h('p', { class: 'hint', id: hintID }, hint)));
  return { row, input };
}

const dateTime = new Intl.DateTimeFormat('id-ID', { dateStyle: 'medium', timeStyle: 'short' });
const dateOnly = new Intl.DateTimeFormat('id-ID', { dateStyle: 'long' });
const dayOnly = new Intl.DateTimeFormat('id-ID', { day: 'numeric', month: 'short' });
const clockOnly = new Intl.DateTimeFormat('id-ID', { hour: '2-digit', minute: '2-digit' });
const recent = new Intl.DateTimeFormat('id-ID', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });

export const formatTime = (ms) => dateTime.format(new Date(ms));
export const formatDate = (ms) => dateOnly.format(new Date(ms));
export const formatDay = (ms) => dayOnly.format(new Date(ms));
export const formatClock = (ms) => clockOnly.format(new Date(ms));
export const formatRecent = (ms) => recent.format(new Date(ms));

export function formatSize(bytes) {
  return bytes < 1_000_000 ? `${Math.ceil(bytes / 1000)} KB` : `${(bytes / 1_000_000).toFixed(1).replace('.', ',')} MB`;
}

/**
 * Runs an async action from a button or form: disables the submitter while it runs and
 * hands any failure to onError.
 */
export async function busy(button, label, action, onError) {
  const idle = button.textContent;
  button.disabled = true;
  if (label) button.textContent = label;
  try {
    await action();
  } catch (err) {
    onError(err);
  } finally {
    button.disabled = false;
    button.textContent = idle;
  }
}

/** Opens an element as a dialog, and removes it once it is closed. */
export function openDialog(dialog, closed) {
  dialog.addEventListener('close', () => {
    dialog.remove();
    closed?.(dialog.returnValue);
  });
  document.body.append(dialog);
  dialog.showModal();
}

/**
 * Asks for confirmation in a dialog. Resolves to true when the user agrees. With an
 * alternative there are two ways to go on, true and false; null means neither.
 */
export function confirmDialog({ title, body, action, alternative, danger = false }) {
  return new Promise((resolve) => {
    openDialog(h('dialog', { 'aria-labelledby': 'dialog-title' },
      h('form', { method: 'dialog' },
        h('h2', { id: 'dialog-title' }, title),
        body && h('p', {}, body),
        h('div', { class: 'actions' },
          h('button', { class: danger ? 'solid danger' : 'solid', value: 'yes' }, action),
          h('button', { class: 'plain', value: 'no' }, alternative ?? 'Batal')))),
    (answer) => resolve(answer === 'yes' || (alternative && !answer ? null : false)));
  });
}
