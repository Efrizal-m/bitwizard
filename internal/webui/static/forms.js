// Forms that ask for something and then do something, with the problem shown in place.
import { h, field, busy } from './dom.js';
import { explain } from './messages.js';
import { revealToggle } from './secrets.js';

const literal = { spellcheck: 'false', autocapitalize: 'off' };

/** A labelled input for a secret, with a button that shows what was typed. */
export function passwordField(label, options) {
  const { row, input } = field(label, { type: 'password', required: true, ...literal }, options);
  const { button, set } = revealToggle(input);
  row.querySelector('.control').insertBefore(button, input.nextSibling);
  return { row, input, reveal: set };
}

/** An input for a two-factor code. Phones offer the code from a message or an app. */
export function codeField(label, options) {
  return field(label, { required: true, class: 'code', inputmode: 'numeric', autocomplete: 'one-time-code', ...literal }, options);
}

/** An input for exact text, such as a token copied from somewhere else. */
export function textField(label, options) {
  return field(label, { required: true, ...literal }, options);
}

export function fileField(label, options, props) {
  return field(label, { type: 'file', required: true, ...props }, options);
}

/** Fails like a server would, for checks that the page can make itself. */
export function insistSame(a, b) {
  if (a.value !== b.value) throw Object.assign(new Error('the entries differ'), { code: 'mismatch' });
}

export function form({ fields, submit, working, action, errors, extra, danger }) {
  const problem = h('p', { class: 'problem', role: 'alert', hidden: true });
  const button = h('button', { class: danger ? 'solid danger' : 'solid' }, submit);
  return h('form', {
    onsubmit(event) {
      event.preventDefault();
      problem.hidden = true;
      busy(button, working, action, (err) => {
        if (err.code === 'reset') return;
        problem.textContent = explain(err, errors);
        problem.hidden = false;
      });
    },
  }, fields, problem, h('div', { class: 'actions' }, button, extra));
}

/** Saves a file, given as text or as bytes, on this device. */
export function saveFile(name, content) {
  const url = URL.createObjectURL(new Blob([content], { type: 'application/octet-stream' }));
  const link = h('a', { href: url, download: name });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

/** Today's date for a file name, on this device's calendar. */
export function today() {
  const d = new Date();
  return [d.getFullYear(), d.getMonth() + 1, d.getDate()].map((n) => String(n).padStart(2, '0')).join('-');
}
