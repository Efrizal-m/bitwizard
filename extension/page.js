// Finds and fills the login fields of a web page.
//
// This file is put into a page only when the user asks for it, or, if the user has
// switched that on, to notice a login that could be saved. It runs apart from the page's
// own scripts, which can neither see nor call it, and it adds nothing to the page: there
// is no menu in the page that a hostile site could move, hide or have clicked.
(() => {
  if (globalThis.bitwizardPage) return;

  // Not el.autocomplete, which in Firefox is empty for what Firefox itself has no use for.
  const has = (el, ...names) => (el.getAttribute('autocomplete') ?? '').toLowerCase().split(/\s+/).some((n) => names.includes(n));

  /** Everything the page says about a field, in one lower-case string. */
  function words(el) {
    const labels = [...(el.labels ?? [])].map((l) => l.textContent);
    return [el.name, el.id, el.placeholder, el.getAttribute('aria-label'), ...labels].join(' ').toLowerCase();
  }

  /** All inputs in document order, also those inside web components. */
  function inputs(root = document, found = []) {
    for (const el of root.querySelectorAll('*')) {
      if (el instanceof HTMLInputElement) found.push(el);
      const inner = el.shadowRoot ?? el.openOrClosedShadowRoot ?? (globalThis.chrome?.dom?.openOrClosedShadowRoot && el instanceof HTMLElement
        ? chrome.dom.openOrClosedShadowRoot(el) : null);
      if (inner) inputs(inner, found);
    }
    return found;
  }

  /** Whether the user can see the field. Pages hide fields to catch what gets filled in. */
  function visible(el) {
    if (!el.checkVisibility({ opacityProperty: true, visibilityProperty: true })) return false;
    const box = el.getBoundingClientRect();
    return box.width > 8 && box.height > 8 && box.right > 0 && box.bottom + scrollY > 0;
  }
  const usable = (el) => !el.disabled && !el.readOnly && visible(el);

  const isText = (el) => ['text', 'email', 'tel', 'number', 'url'].includes(el.type);
  const isSearch = (el) => /\bsearch\b|\bcari\b|pencarian/.test(words(el)) || el.getAttribute('role') === 'searchbox' || el.name === 'q';

  const CODE = /totp|(^|[^a-z])(otp|2fa|mfa|tfa|token)([^a-z]|$)|one.?time|(verification|security|authenticat\w*|auth|login|mfa|2fa).?code|kode.?(otp|verifikasi|keamanan|autentik\w*|masuk)|passcode|authenticator/;
  const JUST_CODE = /(^|[^a-z])(code|kode)([^a-z]|$)/;
  const OTHER_CODE = /captcha|gambar|picture|image|cvv|cvc|card|kartu|voucher|promo|kupon|coupon|referral|undangan|invit|postal|zip|kode.?pos|country|negara|area/;
  function isCode(el) {
    if (has(el, 'one-time-code')) return true;
    if (!isText(el) && el.type !== 'password') return false;
    if (has(el, 'cc-csc', 'postal-code', 'username', 'email', 'current-password', 'new-password')) return false;
    const text = words(el);
    if (OTHER_CODE.test(text) || el.maxLength > 10) return false;
    // A field that says no more than "code" has to look like one, too.
    return CODE.test(text) || (isText(el) && JUST_CODE.test(text) && (el.inputMode === 'numeric' || (el.maxLength >= 4 && el.maxLength <= 8)));
  }

  const isPassword = (el) => el.type === 'password' && !isCode(el);
  const isNew = (el) => has(el, 'new-password') || (!has(el, 'current-password') && /new|baru|confirm|konfirmasi|ulangi|repeat|re.?type|again/.test(words(el)));

  const NAME = /user|e-?mail|login|account|akun|phone|ponsel|handphone|telepon|nomor.?hp|identifier|\bnik\b/;
  const isName = (el) => isText(el) && !isCode(el) && !isSearch(el);
  const looksLikeName = (el) => has(el, 'username', 'email', 'webauthn', 'tel') || el.type === 'email' || NAME.test(words(el));

  /** The best field for the user name that goes with a password field. */
  function nameFor(password, all) {
    const before = all.filter((el) => isName(el) && el.form === password.form
      && el.compareDocumentPosition(password) & Node.DOCUMENT_POSITION_FOLLOWING);
    return before.findLast((el) => has(el, 'username')) ?? before.findLast(looksLikeName) ?? before.at(-1);
  }

  /** Six boxes for one digit each, as some pages ask for a code. */
  function boxes(all) {
    const single = all.filter((el) => (isText(el) || el.type === 'password') && el.maxLength === 1);
    return single.length >= 4 && single.length <= 10 ? single : [];
  }

  function focused() {
    let el = document.activeElement;
    while (el?.shadowRoot?.activeElement) el = el.shadowRoot.activeElement;
    return el;
  }

  /** Puts text into a field the way typing would, so that the page's scripts notice. */
  function put(el, text) {
    el.focus({ preventScroll: true });
    // Frameworks replace the setter of the element itself; the original one is what counts.
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(el, text);
    el.dispatchEvent(new InputEvent('input', { bubbles: true, composed: true, inputType: 'insertText', data: text }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  }

  /** Fills what the page asks for right now and tells what that was. */
  function fill({ username, password, code }) {
    const all = inputs().filter(usable);
    const active = focused();
    const done = [];

    if (code) {
      const field = all.find((el) => el === active && isCode(el)) ?? all.find(isCode);
      const digits = boxes(all);
      if (digits.length === code.length) digits.forEach((el, i) => put(el, code[i]));
      else if (field) put(field, code);
      if (field || digits.length === code.length) done.push('code');
    }

    const passwords = all.filter((el) => isPassword(el) && !isNew(el) && el.maxLength !== 1);
    const target = passwords.find((el) => el === active) ?? passwords.find((el) => active?.form && el.form === active.form)
      ?? passwords.find((el) => has(el, 'current-password')) ?? passwords[0];
    if (target && password) {
      const name = nameFor(target, all);
      if (name && username) {
        put(name, username);
        done.push('username');
      }
      put(target, password);
      done.push('password');
    } else if (!done.length && username && !all.some(isPassword)) {
      // Many sites ask for the name on a page of its own.
      const names = all.filter((el) => isName(el) && looksLikeName(el));
      const name = names.find((el) => el === active) ?? names.find((el) => has(el, 'username', 'webauthn')) ?? names[0];
      if (name) {
        put(name, username);
        done.push('username');
      }
    }
    if (!done.length && code && !all.some(isPassword)) {
      // Nothing better than a field that is called "code" and tells nothing else.
      const field = all.find((el) => isText(el) && JUST_CODE.test(words(el)) && !OTHER_CODE.test(words(el)));
      if (field) {
        put(field, code);
        done.push('code');
      }
    }
    return done;
  }

  /** Fills a new account's form, the password also where it has to be repeated. */
  function fillNew({ username, password }) {
    const all = inputs().filter(usable);
    const fields = all.filter(isPassword);
    const fresh = fields.filter(isNew);
    const targets = fresh.length ? fresh : fields;
    if (!targets.length) return [];
    const name = nameFor(targets[0], all);
    const done = ['password'];
    if (name && username && name.value !== username) {
      put(name, username);
      done.unshift('username');
    }
    for (const el of targets) put(el, password);
    return done;
  }

  /** BitWizard's own web vault, whatever its address. No other site gains from saying so. */
  const isVault = () => document.querySelector('meta[name="application-name"][content="BitWizard"]') !== null;

  /** Reads the login that the user has typed so far, and what kind of form it is for. */
  function read() {
    if (isVault()) return null; // the master password stays where it is
    const all = inputs();
    const typed = all.filter((el) => isPassword(el) && el.value && visible(el));
    // On a page to change a password, the new one is what will be valid.
    const target = typed.find(isNew) ?? typed.at(-1);
    const fields = all.filter((el) => isPassword(el) && visible(el));
    const password = target ?? fields[0];
    const name = password && (nameFor(password, all.filter((el) => el.value && (visible(el) || has(el, 'username'))))
      // Pages that ask for the password separately often keep the name in a hidden field.
      ?? all.findLast((el) => el.form === password.form && el.type === 'hidden' && looksLikeName(el) && /^\S+@\S+\.\S+$|^\+?\d{8,15}$/.test(el.value)));
    return {
      username: name?.value.trim() ?? '', password: target?.value ?? '',
      form: fields.length > 0, signUp: fields.some(isNew),
    };
  }

  const tasks = { fill, fillNew, read };

  globalThis.bitwizardPage = {
    read,
    /**
     * Does a task, but only if this document belongs to the origin that it is meant for. Its
     * address would not do: a sandboxed upload has the address of a site that it is no part of.
     */
    run(origin, task, values) {
      return self.origin === origin ? tasks[task](values) : null;
    },
  };
})();
