// Notices when a login is sent to a site, so that the popup can offer to save it. This
// runs only after the user has switched the offer on. It changes nothing in the page and
// reports to the background script, from which it gets no answer.
(() => {
  let last = '';
  const send = async (message) => {
    try {
      await chrome.runtime.sendMessage(message);
    } catch {
      // This page is older than the extension, which was updated in the meantime.
    }
  };

  function report() {
    const { username, password } = globalThis.bitwizardPage.read() ?? {};
    if (!password || password === last) return;
    last = password;
    send({ submitted: { username, password } });
  }

  // Events that a script made up do not count, so a page cannot cause offers by itself.
  const on = (type, applies) => addEventListener(type, (event) => {
    if (event.isTrusted && applies(event.composedPath()[0], event)) report();
  }, { capture: true, passive: true });

  on('submit', () => true);
  on('keydown', (el, event) => event.key === 'Enter' && el.type === 'password');
  on('click', (el) => el.closest?.('button, input[type=submit], [role=button]'));

  send({ opened: true });
})();
