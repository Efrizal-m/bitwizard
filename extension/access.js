// The web sites that the extension asks to be let into, as patterns for the browser.

/** Needed only for noticing new logins by itself. */
export const EVERY_SITE = { origins: ['https://*/*'] };

/** The user's own server. Firefox has no patterns with a port in them. */
export function accessTo(server) {
  const { protocol, hostname } = new URL(server);
  return { origins: [`${protocol}//${hostname}/*`] };
}
