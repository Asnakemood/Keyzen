// @license AGPL-3.0-only
// Public, non-secret configuration shared by the site and the Worker.
//
// Everything here is safe to publish: these values end up in HTML, in URLs, or
// in the deploy output. Secrets (ADMIN_TOKEN, SMTP_PASS, TURNSTILE_SECRET) live
// only in Cloudflare and must never be added to this file.
//
// Why this file exists at all: Astro inlines PUBLIC_* values at BUILD time.
// wrangler.jsonc `vars` are bound by Wrangler at UPLOAD time, which is after the
// site has already been built, so a site key that existed only in vars produced a
// submission page rendered without its widget. Keeping the default here means a
// plain `git clone && npm run build` produces a working page, with no untracked
// .env required.

export const DEFAULT_SITE_HOST = 'keyzen.zitzhen.cn';
export const DEFAULT_SITE_NAME = 'Keyzen';
export const DEFAULT_ADMIN_EMAIL = `keyzen-admin@${DEFAULT_SITE_HOST}`;

/**
 * Turnstile site key.
 *
 * Public by design -- it identifies the widget in the page source, like a
 * reCAPTCHA site key. The matching secret is TURNSTILE_SECRET, set with
 * `wrangler secret put`, and is what actually makes a challenge meaningful.
 *
 * The public test key documented by Cloudflare is
 * `1x00000000000000000000AA` (always passes). This is a real key, so the widget
 * will actually challenge visitors.
 */
export const TURNSTILE_SITEKEY = '0x4AAAAAAGr_dp7FCJLatIZI';

/**
 * Resolve public site metadata from build-time or runtime environment variables,
 * falling back to the committed defaults so a plain build works with no .env.
 *
 * @param {Record<string, unknown>} [env]
 */
export function resolvePublicSite(env = {}) {
  const rawOrigin = typeof env.PUBLIC_SITE_ORIGIN === 'string' ? env.PUBLIC_SITE_ORIGIN.trim() : '';
  const rawHost = typeof env.PUBLIC_SITE_HOST === 'string' ? env.PUBLIC_SITE_HOST.trim() : '';

  let origin = rawOrigin ? rawOrigin.replace(/\/+$/, '') : '';
  let host = rawHost.replace(/^https?:\/\//i, '').replace(/\/.*$/, '');

  if (!host && origin) {
    try {
      host = new URL(origin).host;
    } catch {
      host = DEFAULT_SITE_HOST;
    }
  }
  if (!host) host = DEFAULT_SITE_HOST;
  if (!origin) origin = `https://${host}`;

  const siteName =
    (typeof env.PUBLIC_SITE_NAME === 'string' && env.PUBLIC_SITE_NAME.trim()) || DEFAULT_SITE_NAME;
  const adminEmail =
    (typeof env.PUBLIC_ADMIN_EMAIL === 'string' && env.PUBLIC_ADMIN_EMAIL.trim()) ||
    `keyzen-admin@${host}`;

  return { host, origin, siteName, adminEmail };
}
