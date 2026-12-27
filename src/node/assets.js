// @license AGPL-3.0-only
// Static asset handler for ./dist (Astro SSG output) implementing the subset of
// Cloudflare's ASSETS binding that src/worker.js calls: `env.ASSETS.fetch(req)`.
//
// Also performs optional runtime HTML substitution so a single prebuilt Docker
// image can serve any domain, admin email, site name, and Turnstile site key
// configured via container environment variables without rebuilding.

import { readFileSync, existsSync } from 'node:fs';
import { readFile, stat } from 'node:fs/promises';
import { extname, join, resolve, sep } from 'node:path';
import {
  DEFAULT_ADMIN_EMAIL,
  DEFAULT_SITE_HOST,
  DEFAULT_SITE_NAME,
  TURNSTILE_SITEKEY,
} from '../config.js';

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.txt': 'text/plain; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
  '.woff2': 'font/woff2',
};

const SAFE_HOST_RE = /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::\d{1,5})?$/i;
const MAX_CACHE_ENTRIES = 64;

function escapeHtmlAttr(value) {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/** Detect the host/origin/sitekey baked into ./dist at build time. */
function detectBakedDefaults(root) {
  let host = DEFAULT_SITE_HOST;
  let origin = `https://${DEFAULT_SITE_HOST}`;
  let adminEmail = DEFAULT_ADMIN_EMAIL;
  let sitekey = TURNSTILE_SITEKEY;

  try {
    const indexPath = join(root, 'index.html');
    if (existsSync(indexPath)) {
      const html = readFileSync(indexPath, 'utf8');
      const m = html.match(/<link\s+rel="canonical"\s+href="(https?:\/\/[^"/]+)\/?"/i);
      if (m) {
        origin = m[1];
        host = new URL(origin).host;
        adminEmail = `keyzen-admin@${host}`;
      }
    }
  } catch {
    // keep defaults
  }

  try {
    const policyPath = join(root, 'policy', 'index.html');
    if (existsSync(policyPath)) {
      const html = readFileSync(policyPath, 'utf8');
      const m = html.match(/href="mailto:([^"]+)"/i);
      if (m) adminEmail = m[1];
    }
  } catch {
    // keep defaults
  }

  try {
    const submitPath = join(root, 'submit', 'index.html');
    if (existsSync(submitPath)) {
      const html = readFileSync(submitPath, 'utf8');
      const m = html.match(/data-sitekey="([^"]*)"/i);
      if (m) sitekey = m[1];
    }
  } catch {
    // keep defaults
  }

  return { host, origin, siteName: DEFAULT_SITE_NAME, adminEmail, sitekey };
}

function rewriteHtml(rawHtml, baked, target) {
  let html = rawHtml;

  // Replace admin email first so a custom ADMIN_EMAIL is not mangled by host replacement.
  if (target.adminEmail && baked.adminEmail && target.adminEmail !== baked.adminEmail) {
    html = html.replaceAll(baked.adminEmail, escapeHtmlAttr(target.adminEmail));
  }
  if (target.origin && baked.origin && target.origin !== baked.origin) {
    html = html.replaceAll(baked.origin, escapeHtmlAttr(target.origin));
  }
  if (target.host && baked.host && target.host !== baked.host) {
    html = html.replaceAll(baked.host, escapeHtmlAttr(target.host));
  }
  if (target.sitekey && baked.sitekey && target.sitekey !== baked.sitekey) {
    html = html.replaceAll(baked.sitekey, escapeHtmlAttr(target.sitekey));
  }
  if (target.siteName && baked.siteName && target.siteName !== baked.siteName) {
    const safeName = escapeHtmlAttr(target.siteName);
    html = html
      .replaceAll(`<title>${baked.siteName}</title>`, `<title>${safeName}</title>`)
      .replaceAll(`— ${baked.siteName}</title>`, `— ${safeName}</title>`)
      .replaceAll(`content="${baked.siteName}"`, `content="${safeName}"`)
      .replaceAll(`content="${baked.siteName} — OpenPGP keyserver"`, `content="${safeName} — OpenPGP keyserver"`)
      .replaceAll(`alt="${baked.siteName} — OpenPGP keyserver"`, `alt="${safeName} — OpenPGP keyserver"`)
      .replaceAll(`class="brand" href="/">${baked.siteName}</a>`, `class="brand" href="/">${safeName}</a>`);
  }

  return Buffer.from(html, 'utf8');
}

/**
 * Create an ASSETS-compatible fetcher serving ./dist.
 *
 * @param {object} opts
 * @param {string} opts.distDir
 * @param {string} [opts.siteHost]
 * @param {string} [opts.siteOrigin]
 * @param {string} [opts.siteName]
 * @param {string} [opts.adminEmail]
 * @param {string} [opts.turnstileSitekey]
 */
export function createStaticAssets({
  distDir,
  siteHost = '',
  siteOrigin = '',
  siteName = '',
  adminEmail = '',
  turnstileSitekey = '',
} = {}) {
  const root = resolve(distDir);
  const baked = detectBakedDefaults(root);
  const htmlCache = new Map();

  function resolveTarget(requestUrl) {
    let origin = siteOrigin;
    let host = siteHost;

    if (!host && origin) {
      try {
        host = new URL(origin).host;
      } catch {
        host = '';
      }
    }

    // If neither SITE_HOST nor SITE_ORIGIN was pinned, derive from the request's
    // public URL (already sanitized by server.js) so a generic container works
    // behind any reverse proxy out of the box.
    if (!host) {
      const reqHost = requestUrl.host;
      if (SAFE_HOST_RE.test(reqHost)) {
        host = reqHost;
      } else {
        host = baked.host;
      }
    }
    if (!origin) {
      origin = `${requestUrl.protocol}//${host}`;
    }

    return {
      host,
      origin: origin.replace(/\/+$/, ''),
      siteName: siteName || baked.siteName,
      adminEmail: adminEmail || `keyzen-admin@${host}`,
      sitekey: turnstileSitekey || baked.sitekey,
    };
  }

  function cacheGet(key) {
    const hit = htmlCache.get(key);
    if (!hit) return null;
    // Refresh insertion order for simple LRU behavior.
    htmlCache.delete(key);
    htmlCache.set(key, hit);
    return hit;
  }

  function cacheSet(key, value) {
    if (htmlCache.size >= MAX_CACHE_ENTRIES) {
      const oldest = htmlCache.keys().next().value;
      htmlCache.delete(oldest);
    }
    htmlCache.set(key, value);
  }

  async function resolveFile(pathname) {
    let decoded;
    try {
      decoded = decodeURIComponent(pathname);
    } catch {
      return { status: 400 };
    }
    if (decoded.includes('\0')) return { status: 400 };

    const rel = decoded.replace(/^\/+/, '');
    const candidate = resolve(root, rel);
    if (candidate !== root && !candidate.startsWith(root + sep)) {
      return { status: 404 };
    }

    try {
      const st = await stat(candidate);
      if (st.isFile()) return { status: 200, file: candidate };
      if (st.isDirectory()) {
        const idx = join(candidate, 'index.html');
        const idxStat = await stat(idx).catch(() => null);
        if (idxStat && idxStat.isFile()) {
          if (!pathname.endsWith('/')) {
            return { status: 308, location: `${pathname}/` };
          }
          return { status: 200, file: idx };
        }
      }
    } catch {
      // fall through to 404
    }
    return { status: 404 };
  }

  return {
    async fetch(request) {
      if (request.method !== 'GET' && request.method !== 'HEAD') {
        return new Response('Method not allowed\n', {
          status: 405,
          headers: { allow: 'GET, HEAD', 'cache-control': 'no-store' },
        });
      }

      const url = new URL(request.url);
      const found = await resolveFile(url.pathname);

      if (found.status === 400) {
        return new Response('Bad request\n', {
          status: 400,
          headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
        });
      }

      if (found.status === 308) {
        return new Response(null, {
          status: 308,
          headers: { location: found.location + url.search },
        });
      }

      if (found.status !== 200) {
        return new Response('Not found\n', {
          status: 404,
          headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
        });
      }

      const ext = extname(found.file).toLowerCase();
      const contentType = MIME[ext] || 'application/octet-stream';

      if (ext === '.html') {
        const target = resolveTarget(url);
        const key = `${found.file}|${target.origin}|${target.host}|${target.siteName}|${target.adminEmail}|${target.sitekey}`;
        let body = cacheGet(key);
        if (!body) {
          const raw = await readFile(found.file, 'utf8');
          body = rewriteHtml(raw, baked, target);
          cacheSet(key, body);
        }
        return new Response(body, {
          status: 200,
          headers: {
            'content-type': contentType,
            'cache-control': 'public, max-age=300',
          },
        });
      }

      const body = await readFile(found.file);
      return new Response(body, {
        status: 200,
        headers: {
          'content-type': contentType,
          'cache-control': 'public, max-age=86400',
        },
      });
    },
  };
}
