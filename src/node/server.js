// @license AGPL-3.0-only
// Standalone Node 22 HTTP server for running Keyzen in Docker or on a VPS
// behind a reverse proxy (Nginx / Caddy), while keeping src/worker.js 100%
// compatible with Cloudflare Workers.

import { createServer } from 'node:http';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import worker from '../worker.js';
import { setSocketImpl } from '../mail.js';
import { purgeExpiredTokens } from '../verify-email.js';
import { openSqliteD1 } from './sqlite-d1.js';
import { createFsR2 } from './fs-r2.js';
import { createStaticAssets } from './assets.js';
import { createNodeSocketImpl } from './socket.js';

const ROOT_DIR = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const DEFAULT_MAX_BODY = 2 * 1024 * 1024; // 2 MiB outer guard; store.js enforces 1 MiB for keys
const DEFAULT_CLEANUP_MS = 24 * 60 * 60 * 1000;
const SAFE_HOST_RE = /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::\d{1,5})?$/i;

function parseBool(value, fallback) {
  if (value === undefined || value === null || value === '') return fallback;
  const s = String(value).trim().toLowerCase();
  if (['1', 'true', 'yes', 'on'].includes(s)) return true;
  if (['0', 'false', 'no', 'off'].includes(s)) return false;
  return fallback;
}

function normalizeIp(raw) {
  if (!raw || typeof raw !== 'string') return '';
  let ip = raw.trim();
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  return ip;
}

function firstHeaderValue(val) {
  if (Array.isArray(val)) val = val[0];
  if (typeof val !== 'string') return '';
  return val.split(',')[0].trim();
}

function resolveClientIp(req, trustProxy) {
  if (trustProxy) {
    const cf = normalizeIp(firstHeaderValue(req.headers['cf-connecting-ip']));
    if (cf) return cf;
    const real = normalizeIp(firstHeaderValue(req.headers['x-real-ip']));
    if (real) return real;
    const xff = normalizeIp(firstHeaderValue(req.headers['x-forwarded-for']));
    if (xff) return xff;
  }
  return normalizeIp(req.socket?.remoteAddress || '');
}

function resolveRequestOrigin(req, { siteOrigin, siteHost, trustProxy }) {
  if (siteOrigin) return siteOrigin;
  if (siteHost) return `https://${siteHost}`;

  let proto = 'http';
  let host = '';

  if (trustProxy) {
    const xfProto = firstHeaderValue(req.headers['x-forwarded-proto']).toLowerCase();
    if (xfProto === 'https' || xfProto === 'http') proto = xfProto;
    const xfHost = firstHeaderValue(req.headers['x-forwarded-host']);
    if (xfHost && SAFE_HOST_RE.test(xfHost)) host = xfHost;
  }

  if (!host) {
    const hdrHost = firstHeaderValue(req.headers.host);
    if (hdrHost && SAFE_HOST_RE.test(hdrHost)) host = hdrHost;
  }

  return `${proto}://${host || 'localhost'}`;
}

function readRequestBody(req, maxBytes) {
  return new Promise((resolveBody, rejectBody) => {
    const cl = Number(req.headers['content-length'] || 0);
    if (Number.isFinite(cl) && cl > maxBytes) {
      req.resume();
      const err = new Error('Request entity too large');
      err.status = 413;
      rejectBody(err);
      return;
    }

    const chunks = [];
    let total = 0;
    let failed = false;

    req.on('data', (chunk) => {
      if (failed) return;
      total += chunk.length;
      if (total > maxBytes) {
        failed = true;
        req.resume();
        const err = new Error('Request entity too large');
        err.status = 413;
        rejectBody(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (failed) return;
      resolveBody(chunks.length ? Buffer.concat(chunks) : undefined);
    });
    req.on('error', (err) => {
      if (failed) return;
      failed = true;
      rejectBody(err);
    });
  });
}

function normalizeSiteConfig(env) {
  const rawOrigin = (env.SITE_ORIGIN || '').trim().replace(/\/+$/, '');
  const rawHost = (env.SITE_HOST || '').trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '');

  let host = rawHost;
  let origin = rawOrigin;

  if (!host && origin) {
    try {
      host = new URL(origin).host;
    } catch {
      host = '';
    }
  }
  if (!origin && host) {
    origin = `https://${host}`;
  }

  const siteName = (env.SITE_NAME || '').trim() || 'Keyzen';
  const adminEmail = (env.ADMIN_EMAIL || '').trim() || (host ? `keyzen-admin@${host}` : '');
  const wkdPolicy =
    env.WKD_POLICY !== undefined && env.WKD_POLICY !== ''
      ? env.WKD_POLICY.replace(/\\n/g, '\n')
      : adminEmail
        ? `protocol-version: 1\nsubmission-address: ${adminEmail}\n`
        : 'protocol-version: 1\n';

  return { host, origin, siteName, adminEmail, wkdPolicy };
}

/**
 * Create a self-hosted Keyzen HTTP server backed by SQLite and local disk.
 *
 * @param {object} [opts]
 * @param {Record<string, string | undefined>} [opts.processEnv]
 * @param {string} [opts.dataDir]
 * @param {string} [opts.distDir]
 * @param {string} [opts.migrationsDir]
 * @param {Function} [opts.socketImpl]
 * @param {number} [opts.maxBodyBytes]
 * @param {number} [opts.cleanupIntervalMs]
 */
export function createKeyzenServer(opts = {}) {
  const pe = opts.processEnv || process.env;
  const dataDir = resolve(opts.dataDir || pe.DATA_DIR || join(ROOT_DIR, 'data'));
  const distDir = resolve(opts.distDir || pe.DIST_DIR || join(ROOT_DIR, 'dist'));
  const migrationsDir = resolve(opts.migrationsDir || pe.MIGRATIONS_DIR || join(ROOT_DIR, 'migrations'));
  const trustProxy = parseBool(opts.trustProxy ?? pe.TRUST_PROXY, true);
  const maxBodyBytes = opts.maxBodyBytes ?? DEFAULT_MAX_BODY;
  const cleanupIntervalMs = opts.cleanupIntervalMs ?? (Number(pe.CLEANUP_INTERVAL_MS) || DEFAULT_CLEANUP_MS);

  const site = normalizeSiteConfig(pe);

  const db = openSqliteD1({
    dbPath: join(dataDir, 'keyzen.db'),
    migrationsDir,
  });
  const bucket = createFsR2(join(dataDir, 'keys'));
  const assets = createStaticAssets({
    distDir,
    siteHost: site.host,
    siteOrigin: site.origin,
    siteName: site.siteName,
    adminEmail: site.adminEmail,
    turnstileSitekey: (pe.TURNSTILE_SITEKEY || '').trim(),
  });

  const rejectUnauthorized = parseBool(pe.SMTP_TLS_REJECT_UNAUTHORIZED, true);
  setSocketImpl(opts.socketImpl || createNodeSocketImpl({ rejectUnauthorized }));

  const env = {
    DB: db,
    BUCKET: bucket,
    ASSETS: assets,
    SITE_NAME: site.siteName,
    WKD_POLICY: site.wkdPolicy,
    ADMIN_TOKEN: pe.ADMIN_TOKEN || undefined,
    TURNSTILE_SITEKEY: pe.TURNSTILE_SITEKEY || undefined,
    TURNSTILE_SECRET: pe.TURNSTILE_SECRET || undefined,
    SMTP_HOST: pe.SMTP_HOST || undefined,
    SMTP_PORT: pe.SMTP_PORT || undefined,
    SMTP_USER: pe.SMTP_USER || undefined,
    SMTP_PASS: pe.SMTP_PASS || undefined,
    MAIL_FROM: pe.MAIL_FROM || undefined,
  };

  const pendingTasks = new Set();
  const ctx = {
    waitUntil(promise) {
      const tracked = Promise.resolve(promise)
        .catch((err) => {
          console.error('keyzen background task failed:', err && err.stack ? err.stack : err);
        })
        .finally(() => {
          pendingTasks.delete(tracked);
        });
      pendingTasks.add(tracked);
    },
  };

  let cleanupTimer = null;
  if (cleanupIntervalMs > 0) {
    cleanupTimer = setInterval(() => {
      ctx.waitUntil(purgeExpiredTokens(env));
    }, cleanupIntervalMs);
    cleanupTimer.unref();
  }

  const server = createServer(async (req, res) => {
    try {
      const rawUrl = req.url || '/';
      if (rawUrl === '/healthz' && (req.method === 'GET' || req.method === 'HEAD')) {
        const ok = db.ping();
        const body = Buffer.from(ok ? 'ok\n' : 'unhealthy\n');
        res.writeHead(ok ? 200 : 503, {
          'content-type': 'text/plain; charset=utf-8',
          'cache-control': 'no-store',
          'content-length': String(body.length),
        });
        res.end(req.method === 'HEAD' ? undefined : body);
        return;
      }

      const hasBody = req.method !== 'GET' && req.method !== 'HEAD';
      let body;
      if (hasBody) {
        try {
          body = await readRequestBody(req, maxBodyBytes);
        } catch (err) {
          if (err && err.status === 413) {
            const msg = Buffer.from('Request too large\n');
            res.writeHead(413, {
              'content-type': 'text/plain; charset=utf-8',
              'cache-control': 'no-store',
              'content-length': String(msg.length),
            });
            res.end(msg);
            return;
          }
          throw err;
        }
      }

      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (v === undefined) continue;
        if (Array.isArray(v)) {
          for (const item of v) headers.append(k, item);
        } else {
          headers.set(k, v);
        }
      }

      // Normalize the client IP into cf-connecting-ip so src/worker.js and
      // src/store.js enforce per-IP rate limits and Turnstile remoteip without
      // relaxing Cloudflare Workers' own header trust boundary.
      const clientIp = resolveClientIp(req, trustProxy);
      if (clientIp) headers.set('cf-connecting-ip', clientIp);
      else headers.delete('cf-connecting-ip');

      const origin = resolveRequestOrigin(req, {
        siteOrigin: site.origin,
        siteHost: site.host,
        trustProxy,
      });

      const request = new Request(`${origin}${rawUrl}`, {
        method: req.method,
        headers,
        body: body && body.length > 0 ? body : undefined,
      });

      const response = await worker.fetch(request, env, ctx);
      const buf = Buffer.from(await response.arrayBuffer());

      // Preserve the dirmngr client contract: always send a fixed Content-Length
      // and never Transfer-Encoding: chunked.
      const outHeaders = {};
      for (const [k, v] of response.headers.entries()) {
        if (k.toLowerCase() === 'transfer-encoding') continue;
        outHeaders[k] = v;
      }
      outHeaders['content-length'] = String(buf.length);

      res.writeHead(response.status, outHeaders);
      res.end(req.method === 'HEAD' ? undefined : buf);
    } catch (err) {
      console.error('keyzen http error:', err && err.stack ? err.stack : err);
      if (!res.headersSent) {
        const msg = Buffer.from('Internal error\n');
        res.writeHead(500, {
          'content-type': 'text/plain; charset=utf-8',
          'cache-control': 'no-store',
          'content-length': String(msg.length),
        });
        res.end(req.method === 'HEAD' ? undefined : msg);
      } else {
        res.end();
      }
    }
  });

  async function close({ shutdownTimeoutMs = 10000 } = {}) {
    if (cleanupTimer) {
      clearInterval(cleanupTimer);
      cleanupTimer = null;
    }
    if (server.listening) {
      await new Promise((resolveClose) => server.close(() => resolveClose()));
    }
    if (pendingTasks.size > 0) {
      await Promise.race([
        Promise.allSettled([...pendingTasks]),
        new Promise((r) => setTimeout(r, shutdownTimeoutMs).unref()),
      ]);
    }
    db.close();
  }

  return { server, env, db, bucket, ctx, close };
}

async function main() {
  const host = process.env.HOST || '0.0.0.0';
  const port = Number(process.env.PORT || 8080);

  const instance = createKeyzenServer();

  // Run an initial sweep of expired verification tokens in the background.
  instance.ctx.waitUntil(purgeExpiredTokens(instance.env));

  await new Promise((resolveListen, rejectListen) => {
    instance.server.once('error', rejectListen);
    instance.server.listen(port, host, () => {
      instance.server.off('error', rejectListen);
      resolveListen();
    });
  });

  console.log(`keyzen listening on http://${host}:${port}`);

  let shuttingDown = false;
  const shutdown = (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`keyzen received ${signal}, shutting down...`);
    instance
      .close()
      .then(() => process.exit(0))
      .catch((err) => {
        console.error('keyzen shutdown error:', err);
        process.exit(1);
      });
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch((err) => {
    console.error('keyzen fatal:', err && err.stack ? err.stack : err);
    process.exit(1);
  });
}
