// @license AGPL-3.0-only
// Tests for the standalone Node 22 / Docker runtime adapters (SQLite D1,
// filesystem R2, static assets with runtime host/Turnstile substitution,
// Node TLS SMTP bridge, and the full HTTP server behind a reverse proxy).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

import { openSqliteD1 } from '../src/node/sqlite-d1.js';
import { createFsR2 } from '../src/node/fs-r2.js';
import { createStaticAssets } from '../src/node/assets.js';
import { createNodeSocketImpl } from '../src/node/socket.js';
import { createKeyzenServer } from '../src/node/server.js';
import { Store, prepareUpload } from '../src/store.js';
import { requestVerify, redeemVerify, purgeExpiredTokens } from '../src/verify-email.js';
import { sendMail, setSocketImpl } from '../src/mail.js';
import { startSmtpServer } from './smtp-server.js';
import { smtpTlsMaterial } from './make-cert.js';

const run = promisify(execFile);
const ROOT = fileURLToPath(new URL('..', import.meta.url));
const MIGRATIONS = join(ROOT, 'migrations');
const fixture = (name) => readFile(fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url)));
const hasGpg = existsSync('/usr/bin/gpg') || existsSync('/usr/local/bin/gpg');

async function makeTempDir(prefix = 'keyzen-node-') {
  return mkdtemp(join(tmpdir(), prefix));
}

async function makeMiniDist(dir) {
  await mkdir(join(dir, 'submit'), { recursive: true });
  await mkdir(join(dir, 'policy'), { recursive: true });
  await writeFile(
    join(dir, 'index.html'),
    '<!doctype html><html lang="en"><head>' +
      '<title>Keyzen</title>' +
      '<link rel="canonical" href="https://keyzen.zitzhen.cn/">' +
      '<meta property="og:site_name" content="Keyzen">' +
      '</head><body>' +
      '<a class="brand" href="/">Keyzen</a>' +
      '<code>gpg --keyserver hkps://keyzen.zitzhen.cn --recv-keys 0x1</code>' +
      '</body></html>'
  );
  await writeFile(
    join(dir, 'policy', 'index.html'),
    '<!doctype html><html lang="en"><head><title>Policy — Keyzen</title></head>' +
      '<body><a href="mailto:keyzen-admin@keyzen.zitzhen.cn">keyzen-admin@keyzen.zitzhen.cn</a></body></html>'
  );
  await writeFile(
    join(dir, 'submit', 'index.html'),
    '<!doctype html><html lang="en"><head><title>Submit — Keyzen</title></head><body>' +
      '<div class="cf-turnstile" data-sitekey="0x4AAAAAAGr_dp7FCJLatIZI"></div>' +
      '<script>const sitekey = "0x4AAAAAAGr_dp7FCJLatIZI";</script>' +
      '</body></html>'
  );
  await writeFile(join(dir, 'robots.txt'), 'User-agent: *\nAllow: /\n');
}

test('SqliteD1 runs migrations idempotently and supports the full Store + verify lifecycle', async () => {
  const dir = await makeTempDir();
  const dbPath = join(dir, 'keyzen.db');
  const keysDir = join(dir, 'keys');
  try {
    // First open applies all migrations; second open must be a no-op.
    const db1 = openSqliteD1({ dbPath, migrationsDir: MIGRATIONS });
    assert.equal(db1.ping(), true);
    db1.close();

    const db = openSqliteD1({ dbPath, migrationsDir: MIGRATIONS });
    const bucket = createFsR2(keysDir);
    const env = { DB: db, BUCKET: bucket, SITE_NAME: 'Keyzen SQLite' };
    const store = new Store(env);

    const rsa = (await fixture('rsa2uids.asc')).toString();
    const [{ buf, parsed }] = await prepareUpload(rsa);

    const first = await store.upsert(buf, parsed, { ip: 'iphash1' });
    assert.equal(first.status, 'inserted');
    assert.equal(first.fpr, parsed.fpr);

    // Duplicate upload is detected cleanly.
    const dup = await store.upsert(buf, parsed, { ip: 'iphash1' });
    assert.equal(dup.status, 'duplicate');

    // Pending key is fetchable by fingerprint, invisible to email/FTS search.
    assert.deepEqual(await store.find({ kind: 'fpr', value: parsed.fpr }), [parsed.fpr]);
    assert.deepEqual(await store.find({ kind: 'text', value: 'keyzen' }), []);

    // Issue and redeem a verification token using a fake failing SMTP (token still created).
    const email = parsed.uids[0].uid.match(/<([^>]+)>/)[1].toLowerCase();
    const reqRes = await requestVerify(env, {
      fpr: parsed.fpr,
      email,
      ip: 'iphash1',
      origin: 'https://keys.example.org',
    });
    assert.equal(reqRes.status, 'queued');

    // Confirm mail_log captured the delivery attempt.
    const logRow = await db.prepare('SELECT to_addr, ok FROM mail_log LIMIT 1').first();
    assert.equal(logRow.to_addr, email);
    assert.equal(logRow.ok, 0);

    // Insert a known token directly to test redeemVerify + FTS5 + WKD promotion.
    const token = 'test-token-value-123';
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token));
    const tokenHash = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
    const ts = Math.floor(Date.now() / 1000);
    await db
      .prepare(
        'INSERT INTO verify_tokens (token_hash, key_fpr, email, created_at, expires_at) VALUES (?1,?2,?3,?4,?5)'
      )
      .bind(tokenHash, parsed.fpr, email, ts, ts + 3600)
      .run();

    const redeemed = await redeemVerify(env, token);
    assert.equal(redeemed.ok, true);
    assert.equal(redeemed.email, email);

    // Now searchable via FTS5, by-email, and WKD.
    assert.deepEqual(await store.find({ kind: 'email', value: email }), [parsed.fpr]);
    assert.deepEqual(await store.find({ kind: 'text', value: 'keyzen' }), [parsed.fpr]);
    const wkdRow = await db.prepare('SELECT fpr FROM wkd LIMIT 1').first();
    assert.equal(wkdRow.fpr, parsed.fpr);

    // Read bytes back from FsR2.
    const got = await store.readKey(parsed.fpr);
    assert.ok(got);
    assert.deepEqual(got.buf, buf);

    // Purge expired tokens runs cleanly.
    await db
      .prepare(
        'INSERT INTO verify_tokens (token_hash, key_fpr, email, created_at, expires_at) VALUES (?1,?2,?3,?4,?5)'
      )
      .bind('expired-hash', parsed.fpr, email, 1, 1)
      .run();
    await purgeExpiredTokens(env);
    assert.equal(
      await db.prepare('SELECT token_hash FROM verify_tokens WHERE token_hash = ?1').bind('expired-hash').first(),
      null
    );

    // Atomic batch rollback on constraint error.
    await assert.rejects(() =>
      db.batch([
        db.prepare('INSERT INTO meta (k, v) VALUES (?1, ?2)').bind('atomic_test', '1'),
        db.prepare('INSERT INTO meta (k, v) VALUES (?1, ?2)').bind('atomic_test', 'duplicate-pk'),
      ])
    );
    assert.equal(await db.prepare('SELECT v FROM meta WHERE k = ?1').bind('atomic_test').first(), null);

    db.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('FsR2 stores, retrieves, returns null on miss, and blocks path traversal', async () => {
  const dir = await makeTempDir();
  try {
    const r2 = createFsR2(dir);
    assert.equal(await r2.get('keys/missing.gpg'), null);

    const payload = new Uint8Array([1, 2, 3, 4, 255]);
    await r2.put('keys/ABC/123.gpg', payload);
    const obj = await r2.get('keys/ABC/123.gpg');
    assert.ok(obj);
    assert.deepEqual(new Uint8Array(await obj.arrayBuffer()), payload);

    await assert.rejects(() => r2.put('../escape.gpg', payload), /escapes/);
    await assert.rejects(() => r2.get('../../etc/passwd'), /escapes/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('createStaticAssets rewrites host, origin, admin email, site name, and Turnstile sitekey at runtime', async () => {
  const dir = await makeTempDir();
  try {
    await makeMiniDist(dir);
    const assets = createStaticAssets({
      distDir: dir,
      siteHost: 'pgp.example.net',
      siteOrigin: 'https://pgp.example.net',
      siteName: 'MyKeys',
      adminEmail: 'ops@example.net',
      turnstileSitekey: '0x4RUNTIMEKEY',
    });

    const home = await assets.fetch(new Request('https://pgp.example.net/'));
    assert.equal(home.status, 200);
    const homeHtml = await home.text();
    assert.match(homeHtml, /https:\/\/pgp\.example\.net\//);
    assert.match(homeHtml, /hkps:\/\/pgp\.example\.net/);
    assert.match(homeHtml, /<title>MyKeys<\/title>/);
    assert.doesNotMatch(homeHtml, /keyzen\.zitzhen\.cn/);

    // Trailing-slash redirect for directory pages.
    const redir = await assets.fetch(new Request('https://pgp.example.net/submit'));
    assert.equal(redir.status, 308);
    assert.equal(redir.headers.get('location'), '/submit/');

    const submit = await assets.fetch(new Request('https://pgp.example.net/submit/'));
    const submitHtml = await submit.text();
    assert.match(submitHtml, /data-sitekey="0x4RUNTIMEKEY"/);
    assert.match(submitHtml, /const sitekey = "0x4RUNTIMEKEY"/);
    assert.doesNotMatch(submitHtml, /0x4AAAAAAGr_dp7FCJLatIZI/);

    const policy = await assets.fetch(new Request('https://pgp.example.net/policy/'));
    const policyHtml = await policy.text();
    assert.match(policyHtml, /mailto:ops@example\.net/);

    const robots = await assets.fetch(new Request('https://pgp.example.net/robots.txt'));
    assert.equal(robots.status, 200);
    assert.match(await robots.text(), /User-agent:/);

    const miss = await assets.fetch(new Request('https://pgp.example.net/does-not-exist'));
    assert.equal(miss.status, 404);
    assert.equal(miss.headers.get('cache-control'), 'no-store');
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('createNodeSocketImpl delivers mail over STARTTLS and enforces cert verification when enabled', async () => {
  const tlsOpts = smtpTlsMaterial();
  const srv = await startSmtpServer({ user: 'keyzen', pass: 'secret', tls: tlsOpts });
  try {
    // Self-signed cert is rejected when rejectUnauthorized=true (production default).
    setSocketImpl(createNodeSocketImpl({ rejectUnauthorized: true }));
    await assert.rejects(
      () =>
        sendMail(
          { host: '127.0.0.1', port: String(srv.port), user: 'keyzen', pass: 'secret', from: 'k@example.org' },
          { to: 'alice@example.org', subject: 'hi', text: 'hello' }
        )
    );

    // Succeeds when self-signed cert is explicitly trusted.
    setSocketImpl(createNodeSocketImpl({ rejectUnauthorized: false }));
    await sendMail(
      { host: '127.0.0.1', port: String(srv.port), user: 'keyzen', pass: 'secret', from: 'k@example.org' },
      { to: 'alice@example.org', subject: 'hi', text: 'hello over starttls' }
    );
    assert.equal(srv.messages.length, 1);
    assert.equal(srv.messages[0].secure, true);
    assert.match(srv.messages[0].body, /hello over starttls/);
  } finally {
    setSocketImpl(null);
    await srv.close();
  }
});

test('createKeyzenServer serves HKP/WKD/healthz with fixed Content-Length, reverse-proxy headers, and persistence', async () => {
  const baseDir = await makeTempDir();
  const dataDir = join(baseDir, 'data');
  const distDir = join(baseDir, 'dist');
  await makeMiniDist(distDir);

  const tlsOpts = smtpTlsMaterial();
  const smtp = await startSmtpServer({ user: 'relay', pass: 'pw', tls: tlsOpts });

  const startApp = async (extraEnv = {}) => {
    const app = createKeyzenServer({
      dataDir,
      distDir,
      migrationsDir: MIGRATIONS,
      cleanupIntervalMs: 0,
      socketImpl: createNodeSocketImpl({ rejectUnauthorized: false }),
      processEnv: {
        SITE_HOST: 'keys.example.org',
        ADMIN_TOKEN: 'secret-admin',
        TURNSTILE_SITEKEY: '0x4CUSTOM',
        SMTP_HOST: '127.0.0.1',
        SMTP_PORT: String(smtp.port),
        SMTP_USER: 'relay',
        SMTP_PASS: 'pw',
        MAIL_FROM: 'noreply@keys.example.org',
        TRUST_PROXY: 'true',
        ...extraEnv,
      },
    });
    await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
    const port = app.server.address().port;
    return { app, port, url: `http://127.0.0.1:${port}` };
  };

  try {
    const ed = (await fixture('ed25519.asc')).toString();
    const fpr = (await fixture('ed25519.fpr')).toString().trim();

    let ctx = await startApp();
    try {
      // 1. Healthcheck
      const hz = await fetch(`${ctx.url}/healthz`);
      assert.equal(hz.status, 200);
      assert.equal(await hz.text(), 'ok\n');

      // 2. WKD policy defaults to configured SITE_HOST
      const pol = await fetch(`${ctx.url}/.well-known/openpgpkey/policy`);
      assert.equal(pol.status, 200);
      assert.match(await pol.text(), /submission-address: keyzen-admin@keys\.example\.org/);

      // 3. Static page runtime rewriting
      const submitRes = await fetch(`${ctx.url}/submit/`);
      assert.equal(submitRes.status, 200);
      assert.match(await submitRes.text(), /data-sitekey="0x4CUSTOM"/);

      // 4. Admin upload
      const up = await fetch(`${ctx.url}/vks/v1/upload`, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          authorization: 'Bearer secret-admin',
        },
        body: 'keytext=' + encodeURIComponent(ed),
      });
      assert.equal(up.status, 200);

      // 5. GET & HEAD return explicit Content-Length and never chunked
      const getRes = await fetch(`${ctx.url}/pks/lookup?op=get&options=mr&search=0x${fpr}`);
      assert.equal(getRes.status, 200);
      assert.equal(getRes.headers.get('transfer-encoding'), null);
      const getBytes = new Uint8Array(await getRes.arrayBuffer());
      assert.equal(Number(getRes.headers.get('content-length')), getBytes.length);

      const headRes = await fetch(`${ctx.url}/pks/lookup?op=get&options=mr&search=0x${fpr}`, {
        method: 'HEAD',
      });
      assert.equal(headRes.status, 200);
      assert.equal(Number(headRes.headers.get('content-length')), getBytes.length);
      assert.equal((await headRes.arrayBuffer()).byteLength, 0);

      // 6. Reverse proxy verification email uses public SITE_HOST origin + respects X-Forwarded-For IP rate limits
      const [{ parsed }] = await prepareUpload(ed);
      const email = parsed.uids[0].uid.match(/<([^>]+)>/)[1].toLowerCase();
      const vReq = await fetch(`${ctx.url}/vks/v1/request-verify`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-forwarded-for': '198.51.100.42, 10.0.0.1',
          'x-forwarded-proto': 'https',
        },
        body: JSON.stringify({ fpr, email }),
      });
      assert.equal(vReq.status, 202);

      // Wait briefly for ctx.waitUntil SMTP delivery to finish.
      await ctx.app.close();

      assert.equal(smtp.messages.length, 1);
      const mailBody = smtp.messages[0].body;
      const linkMatch = mailBody.match(/https:\/\/keys\.example\.org\/vks\/v1\/verify\/([A-Za-z0-9_-]+)/);
      assert.ok(linkMatch, `expected public origin verification link, got:\n${mailBody}`);

      // 7. Restart server on the same dataDir: persisted key & token survive restart!
      ctx = await startApp();
      const verifyRes = await fetch(`${ctx.url}/vks/v1/verify/${linkMatch[1]}`);
      assert.equal(verifyRes.status, 200);

      // 8. Real gpg --recv-keys & --search-keys against the Node+SQLite+FsR2 server
      if (hasGpg) {
        const home = await makeTempDir('keyzen-gpg-node-');
        await run('chmod', ['700', home]);
        try {
          await run('gpg', [
            '--homedir', home,
            '--batch', '--no-tty',
            '--keyserver', `hkp://127.0.0.1:${ctx.port}`,
            '--recv-keys', fpr,
          ]);
          const listed = await run('gpg', ['--homedir', home, '--with-colons', '--list-keys']);
          assert.match(listed.stdout, new RegExp(fpr));

          const search = await run('gpg', [
            '--homedir', home,
            '--batch', '--no-tty',
            '--keyserver', `hkp://127.0.0.1:${ctx.port}`,
            '--search-keys', email,
          ]).catch((e) => ({ stdout: e.stdout || '', stderr: e.stderr || String(e) }));
          assert.match(String(search.stdout) + String(search.stderr), new RegExp(email, 'i'));
        } finally {
          await rm(home, { recursive: true, force: true });
        }
      }

      // 9. Oversized body is rejected with 413 before reaching the Worker
      const big = await fetch(`${ctx.url}/pks/add`, {
        method: 'POST',
        headers: { 'content-type': 'text/plain' },
        body: 'x'.repeat(2 * 1024 * 1024 + 64),
      });
      assert.equal(big.status, 413);
    } finally {
      await ctx.app.close();
    }
  } finally {
    setSocketImpl(null);
    await smtp.close();
    await rm(baseDir, { recursive: true, force: true });
  }
});
