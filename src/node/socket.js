// @license AGPL-3.0-only
// Production `cloudflare:sockets` bridge built on node:net / node:tls for
// src/mail.js when running under Node / Docker.

import { connect as netConnect, isIP } from 'node:net';
import { connect as tlsConnect } from 'node:tls';

function parseAddr(addr) {
  if (typeof addr !== 'string') return addr;
  const idx = addr.lastIndexOf(':');
  if (idx <= 0) throw new Error(`socket: invalid address ${addr}`);
  return { hostname: addr.slice(0, idx), port: Number(addr.slice(idx + 1)) };
}

/**
 * Create a `connect(address, options)` function compatible with src/mail.js.
 *
 * @param {object} [defaults]
 * @param {boolean} [defaults.rejectUnauthorized=true] verify relay TLS certs
 * @param {number}  [defaults.timeoutMs=15000]         idle/connect timeout
 */
export function createNodeSocketImpl({ rejectUnauthorized = true, timeoutMs = 15000 } = {}) {
  return (addr, opts = {}) => {
    const { hostname, port } = parseAddr(addr);
    const mode = opts.secureTransport || 'off';
    const numPort = Number(port);
    const servername = isIP(hostname) ? undefined : hostname;

    const attachTimeout = (s) => {
      if (timeoutMs > 0) {
        s.setTimeout(timeoutMs, () => {
          s.destroy(new Error(`smtp: connection timed out after ${timeoutMs}ms`));
        });
      }
      return s;
    };

    const initialSock =
      mode === 'on'
        ? attachTimeout(
            tlsConnect({
              host: hostname,
              port: numPort,
              servername,
              rejectUnauthorized,
            })
          )
        : attachTimeout(netConnect({ host: hostname, port: numPort }));

    // Prevent unhandled 'error' events before callers await `opened` or read.
    initialSock.on('error', () => {});

    const wrap = (sock, isTls) => {
      let onData;
      let onEnd;
      let onErr;
      let onClose;

      const detachReadable = () => {
        if (onData) sock.off('data', onData);
        if (onEnd) sock.off('end', onEnd);
        if (onErr) sock.off('error', onErr);
        if (onClose) sock.off('close', onClose);
      };

      const readable = new ReadableStream({
        start(controller) {
          onData = (chunk) => {
            try {
              controller.enqueue(new Uint8Array(chunk));
            } catch {
              // stream already closed
            }
          };
          onEnd = () => {
            try {
              controller.close();
            } catch {
              // already closed
            }
          };
          onErr = (err) => {
            try {
              controller.error(err);
            } catch {
              // already closed
            }
          };
          onClose = () => {
            try {
              controller.close();
            } catch {
              // already closed
            }
          };
          sock.on('data', onData);
          sock.on('end', onEnd);
          sock.on('error', onErr);
          sock.on('close', onClose);
        },
        cancel() {
          detachReadable();
        },
      });

      const writable = new WritableStream({
        write(chunk) {
          return new Promise((resolve, reject) => {
            const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            sock.write(buf, (err) => (err ? reject(err) : resolve()));
          });
        },
        close() {
          return new Promise((resolve) => {
            if (sock.destroyed) {
              resolve();
              return;
            }
            sock.end(() => resolve());
          });
        },
        abort() {
          sock.destroy();
        },
      });

      const opened = new Promise((resolve, reject) => {
        const event = isTls ? 'secureConnect' : 'connect';
        const onOk = () => {
          sock.off('error', onFail);
          resolve({});
        };
        const onFail = (err) => {
          sock.off(event, onOk);
          reject(err);
        };
        sock.once(event, onOk);
        sock.once('error', onFail);
      });
      // src/mail.js awaits `opened` on the initial socket, but after startTls()
      // it immediately writes/reads without awaiting the upgraded `opened`.
      // Attaching a no-op branch prevents Node unhandledRejection while still
      // letting callers who await `opened` observe the rejection.
      opened.catch(() => {});

      const closed = new Promise((resolve) => {
        if (sock.destroyed) resolve();
        else sock.once('close', () => resolve());
      });

      return {
        readable,
        writable,
        opened,
        closed,
        close() {
          sock.destroy();
        },
        startTls() {
          if (mode !== 'starttls') {
            throw new Error('startTls requires secureTransport: "starttls"');
          }
          // Hand the underlying TCP socket cleanly to TLS before upgrading.
          detachReadable();
          const upgraded = attachTimeout(
            tlsConnect({
              socket: sock,
              servername,
              rejectUnauthorized,
            })
          );
          upgraded.on('error', () => {});
          return wrap(upgraded, true);
        },
      };
    };

    return wrap(initialSock, mode === 'on');
  };
}
