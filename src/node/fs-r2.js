// @license AGPL-3.0-only
// Cloudflare R2-compatible adapter backed by the local filesystem.
//
// Objects are content-addressed and immutable (keys/<fpr>/<sha256>.gpg). Writes
// go through a sibling temporary file and atomic rename so a mid-write crash
// never leaves a truncated key blob on disk.

import { mkdirSync } from 'node:fs';
import { mkdir, readFile, rename, unlink, writeFile } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import { dirname, resolve, sep } from 'node:path';

export class FsR2 {
  constructor(rootDir) {
    if (!rootDir) throw new Error('FsR2: rootDir is required');
    this.root = resolve(rootDir);
    mkdirSync(this.root, { recursive: true });
  }

  _resolveKey(key) {
    if (typeof key !== 'string' || key.length === 0 || key.includes('\0')) {
      throw new Error('FsR2: invalid object key');
    }
    const target = resolve(this.root, key);
    if (target === this.root || !target.startsWith(this.root + sep)) {
      throw new Error(`FsR2: key escapes storage root: ${key}`);
    }
    return target;
  }

  async put(key, value) {
    const target = this._resolveKey(key);
    const dir = dirname(target);
    await mkdir(dir, { recursive: true });

    let buf;
    if (Buffer.isBuffer(value)) buf = value;
    else if (value instanceof Uint8Array) buf = Buffer.from(value.buffer, value.byteOffset, value.byteLength);
    else if (value instanceof ArrayBuffer) buf = Buffer.from(value);
    else if (typeof value === 'string') buf = Buffer.from(value, 'utf8');
    else throw new TypeError('FsR2: unsupported value type');

    const tmp = `${target}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
    try {
      await writeFile(tmp, buf);
      await rename(tmp, target);
    } catch (err) {
      await unlink(tmp).catch(() => {});
      throw err;
    }
    return { key, size: buf.length };
  }

  async get(key) {
    const target = this._resolveKey(key);
    let buf;
    try {
      buf = await readFile(target);
    } catch (err) {
      if (err && err.code === 'ENOENT') return null;
      throw err;
    }
    return {
      key,
      size: buf.length,
      async arrayBuffer() {
        return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
      },
    };
  }
}

export function createFsR2(rootDir) {
  return new FsR2(rootDir);
}
