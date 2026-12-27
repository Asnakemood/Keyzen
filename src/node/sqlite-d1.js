// @license AGPL-3.0-only
// Cloudflare D1-compatible adapter backed by Node 22's built-in `node:sqlite`.
//
// Only implements the D1 surface Keyzen uses: prepare().bind().first()/all()/run()
// and atomic batch(). Migrations from ./migrations/*.sql are applied once on
// startup in lexicographical order inside a local transaction.

import { DatabaseSync } from 'node:sqlite';
import { mkdirSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

const SELECT_LIKE_RE = /^\s*(SELECT|PRAGMA|WITH)\b/i;

function normalizeArg(value) {
  return value === undefined ? null : value;
}

class SqlitePreparedStatement {
  constructor(db, sql, args = []) {
    this._db = db;
    this._sql = sql;
    this._stmt = db.prepare(sql);
    this._args = args;
  }

  bind(...args) {
    const next = Object.create(SqlitePreparedStatement.prototype);
    next._db = this._db;
    next._sql = this._sql;
    next._stmt = this._stmt;
    next._args = args.map(normalizeArg);
    return next;
  }

  async first(colName) {
    const row = this._stmt.get(...this._args);
    if (row === undefined) return null;
    if (colName !== undefined) return row[colName] ?? null;
    return { ...row };
  }

  async all() {
    const rows = this._stmt.all(...this._args).map((r) => ({ ...r }));
    return { results: rows, success: true };
  }

  async run() {
    const info = this._stmt.run(...this._args);
    return {
      success: true,
      meta: {
        changes: Number(info.changes ?? 0),
        last_row_id: Number(info.lastInsertRowid ?? 0),
      },
    };
  }

  _execSync() {
    if (SELECT_LIKE_RE.test(this._sql)) {
      const rows = this._stmt.all(...this._args).map((r) => ({ ...r }));
      return { results: rows, success: true };
    }
    const info = this._stmt.run(...this._args);
    return {
      success: true,
      results: [],
      meta: {
        changes: Number(info.changes ?? 0),
        last_row_id: Number(info.lastInsertRowid ?? 0),
      },
    };
  }
}

export class SqliteD1 {
  /**
   * @param {object} opts
   * @param {string} opts.dbPath         file path or ':memory:'
   * @param {string} [opts.migrationsDir] directory containing *.sql migrations
   */
  constructor({ dbPath, migrationsDir } = {}) {
    if (!dbPath) throw new Error('SqliteD1: dbPath is required');
    if (dbPath !== ':memory:') {
      mkdirSync(dirname(dbPath), { recursive: true });
    }
    this._db = new DatabaseSync(dbPath);
    this._db.exec('PRAGMA foreign_keys = ON;');
    if (dbPath !== ':memory:') {
      this._db.exec('PRAGMA journal_mode = WAL;');
      this._db.exec('PRAGMA synchronous = NORMAL;');
      this._db.exec('PRAGMA busy_timeout = 5000;');
    }
    if (migrationsDir) {
      this.migrate(migrationsDir);
    }
  }

  /** Apply any unapplied *.sql migrations in lexicographical order. */
  migrate(migrationsDir) {
    this._db.exec(`
      CREATE TABLE IF NOT EXISTS _keyzen_migrations (
        name       TEXT PRIMARY KEY,
        applied_at INTEGER NOT NULL
      );
    `);

    const applied = new Set(
      this._db
        .prepare('SELECT name FROM _keyzen_migrations')
        .all()
        .map((r) => r.name)
    );

    const files = readdirSync(migrationsDir)
      .filter((f) => f.endsWith('.sql'))
      .sort();

    const record = this._db.prepare(
      'INSERT INTO _keyzen_migrations (name, applied_at) VALUES (?1, ?2)'
    );

    for (const file of files) {
      if (applied.has(file)) continue;
      const sql = readFileSync(join(migrationsDir, file), 'utf8');
      this._db.exec('BEGIN IMMEDIATE');
      try {
        this._db.exec(sql);
        record.run(file, Math.floor(Date.now() / 1000));
        this._db.exec('COMMIT');
      } catch (err) {
        try {
          this._db.exec('ROLLBACK');
        } catch {
          // already rolled back
        }
        throw new Error(`migration ${file} failed: ${err.message}`, { cause: err });
      }
    }
  }

  prepare(sql) {
    return new SqlitePreparedStatement(this._db, sql);
  }

  async batch(stmts) {
    if (!Array.isArray(stmts) || stmts.length === 0) return [];
    this._db.exec('BEGIN IMMEDIATE');
    try {
      const out = [];
      for (const s of stmts) {
        out.push(s._execSync());
      }
      this._db.exec('COMMIT');
      return out;
    } catch (err) {
      try {
        this._db.exec('ROLLBACK');
      } catch {
        // already rolled back
      }
      throw err;
    }
  }

  ping() {
    const row = this._db.prepare('SELECT 1 AS ok').get();
    return Boolean(row && row.ok === 1);
  }

  close() {
    this._db.close();
  }
}

export function openSqliteD1(opts) {
  return new SqliteD1(opts);
}
