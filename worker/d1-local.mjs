/**
 * Minimal Cloudflare D1-compatible adapter backed by Node's built-in `node:sqlite` (`DatabaseSync`).
 * Used for local development, offline verification, and end-to-end automated tests.
 *
 * Rev 4 (closes Astra L3 + Opus I-1): ALL operations (`exec`, `batch`, `first`, `all`, `run`) share
 * ONE unified FIFO Promise queue so single-statement operations can NEVER interleave inside an open
 * `BEGIN IMMEDIATE ... COMMIT` transaction on the underlying SQLite connection.
 */

import { DatabaseSync } from "node:sqlite";

function normalizeArg(v) {
  if (v === undefined) return null;
  if (typeof v === "boolean") return v ? 1 : 0;
  return v;
}

class LocalD1Statement {
  constructor(dbAdapter, sql, params = []) {
    this._adapter = dbAdapter;
    this._sql = sql;
    this._params = params;
  }

  bind(...args) {
    return new LocalD1Statement(this._adapter, this._sql, args.map(normalizeArg));
  }

  _firstSync() {
    const stmt = this._adapter._raw.prepare(this._sql);
    const row = stmt.get(...this._params);
    return row === undefined ? null : { ...row };
  }

  _allSync() {
    const stmt = this._adapter._raw.prepare(this._sql);
    const rows = stmt.all(...this._params).map((r) => ({ ...r }));
    return { success: true, results: rows, meta: { changes: 0 } };
  }

  _runSync() {
    const stmt = this._adapter._raw.prepare(this._sql);
    const info = stmt.run(...this._params);
    return {
      success: true,
      results: [],
      meta: {
        changes: Number(info.changes ?? 0),
        last_row_id: Number(info.lastInsertRowid ?? 0),
      },
    };
  }

  first(colName) {
    return this._adapter._enqueue(() => {
      const row = this._firstSync();
      if (row === null) return null;
      return colName ? row[colName] : row;
    });
  }

  all() {
    return this._adapter._enqueue(() => this._allSync());
  }

  run() {
    return this._adapter._enqueue(() => this._runSync());
  }
}

export class LocalD1Database {
  constructor(path = ":memory:") {
    this._raw = new DatabaseSync(path);
    this._raw.exec("PRAGMA foreign_keys = ON;");
    this._opTail = Promise.resolve();
  }

  _enqueue(fn) {
    const run = this._opTail.then(fn, fn);
    this._opTail = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }

  prepare(sql) {
    return new LocalD1Statement(this, sql);
  }

  exec(sql) {
    return this._enqueue(() => {
      this._raw.exec(sql);
      return { count: 1 };
    });
  }

  batch(statements) {
    return this._enqueue(() => {
      const results = [];
      this._raw.exec("BEGIN IMMEDIATE;");
      try {
        for (const st of statements) {
          const upper = st._sql.trimStart().toUpperCase();
          if (upper.startsWith("SELECT") || upper.startsWith("PRAGMA")) {
            results.push(st._allSync());
          } else {
            results.push(st._runSync());
          }
        }
        this._raw.exec("COMMIT;");
        return results;
      } catch (err) {
        try {
          this._raw.exec("ROLLBACK;");
        } catch {
          // ignore if already rolled back
        }
        throw err;
      }
    });
  }

  close() {
    this._raw.close();
  }
}
