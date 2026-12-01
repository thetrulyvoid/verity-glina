import Database from "better-sqlite3";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";

export function openDatabase(databasePath: string): Database.Database {
  if (databasePath !== ":memory:") {
    mkdirSync(dirname(databasePath), { recursive: true });
  }
  const db = new Database(databasePath);
  db.pragma("foreign_keys = ON");
  if (databasePath !== ":memory:") {
    db.pragma("journal_mode = WAL");
  }
  db.exec(`
    CREATE TABLE IF NOT EXISTS registry_snapshots (
      version INTEGER PRIMARY KEY,
      canonical_hash TEXT NOT NULL,
      valid_until TEXT NOT NULL,
      payload TEXT NOT NULL,
      stored_at TEXT NOT NULL
    );
  `);
  return db;
}
