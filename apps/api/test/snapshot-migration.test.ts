import Database from "better-sqlite3";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { openDatabase } from "../src/db.js";
import { findLatestSnapshot } from "../src/snapshots.js";

describe("registry snapshot migration", () => {
  it("reads a snapshot stored before the revoked columns existed", () => {
    const dir = mkdtempSync(join(tmpdir(), "verity-db-"));
    const path = join(dir, "old.db");
    const legacy = new Database(path);
    legacy.exec(`
      CREATE TABLE registry_snapshots (
        version INTEGER PRIMARY KEY,
        canonical_hash TEXT NOT NULL,
        valid_until TEXT NOT NULL,
        payload TEXT NOT NULL,
        stored_at TEXT NOT NULL
      );
    `);
    legacy
      .prepare(
        `INSERT INTO registry_snapshots
           (version, canonical_hash, valid_until, payload, stored_at)
         VALUES (1, '0xabc', '2027-01-01T00:00:00.000Z', '{}', '2026-01-01T00:00:00.000Z')`,
      )
      .run();
    legacy.close();

    const db = openDatabase(path);
    const latest = findLatestSnapshot(db);
    db.close();

    expect(latest?.version).toBe(1);
    expect(latest?.revoked).toBe(false);
    expect(latest?.revokeReason).toBeNull();
  });
});
