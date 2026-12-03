import type Database from "better-sqlite3";

export interface StoredSnapshot {
  version: number;
  canonicalHash: string;
  validUntil: string;
  payload: string;
  storedAt: string;
}

export type SaveResult = "stored" | "already_stored";

export class SnapshotConflict extends Error {
  readonly version: number;

  constructor(version: number) {
    super("snapshot_conflict");
    this.name = "SnapshotConflict";
    this.version = version;
  }
}

interface SnapshotRow {
  version: number;
  canonical_hash: string;
  valid_until: string;
  payload: string;
  stored_at: string;
}

export function findSnapshot(db: Database.Database, version: number): StoredSnapshot | undefined {
  const row = db
    .prepare<[number], SnapshotRow>(
      `SELECT version, canonical_hash, valid_until, payload, stored_at
       FROM registry_snapshots
       WHERE version = ?`,
    )
    .get(version);
  if (!row) {
    return undefined;
  }
  return {
    version: row.version,
    canonicalHash: row.canonical_hash,
    validUntil: row.valid_until,
    payload: row.payload,
    storedAt: row.stored_at,
  };
}

export function saveSnapshot(db: Database.Database, snapshot: StoredSnapshot): SaveResult {
  const existing = findSnapshot(db, snapshot.version);
  if (existing) {
    if (existing.canonicalHash === snapshot.canonicalHash) {
      return "already_stored";
    }
    throw new SnapshotConflict(snapshot.version);
  }
  db.prepare(
    `INSERT INTO registry_snapshots
       (version, canonical_hash, valid_until, payload, stored_at)
     VALUES (?, ?, ?, ?, ?)`,
  ).run(
    snapshot.version,
    snapshot.canonicalHash,
    snapshot.validUntil,
    snapshot.payload,
    snapshot.storedAt,
  );
  return "stored";
}
