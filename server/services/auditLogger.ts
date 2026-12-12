import type { DatabaseSync } from 'node:sqlite';
import { decryptAuditPayload, encryptAuditPayload, sha256Hex } from './crypto.ts';

const GENESIS_HASH = '0'.repeat(64);

export interface AuditInput {
  userId: number | null;
  queryId?: number | null;
  action: string;
  details: Record<string, unknown>;
}

export function computeRecordHash(fields: {
  previousHash: string;
  userId: number | null;
  queryId: number | null;
  action: string;
  encryptedPayload: string;
  timestamp: string;
}): string {
  const canonical = JSON.stringify([
    fields.previousHash,
    fields.userId ?? null,
    fields.queryId ?? null,
    fields.action,
    fields.encryptedPayload,
    fields.timestamp,
  ]);
  return sha256Hex(canonical);
}

export function appendAuditLog(db: DatabaseSync, input: AuditInput): {
  id: number;
  previousHash: string;
  currentHash: string;
  timestamp: string;
} {
  const latest = db
    .prepare(`SELECT current_hash FROM audit_logs ORDER BY id DESC LIMIT 1`)
    .get() as { current_hash: string } | undefined;

  const previousHash = latest?.current_hash || GENESIS_HASH;
  const timestamp = new Date().toISOString();
  const encryptedPayload = encryptAuditPayload(input.details);
  const queryId = input.queryId ?? null;

  const currentHash = computeRecordHash({
    previousHash,
    userId: input.userId,
    queryId,
    action: input.action,
    encryptedPayload,
    timestamp,
  });

  const info = db
    .prepare(
      `INSERT INTO audit_logs (user_id, query_id, action, encrypted_payload, timestamp, previous_hash, current_hash)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    )
    .run(input.userId, queryId, input.action, encryptedPayload, timestamp, previousHash, currentHash);

  return {
    id: Number(info.lastInsertRowid),
    previousHash,
    currentHash,
    timestamp,
  };
}

export function verifyAuditHashChain(db: DatabaseSync): {
  valid: boolean;
  totalRecords: number;
  verifiedRecords: number;
  brokenLogId: number | null;
  failureReason: string | null;
  checkedAt: string;
} {
  const rows = db
    .prepare(
      `SELECT id, user_id, query_id, action, encrypted_payload, timestamp, previous_hash, current_hash
       FROM audit_logs
       ORDER BY id ASC`
    )
    .all() as Array<{
    id: number;
    user_id: number | null;
    query_id: number | null;
    action: string;
    encrypted_payload: string;
    timestamp: string;
    previous_hash: string;
    current_hash: string;
  }>;

  let expectedPrev = GENESIS_HASH;
  let verifiedRecords = 0;

  for (const row of rows) {
    if (row.previous_hash !== expectedPrev) {
      return {
        valid: false,
        totalRecords: rows.length,
        verifiedRecords,
        brokenLogId: row.id,
        failureReason: `Previous hash mismatch at audit record #${row.id}.`,
        checkedAt: new Date().toISOString(),
      };
    }

    const expectedCurrent = computeRecordHash({
      previousHash: row.previous_hash,
      userId: row.user_id,
      queryId: row.query_id,
      action: row.action,
      encryptedPayload: row.encrypted_payload,
      timestamp: row.timestamp,
    });

    if (row.current_hash !== expectedCurrent) {
      return {
        valid: false,
        totalRecords: rows.length,
        verifiedRecords,
        brokenLogId: row.id,
        failureReason: `SHA-256 digest mismatch detected at audit record #${row.id}.`,
        checkedAt: new Date().toISOString(),
      };
    }

    expectedPrev = row.current_hash;
    verifiedRecords++;
  }

  return {
    valid: true,
    totalRecords: rows.length,
    verifiedRecords,
    brokenLogId: null,
    failureReason: null,
    checkedAt: new Date().toISOString(),
  };
}

export function getSanitizedAuditLogs(db: DatabaseSync, limit = 100) {
  const rows = db
    .prepare(
      `SELECT a.id, a.user_id, u.email as user_email, u.full_name as user_name,
              a.query_id, a.action, a.encrypted_payload, a.timestamp, a.previous_hash, a.current_hash
       FROM audit_logs a
       LEFT JOIN users u ON u.id = a.user_id
       ORDER BY a.id DESC
       LIMIT ?`
    )
    .all(limit) as Array<{
    id: number;
    user_id: number | null;
    user_email: string | null;
    user_name: string | null;
    query_id: number | null;
    action: string;
    encrypted_payload: string;
    timestamp: string;
    previous_hash: string;
    current_hash: string;
  }>;

  return rows.map((row) => {
    const decrypted = decryptAuditPayload(row.encrypted_payload);
    const envelopeParts = row.encrypted_payload.split('$');
    const preview =
      envelopeParts.length === 4
        ? `aes256gcm:${envelopeParts[1].slice(0, 10)}…:${envelopeParts[3].slice(0, 12)}…`
        : 'encrypted-envelope';

    const safeSummary: Record<string, unknown> = {};
    if (decrypted) {
      for (const [k, v] of Object.entries(decrypted)) {
        if (!/pass|secret|token|result|noisy/i.test(k)) {
          safeSummary[k] = v;
        }
      }
    }

    return {
      id: row.id,
      userId: row.user_id,
      userEmail: row.user_email,
      userName: row.user_name,
      queryId: row.query_id,
      action: row.action,
      timestamp: row.timestamp,
      previousHash: row.previous_hash,
      currentHash: row.current_hash,
      encryptedEnvelopePreview: preview,
      summary: safeSummary,
    };
  });
}
