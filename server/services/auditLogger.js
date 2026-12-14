import { decryptAuditPayload, encryptAuditPayload, sha256Hex } from './crypto.js';

const GENESIS_HASH = '0'.repeat(64);

function getPayloadColumn(db) {
  const cols = db.prepare(`PRAGMA table_info(audit_logs)`).all();
  const names = new Set(cols.map((c) => c.name));
  if (names.has('encrypted_payload')) return 'encrypted_payload';
  if (names.has('payload_json')) return 'payload_json';
  return 'encrypted_payload';
}

function canonicalHash(previousHash, userId, queryId, action, payloadStr, timestamp, spaced = false) {
  const arr = [previousHash, userId, queryId, action, payloadStr, timestamp];
  const canonical = spaced ? JSON.stringify(arr).replace(/,/g, ', ') : JSON.stringify(arr);
  return sha256Hex(canonical);
}

export function appendAuditLog(db, input) {
  const col = getPayloadColumn(db);
  const latest = db.prepare(`SELECT current_hash FROM audit_logs ORDER BY id DESC LIMIT 1`).get();

  const previousHash = latest?.current_hash || GENESIS_HASH;
  const userId = input.userId ?? null;
  const queryId = input.queryId ?? null;
  const timestamp = new Date().toISOString();
  const encryptedPayload = encryptAuditPayload(input.details ?? {});
  const currentHash = canonicalHash(previousHash, userId, queryId, input.action, encryptedPayload, timestamp);

  const info = db
    .prepare(
      `INSERT INTO audit_logs (user_id, query_id, action, ${col}, timestamp, previous_hash, current_hash)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    )
    .run(userId, queryId, input.action, encryptedPayload, timestamp, previousHash, currentHash);

  return {
    id: Number(info.lastInsertRowid),
    previousHash,
    currentHash,
    timestamp,
  };
}

export function verifyAuditHashChain(db) {
  const col = getPayloadColumn(db);
  const rows = db
    .prepare(
      `SELECT id, user_id, query_id, action, ${col} AS payload, timestamp, previous_hash, current_hash
       FROM audit_logs
       ORDER BY id ASC`
    )
    .all();

  let expectedPrev = GENESIS_HASH;
  let verifiedRecords = 0;

  for (const row of rows) {
    if (row.previous_hash !== expectedPrev) {
      const msg = `Previous hash mismatch at audit record #${row.id}.`;
      return {
        valid: false,
        totalRecords: rows.length,
        verifiedRecords,
        brokenLogId: row.id,
        failureReason: msg,
        reason: msg,
        checkedAt: new Date().toISOString(),
      };
    }

    const expectedCompact = canonicalHash(
      row.previous_hash,
      row.user_id,
      row.query_id,
      row.action,
      row.payload,
      row.timestamp,
      false
    );
    const expectedSpaced = canonicalHash(
      row.previous_hash,
      row.user_id,
      row.query_id,
      row.action,
      row.payload,
      row.timestamp,
      true
    );

    if (row.current_hash !== expectedCompact && row.current_hash !== expectedSpaced) {
      const msg = `SHA-256 digest mismatch detected at audit record #${row.id}.`;
      return {
        valid: false,
        totalRecords: rows.length,
        verifiedRecords,
        brokenLogId: row.id,
        failureReason: msg,
        reason: msg,
        checkedAt: new Date().toISOString(),
      };
    }

    expectedPrev = row.current_hash;
    verifiedRecords += 1;
  }

  return {
    valid: true,
    totalRecords: rows.length,
    verifiedRecords,
    brokenLogId: null,
    failureReason: null,
    reason: 'All SHA-256 audit links verified.',
    checkedAt: new Date().toISOString(),
  };
}

export function getSanitizedAuditLogs(db, limit = 100) {
  const col = getPayloadColumn(db);
  const rows = db
    .prepare(
      `SELECT a.id, a.user_id, u.email AS user_email, u.full_name AS user_name,
              a.query_id, a.action, a.${col} AS payload, a.timestamp,
              a.previous_hash, a.current_hash
       FROM audit_logs a
       LEFT JOIN users u ON u.id = a.user_id
       ORDER BY a.id DESC
       LIMIT ?`
    )
    .all(limit);

  return rows.map((row) => {
    const rawEnv = String(row.payload || '');
    const decrypted = decryptAuditPayload(rawEnv);
    const parts = rawEnv.split('$');
    const preview =
      parts.length === 4
        ? `${parts[0]}:${parts[1].slice(0, 10)}…:${parts[3].slice(0, 12)}…`
        : 'encrypted-envelope';

    const summary = {};
    if (decrypted) {
      for (const [key, value] of Object.entries(decrypted)) {
        if (!/pass|secret|token|result|noisy/i.test(key)) {
          summary[key] = value;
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
      outcome: typeof summary.outcome === 'string' ? summary.outcome : 'Logged',
      timestamp: row.timestamp,
      previousHash: row.previous_hash,
      currentHash: row.current_hash,
      encryptedEnvelopePreview: preview,
      summary,
    };
  });
}
