import { getDb } from '../db.js';
import { sha256Hex } from '../services/crypto.js';

export function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required. Sign in to continue.' });
    return;
  }

  const rawToken = header.slice('Bearer '.length).trim();
  if (!rawToken) {
    res.status(401).json({ error: 'Invalid authorization token.' });
    return;
  }

  const db = getDb();
  const tokenHash = sha256Hex(rawToken);
  const row = db
    .prepare(
      `SELECT s.id AS session_id, s.expires_at, s.revoked_at,
              u.id AS user_id, u.username, u.email, u.full_name, u.is_active,
              u.branch_id, b.name AS branch_name, b.code AS branch_code, b.deleted_at AS branch_deleted_at,
              r.name AS role_name
       FROM user_sessions s
       INNER JOIN users u ON u.id = s.user_id
       INNER JOIN roles r ON r.id = u.role_id
       INNER JOIN branches b ON b.id = u.branch_id
       WHERE s.token_hash = ?`
    )
    .get(tokenHash);

  if (!row) {
    res.status(401).json({ error: 'Session not recognized. Please sign in again.' });
    return;
  }
  if (row.revoked_at) {
    res.status(401).json({ error: 'Session has been revoked. Please sign in again.' });
    return;
  }
  if (row.branch_deleted_at) {
    res.status(403).json({ error: 'This branch has been deleted by an administrator.' });
    return;
  }

  const expiresMs = Date.parse(row.expires_at);
  if (!Number.isFinite(expiresMs) || expiresMs <= Date.now()) {
    db.prepare(`UPDATE user_sessions SET revoked_at = datetime('now') WHERE id = ?`).run(row.session_id);
    res.status(401).json({ error: 'Session expired. Please sign in again.' });
    return;
  }
  if (!row.is_active) {
    res.status(403).json({ error: 'Account has been deactivated by an administrator.' });
    return;
  }

  req.auth = {
    id: row.user_id,
    username: row.username || row.email.split('@')[0],
    email: row.email,
    fullName: row.full_name,
    role: row.role_name,
    branchId: row.branch_id,
    branchName: row.branch_name,
    branchCode: row.branch_code,
    sessionId: row.session_id,
  };
  next();
}

export function requireAdmin(req, res, next) {
  if (!req.auth || req.auth.role !== 'Admin') {
    res.status(403).json({ error: 'Administrator privileges required for this action.' });
    return;
  }
  next();
}
