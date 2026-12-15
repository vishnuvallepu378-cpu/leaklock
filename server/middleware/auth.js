import { getDb } from '../db.js';
import { sha256Hex } from '../services/crypto.js';

const ADMIN_ROLES = new Set(['Admin', 'Super Admin', 'Branch Admin']);

export function isAdminRole(role) {
  return ADMIN_ROLES.has(role);
}

export function isSuperAdminAuth(auth) {
  if (!auth) return false;
  return (
    auth.role === 'Super Admin' ||
    (isAdminRole(auth.role) && (auth.branchId === 1 || auth.branchCode === 'main'))
  );
}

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
              COALESCE(u.account_status, 'Active') AS account_status,
              u.suspended_until AS user_suspended_until,
              u.deleted_at AS user_deleted_at,
              u.branch_id, b.name AS branch_name, b.code AS branch_code,
              b.deleted_at AS branch_deleted_at, COALESCE(b.is_active, 1) AS branch_is_active,
              COALESCE(b.status, 'Active') AS branch_status,
              b.suspended_until AS branch_suspended_until,
              COALESCE(b.db_access_enabled, 1) AS db_access_enabled,
              COALESCE(b.api_credentials_revoked, 0) AS api_credentials_revoked,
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
  if (row.user_deleted_at || row.account_status === 'Deleted') {
    res.status(403).json({ lockedOut: true, error: 'Your administrator or user account has been permanently removed.' });
    return;
  }
  if (row.branch_deleted_at) {
    res.status(403).json({ lockedOut: true, error: 'This branch has been deleted by an administrator.' });
    return;
  }
  if (row.branch_status === 'Suspended') {
    const untilMs = row.branch_suspended_until ? Date.parse(row.branch_suspended_until) : NaN;
    if (Number.isFinite(untilMs) && untilMs <= Date.now()) {
      db.prepare(
        `UPDATE branches SET is_active = 1, status = 'Active', db_access_enabled = 1, suspended_until = NULL, status_reason = NULL, updated_at = datetime('now') WHERE id = ?`
      ).run(row.branch_id);
    } else {
      res.status(403).json({ lockedOut: true, error: 'This branch is temporarily suspended by the Main Administrator.' });
      return;
    }
  } else if (row.branch_status === 'Blocked' || !row.branch_is_active) {
    res.status(403).json({ lockedOut: true, error: 'This branch has been blocked by the Main Administrator.' });
    return;
  }

  const expiresMs = Date.parse(row.expires_at);
  if (!Number.isFinite(expiresMs) || expiresMs <= Date.now()) {
    db.prepare(`UPDATE user_sessions SET revoked_at = datetime('now') WHERE id = ?`).run(row.session_id);
    res.status(401).json({ error: 'Session expired. Please sign in again.' });
    return;
  }
  if (row.account_status === 'Suspended') {
    const untilMs = row.user_suspended_until ? Date.parse(row.user_suspended_until) : NaN;
    if (Number.isFinite(untilMs) && untilMs <= Date.now()) {
      db.prepare(
        `UPDATE users SET is_active = 1, account_status = 'Active', blocked_by_super_admin = 0, suspended_until = NULL, status_reason = NULL, updated_at = datetime('now') WHERE id = ?`
      ).run(row.user_id);
    } else {
      res.status(403).json({ lockedOut: true, error: 'Your account is temporarily suspended by the Main Administrator.' });
      return;
    }
  } else if (row.account_status === 'Blocked' || !row.is_active) {
    res.status(403).json({ lockedOut: true, error: 'Your account has been blocked or deactivated by an administrator.' });
    return;
  }

  req.auth = {
    id: row.user_id,
    username: row.username || row.email.split('@')[0],
    email: row.email,
    fullName: row.full_name,
    role: row.role_name,
    isAdmin: isAdminRole(row.role_name),
    isSuperAdmin:
      row.role_name === 'Super Admin' ||
      (isAdminRole(row.role_name) && (row.branch_id === 1 || row.branch_code === 'main')),
    branchId: row.branch_id,
    branchName: row.branch_name,
    branchCode: row.branch_code,
    sessionId: row.session_id,
  };
  next();
}

export function resolveTargetBranchId(req, res, db) {
  const raw =
    req.query?.branchId ??
    req.headers['x-leaklock-branch-id'] ??
    (req.body && typeof req.body === 'object' ? req.body.branchId : undefined);

  if (raw === undefined || raw === null || String(raw).trim() === '') {
    const own = db
      .prepare(
        `SELECT id, name, code, COALESCE(is_active, 1) AS isActive,
                COALESCE(status, 'Active') AS status,
                COALESCE(db_access_enabled, 1) AS dbAccessEnabled,
                COALESCE(api_credentials_revoked, 0) AS apiCredentialsRevoked
         FROM branches WHERE id = ? AND deleted_at IS NULL`
      )
      .get(req.auth.branchId);
    req.targetBranch = own || {
      id: req.auth.branchId,
      name: req.auth.branchName,
      code: req.auth.branchCode,
      isActive: 1,
      status: 'Active',
      dbAccessEnabled: 1,
      apiCredentialsRevoked: 0,
    };
    return req.auth.branchId;
  }

  const targetId = Number(raw);
  if (!Number.isInteger(targetId) || targetId <= 0) {
    res.status(400).json({ error: 'Invalid target branch ID.' });
    return null;
  }

  if (targetId !== req.auth.branchId && !isSuperAdminAuth(req.auth)) {
    res.status(403).json({
      error: 'Cross-branch access denied. Only Main Branch Admins and Super Admins can access other branches.',
    });
    return null;
  }

  const branch = db
    .prepare(
      `SELECT id, name, code, COALESCE(is_active, 1) AS isActive,
              COALESCE(status, 'Active') AS status,
              COALESCE(db_access_enabled, 1) AS dbAccessEnabled,
              COALESCE(api_credentials_revoked, 0) AS apiCredentialsRevoked
       FROM branches WHERE id = ? AND deleted_at IS NULL`
    )
    .get(targetId);

  if (!branch) {
    res.status(404).json({ error: 'Target branch not found or has been deleted.' });
    return null;
  }

  req.targetBranch = branch;
  return branch.id;
}

export function ensureBranchDbAccess(req, res, db, branchId) {
  const row = db
    .prepare(
      `SELECT id, name, COALESCE(is_active, 1) AS isActive,
              COALESCE(status, 'Active') AS status,
              COALESCE(db_access_enabled, 1) AS dbAccessEnabled,
              COALESCE(api_credentials_revoked, 0) AS apiCredentialsRevoked
       FROM branches WHERE id = ? AND deleted_at IS NULL`
    )
    .get(branchId);
  if (!row) {
    res.status(404).json({ error: 'Branch database target not found.' });
    return false;
  }
  if (!row.dbAccessEnabled) {
    res.status(403).json({
      error: `Database access for "${row.name}" is currently disabled by the Super Administrator.`,
    });
    return false;
  }
  if (row.apiCredentialsRevoked) {
    res.status(403).json({
      error: `API and database credentials for "${row.name}" were revoked by the Super Administrator. Rotate credentials to restore access.`,
    });
    return false;
  }
  if ((!row.isActive || row.status !== 'Active') && !isSuperAdminAuth(req.auth)) {
    res.status(403).json({
      error: `Branch "${row.name}" is currently ${row.status || 'Blocked'}.`,
    });
    return false;
  }
  return true;
}

export function requireAdmin(req, res, next) {
  if (!req.auth || !isAdminRole(req.auth.role)) {
    res.status(403).json({ error: 'Administrator privileges required for this action.' });
    return;
  }
  next();
}

export function requireSuperAdmin(req, res, next) {
  if (!req.auth || !isSuperAdminAuth(req.auth)) {
    res.status(403).json({ error: 'Super Administrator privileges required for cross-branch management.' });
    return;
  }
  next();
}
