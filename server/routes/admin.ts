import { Router, type Request, type Response } from 'express';
import { getDb } from '../db.ts';
import { requireAdmin, requireAuth, type AuthRequest } from '../middleware/auth.ts';
import { appendAuditLog, getSanitizedAuditLogs, verifyAuditHashChain } from '../services/auditLogger.ts';
import { hashPassword } from '../services/crypto.ts';

const router = Router();
router.use(requireAuth, requireAdmin);

router.get('/overview', (_req: AuthRequest, res: Response) => {
  const db = getDb();

  const userStats = db
    .prepare(
      `SELECT COUNT(*) as totalUsers,
              COALESCE(SUM(CASE WHEN is_active = 1 THEN 1 ELSE 0 END), 0) as activeUsers
       FROM users`
    )
    .get() as { totalUsers: number; activeUsers: number };

  const queryStats = db
    .prepare(
      `SELECT COUNT(*) as totalQueries,
              COALESCE(SUM(CASE WHEN status = 'Allowed' THEN 1 ELSE 0 END), 0) as allowedQueries,
              COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0) as blockedQueries
       FROM queries
       WHERE deleted_at IS NULL`
    )
    .get() as { totalQueries: number; allowedQueries: number; blockedQueries: number };

  const leakageStats = db
    .prepare(`SELECT COUNT(*) as alertCount FROM leakage_alerts`)
    .get() as { alertCount: number };

  const budgetStats = db
    .prepare(
      `SELECT COALESCE(SUM(total_epsilon), 0) as totalAllocated,
              COALESCE(SUM(used_epsilon), 0) as totalConsumed
       FROM privacy_budgets`
    )
    .get() as { totalAllocated: number; totalConsumed: number };

  const users = db
    .prepare(
      `SELECT u.id, u.full_name as fullName, u.email, r.name as role, u.auth_provider as authProvider,
              u.is_active as isActive, u.email_verified as emailVerified, u.created_at as createdAt,
              pb.total_epsilon as totalEpsilon, pb.used_epsilon as usedEpsilon,
              (SELECT COUNT(*) FROM queries q WHERE q.user_id = u.id AND q.deleted_at IS NULL) as queryCount,
              (SELECT COUNT(*) FROM queries q WHERE q.user_id = u.id AND q.status = 'Blocked' AND q.deleted_at IS NULL) as blockedCount
       FROM users u
       INNER JOIN roles r ON r.id = u.role_id
       LEFT JOIN privacy_budgets pb ON pb.user_id = u.id
       ORDER BY u.id ASC`
    )
    .all();

  const recentActivity = db
    .prepare(
      `SELECT q.id, u.email as userEmail, q.dataset_name as datasetName, q.operation_type as operationType,
              q.target_attribute as targetAttribute, q.status, q.similarity_score as similarityScore,
              q.risk_score as riskScore, q.risk_level as riskLevel, q.epsilon_cost as epsilonCost,
              q.block_reason as blockReason, q.created_at as createdAt
       FROM queries q
       INNER JOIN users u ON u.id = q.user_id
       WHERE q.deleted_at IS NULL
       ORDER BY q.id DESC
       LIMIT 40`
    )
    .all();

  const recentAlerts = db
    .prepare(
      `SELECT a.id, u.email as userEmail, a.query_id as queryId, a.alert_type as alertType,
              a.severity, a.description, a.recommended_action as recommendedAction, a.created_at as createdAt
       FROM leakage_alerts a
       INNER JOIN users u ON u.id = a.user_id
       ORDER BY a.id DESC
       LIMIT 30`
    )
    .all();

  const passcodeRequests = db
    .prepare(
      `SELECT pr.id, pr.user_id as userId, u.email as userEmail, u.full_name as userName, r.name as role,
              pr.reason, pr.created_at as createdAt
       FROM passcode_reset_requests pr
       INNER JOIN users u ON u.id = pr.user_id
       INNER JOIN roles r ON r.id = u.role_id
       WHERE pr.status = 'Pending'
       ORDER BY pr.id DESC
       LIMIT 30`
    )
    .all();

  res.json({
    kpis: {
      totalUsers: userStats.totalUsers,
      activeUsers: userStats.activeUsers,
      totalQueries: queryStats.totalQueries,
      allowedQueries: queryStats.allowedQueries,
      blockedQueries: queryStats.blockedQueries,
      detectedLeakageAttempts: queryStats.blockedQueries,
      totalEpsilonAllocated: Number(budgetStats.totalAllocated.toFixed(2)),
      totalEpsilonConsumed: Number(budgetStats.totalConsumed.toFixed(4)),
      securityAlertCount: leakageStats.alertCount,
    },
    users,
    recentActivity,
    recentAlerts,
    passcodeRequests,
  });
});

router.patch('/users/:id/status', (req: AuthRequest, res: Response) => {
  const targetUserId = Number((req as AuthRequest & { params: { id: string } }).params.id);
  const { isActive } = (req as AuthRequest & { body?: { isActive?: boolean } }).body ?? {};
  if (!Number.isInteger(targetUserId) || targetUserId <= 0 || typeof isActive !== 'boolean') {
    res.status(400).json({ error: 'Valid user ID and boolean isActive are required.' });
    return;
  }
  if (targetUserId === req.auth!.id && !isActive) {
    res.status(400).json({ error: 'Administrators cannot deactivate their own active session account.' });
    return;
  }

  const db = getDb();
  const result = db
    .prepare(`UPDATE users SET is_active = ?, updated_at = datetime('now') WHERE id = ?`)
    .run(isActive ? 1 : 0, targetUserId);
  if (result.changes === 0) {
    res.status(404).json({ error: 'User not found.' });
    return;
  }

  if (!isActive) {
    db.prepare(`UPDATE user_sessions SET revoked_at = datetime('now') WHERE user_id = ? AND revoked_at IS NULL`).run(
      targetUserId
    );
  }

  appendAuditLog(db, {
    userId: req.auth!.id,
    action: isActive ? 'ADMIN_USER_ACTIVATED' : 'ADMIN_USER_DEACTIVATED',
    details: { outcome: 'Updated', targetUserId, ip: req.ip || 'unknown' },
  });

  res.json({ ok: true });
});

router.patch('/users/:id/role', (req: AuthRequest, res: Response) => {
  const targetUserId = Number(req.params.id);
  const { role } = req.body ?? {};
  if (!Number.isInteger(targetUserId) || targetUserId <= 0 || (role !== 'Admin' && role !== 'User')) {
    res.status(400).json({ error: 'Valid user ID and role ("Admin" or "User") are required.' });
    return;
  }
  if (targetUserId === req.auth!.id && role !== 'Admin') {
    res.status(400).json({ error: 'Administrators cannot demote themselves while signed in.' });
    return;
  }

  const db = getDb();
  const roleRow = db.prepare(`SELECT id FROM roles WHERE name = ?`).get(role) as { id: number } | undefined;
  if (!roleRow) {
    res.status(400).json({ error: 'Role not found.' });
    return;
  }

  const result = db
    .prepare(`UPDATE users SET role_id = ?, updated_at = datetime('now') WHERE id = ?`)
    .run(roleRow.id, targetUserId);
  if (result.changes === 0) {
    res.status(404).json({ error: 'User not found.' });
    return;
  }

  appendAuditLog(db, {
    userId: req.auth!.id,
    action: 'ADMIN_ROLE_ASSIGNED',
    details: { outcome: 'Updated', targetUserId, newRole: role, ip: req.ip || 'unknown' },
  });

  res.json({ ok: true });
});

router.patch('/users/:id/budget', (req: AuthRequest, res) => {
  const targetUserId = Number(req.params.id);
  const { totalEpsilon } = req.body ?? {};
  const val = Number(totalEpsilon);
  if (!Number.isInteger(targetUserId) || !Number.isFinite(val) || val < 1 || val > 50) {
    res.status(400).json({ error: 'Total epsilon budget must be between 1.0 and 50.0.' });
    return;
  }

  const db = getDb();
  const current = db
    .prepare(`SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id = ?`)
    .get(targetUserId) as { total_epsilon: number; used_epsilon: number } | undefined;
  if (!current) {
    res.status(404).json({ error: 'Privacy budget record not found.' });
    return;
  }
  if (val < current.used_epsilon) {
    res.status(400).json({ error: `Total budget cannot be less than already consumed epsilon (${current.used_epsilon}).` });
    return;
  }

  db.prepare(`UPDATE privacy_budgets SET total_epsilon = ?, updated_at = datetime('now') WHERE user_id = ?`).run(
    val,
    targetUserId
  );

  appendAuditLog(db, {
    userId: req.auth!.id,
    action: 'ADMIN_PRIVACY_BUDGET_ADJUSTED',
    details: { outcome: 'Updated', targetUserId, newTotalEpsilon: val, ip: req.ip || 'unknown' },
  });

  res.json({ ok: true });
});

router.post('/users/:id/passcode', (req: AuthRequest, res) => {
  const targetUserId = Number(req.params.id);
  const { newPasscode } = req.body ?? {};
  if (!Number.isInteger(targetUserId) || targetUserId <= 0) {
    res.status(400).json({ error: 'Valid user ID is required.' });
    return;
  }
  if (typeof newPasscode !== 'string' || newPasscode.length < 8) {
    res.status(400).json({ error: 'Passcode must be at least 8 characters long.' });
    return;
  }
  if (!/[A-Z]/.test(newPasscode) || !/[a-z]/.test(newPasscode) || !/[0-9]/.test(newPasscode)) {
    res.status(400).json({ error: 'Passcode must contain uppercase, lowercase, and numeric characters.' });
    return;
  }

  const db = getDb();
  const target = db.prepare(`SELECT id, email FROM users WHERE id = ?`).get(targetUserId) as
    | { id: number; email: string }
    | undefined;
  if (!target) {
    res.status(404).json({ error: 'User not found.' });
    return;
  }

  const nextHash = hashPassword(newPasscode);
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(`UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?`).run(
      nextHash,
      targetUserId
    );
    if (targetUserId !== req.auth!.id) {
      db.prepare(`UPDATE user_sessions SET revoked_at = datetime('now') WHERE user_id = ? AND revoked_at IS NULL`).run(
        targetUserId
      );
    }
    db.prepare(
      `UPDATE passcode_reset_requests
       SET status = 'Resolved', resolved_by = ?, resolved_at = datetime('now')
       WHERE user_id = ? AND status = 'Pending'`
    ).run(req.auth!.id, targetUserId);
    appendAuditLog(db, {
      userId: req.auth!.id,
      action: 'ADMIN_USER_PASSCODE_CHANGED',
      details: { outcome: 'Updated', targetUserId, targetEmail: target.email, ip: req.ip || 'unknown' },
    });
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  res.json({ ok: true, message: `Passcode updated for ${target.email}.` });
});

router.post('/passcode-requests/:id/dismiss', (req: AuthRequest, res) => {
  const reqId = Number(req.params.id);
  if (!Number.isInteger(reqId) || reqId <= 0) {
    res.status(400).json({ error: 'Valid request ID is required.' });
    return;
  }
  const db = getDb();
  const result = db
    .prepare(
      `UPDATE passcode_reset_requests
       SET status = 'Dismissed', resolved_by = ?, resolved_at = datetime('now')
       WHERE id = ? AND status = 'Pending'`
    )
    .run(req.auth!.id, reqId);
  if (result.changes === 0) {
    res.status(404).json({ error: 'Pending passcode reset request not found.' });
    return;
  }
  appendAuditLog(db, {
    userId: req.auth!.id,
    action: 'ADMIN_PASSCODE_REQUEST_DISMISSED',
    details: { outcome: 'Dismissed', requestId: reqId, ip: req.ip || 'unknown' },
  });
  res.json({ ok: true });
});

router.get('/settings/admin-passcode', (_req, res) => {
  const db = getDb();
  const row = db
    .prepare(`SELECT updated_at FROM system_settings WHERE setting_key = 'admin_setup_passcode_hash'`)
    .get() as { updated_at: string } | undefined;

  res.json({
    envPasscodeActive: Boolean(process.env.LEAKLOCK_ADMIN_PASSCODE?.trim()),
    dbPasscodeSet: Boolean(row),
    updatedAt: row?.updated_at || null,
  });
});

router.post('/settings/admin-passcode', (req: AuthRequest, res) => {
  const { newPasscode } = req.body ?? {};
  if (typeof newPasscode !== 'string' || newPasscode.trim().length < 8) {
    res.status(400).json({ error: 'Server Admin Passcode must be at least 8 characters long.' });
    return;
  }

  const db = getDb();
  const passcodeHash = hashPassword(newPasscode.trim());
  db.prepare(
    `INSERT INTO system_settings (setting_key, setting_value, updated_at)
     VALUES ('admin_setup_passcode_hash', ?, datetime('now'))
     ON CONFLICT(setting_key) DO UPDATE SET
       setting_value = excluded.setting_value,
       updated_at = datetime('now')`
  ).run(passcodeHash);

  appendAuditLog(db, {
    userId: req.auth!.id,
    action: 'ADMIN_SETUP_PASSCODE_UPDATED',
    details: { outcome: 'Updated', ip: req.ip || 'unknown' },
  });

  res.json({
    ok: true,
    envPasscodeActive: Boolean(process.env.LEAKLOCK_ADMIN_PASSCODE?.trim()),
    dbPasscodeSet: true,
    message: 'Server Admin Passcode updated. The new passcode is now active.',
  });
});

router.get('/audit-logs', (_req: AuthRequest, res) => {
  const db = getDb();
  const logs = getSanitizedAuditLogs(db, 100);
  const verification = verifyAuditHashChain(db);
  res.json({ logs, verification });
});

router.post('/audit-logs/verify', (req: AuthRequest, res) => {
  const db = getDb();
  const verification = verifyAuditHashChain(db);
  appendAuditLog(db, {
    userId: req.auth!.id,
    action: 'AUDIT_INTEGRITY_VERIFICATION',
    details: {
      outcome: verification.valid ? 'Verified' : 'TamperDetected',
      verifiedRecords: verification.verifiedRecords,
      ip: req.ip || 'unknown',
    },
  });
  res.json({ verification });
});

router.get('/report', (req: AuthRequest, res) => {
  const db = getDb();
  const verification = verifyAuditHashChain(db);
  const overview = db
    .prepare(
      `SELECT COUNT(*) as totalQueries,
              COALESCE(SUM(CASE WHEN status = 'Allowed' THEN 1 ELSE 0 END), 0) as allowedQueries,
              COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0) as blockedQueries,
              COALESCE(ROUND(AVG(risk_score), 2), 0) as meanRiskScore
       FROM queries
       WHERE deleted_at IS NULL`
    )
    .get();

  appendAuditLog(db, {
    userId: req.auth!.id,
    action: 'ADMIN_REPORT_EXPORTED',
    details: { outcome: 'Exported', ip: req.ip || 'unknown' },
  });

  res.json({
    generatedAt: new Date().toISOString(),
    system: 'Leak Lock — Differential Privacy & Leakage Detection',
    auditIntegrity: verification,
    metrics: overview,
  });
});

router.get('/queries/history', (req: AuthRequest, res) => {
  const db = getDb();
  let search = String(req.query.search || '').trim();
  const encodedSearch = String(req.query.encodedSearch || '').trim();
  if (encodedSearch && encodedSearch.length <= 2048) {
    try {
      search = Buffer.from(encodedSearch, 'base64').toString('utf8').trim();
    } catch {
      // Keep fallback search
    }
  }
  const status = String(req.query.status || 'ALL').trim();
  const risk = String(req.query.risk || 'ALL').trim();
  const dateFrom = String(req.query.dateFrom || '').trim();
  const dateTo = String(req.query.dateTo || '').trim();
  const page = Math.max(1, Number(req.query.page || 1));
  const pageSize = Math.min(50, Math.max(5, Number(req.query.pageSize || 10)));
  const offset = (page - 1) * pageSize;

  const whereParts = ['q.deleted_at IS NULL'];
  const params: Array<string | number> = [];

  if (search) {
    whereParts.push('(q.query_text LIKE ? OR q.target_attribute LIKE ? OR u.email LIKE ? OR u.full_name LIKE ?)');
    params.push(`%${search}%`, `%${search}%`, `%${search}%`, `%${search}%`);
  }
  if (status === 'Allowed' || status === 'Blocked') {
    whereParts.push('q.status = ?');
    params.push(status);
  }
  if (['Low', 'Medium', 'High', 'Critical'].includes(risk)) {
    whereParts.push('q.risk_level = ?');
    params.push(risk);
  }
  if (dateFrom) {
    whereParts.push('date(q.created_at) >= date(?)');
    params.push(dateFrom);
  }
  if (dateTo) {
    whereParts.push('date(q.created_at) <= date(?)');
    params.push(dateTo);
  }

  const whereSql = whereParts.join(' AND ');

  const countRow = db
    .prepare(
      `SELECT COUNT(*) as total
       FROM queries q
       INNER JOIN users u ON u.id = q.user_id
       WHERE ${whereSql}`
    )
    .get(...params) as { total: number };

  const rows = db
    .prepare(
      `SELECT q.id, q.user_id, u.email as user_email, u.full_name as user_name,
              q.dataset_name, q.query_text, q.operation_type, q.target_attribute, q.filter_predicate,
              q.status, q.block_reason, q.similarity_score, q.risk_score, q.risk_level, q.epsilon_cost,
              q.noisy_result_json, q.recommended_action, q.created_at
       FROM queries q
       INNER JOIN users u ON u.id = q.user_id
       WHERE ${whereSql}
       ORDER BY q.id DESC
       LIMIT ? OFFSET ?`
    )
    .all(...params, pageSize, offset) as Array<Record<string, unknown>>;

  res.json({
    total: countRow.total,
    page,
    pageSize,
    totalPages: Math.max(1, Math.ceil(countRow.total / pageSize)),
    items: rows.map((r) => {
      const isOwnQuery = Number(r.user_id) === req.auth!.id;
      return {
        id: r.id,
        userId: r.user_id,
        userEmail: r.user_email,
        userName: r.user_name,
        datasetName: r.dataset_name,
        queryText: r.query_text,
        operationType: r.operation_type,
        targetAttribute: r.target_attribute,
        filters: JSON.parse(String(r.filter_predicate || '{}')),
        status: r.status,
        blockReason: r.block_reason,
        similarityScore: r.similarity_score,
        riskScore: r.risk_score,
        riskLevel: r.risk_level,
        epsilonCost: r.epsilon_cost,
        dpResult: isOwnQuery && r.noisy_result_json ? JSON.parse(String(r.noisy_result_json)) : null,
        sensitiveResultRedacted: !isOwnQuery && Boolean(r.noisy_result_json),
        recommendedAction: r.recommended_action,
        createdAt: r.created_at,
      };
    }),
  });
});

router.get('/queries/:id', (req: AuthRequest, res) => {
  const queryId = Number(req.params.id);
  if (!Number.isInteger(queryId) || queryId <= 0) {
    res.status(400).json({ error: 'Invalid query ID.' });
    return;
  }

  const db = getDb();
  const row = db
    .prepare(
      `SELECT q.id, q.user_id, u.email as user_email, u.full_name as user_name,
              q.dataset_name, q.query_text, q.operation_type, q.target_attribute, q.filter_predicate,
              q.status, q.block_reason, q.similarity_score, q.risk_score, q.risk_level, q.epsilon_cost,
              q.noisy_result_json, q.recommended_action, q.created_at
       FROM queries q
       INNER JOIN users u ON u.id = q.user_id
       WHERE q.id = ? AND q.deleted_at IS NULL`
    )
    .get(queryId) as Record<string, unknown> | undefined;

  if (!row) {
    res.status(404).json({ error: 'Query not found.' });
    return;
  }

  const isOwnQuery = Number(row.user_id) === req.auth!.id;

  const similarities = db
    .prepare(
      `SELECT qs.compared_query_id,
              CASE WHEN q.deleted_at IS NULL THEN q.query_text ELSE '[Deleted from history by administrator]' END as query_text,
              q.status, qs.lexical_similarity, qs.structural_similarity,
              qs.subset_overlap_score, qs.composite_similarity, qs.differencing_attack_flag
       FROM query_similarity qs
       INNER JOIN queries q ON q.id = qs.compared_query_id
       WHERE qs.query_id = ?
       ORDER BY qs.composite_similarity DESC`
    )
    .all(queryId);

  res.json({
    query: {
      id: row.id,
      userId: row.user_id,
      userEmail: row.user_email,
      userName: row.user_name,
      datasetName: row.dataset_name,
      queryText: row.query_text,
      operationType: row.operation_type,
      targetAttribute: row.target_attribute,
      filters: JSON.parse(String(row.filter_predicate || '{}')),
      status: row.status,
      blockReason: row.block_reason,
      similarityScore: row.similarity_score,
      riskScore: row.risk_score,
      riskLevel: row.risk_level,
      epsilonCost: row.epsilon_cost,
      dpResult: isOwnQuery && row.noisy_result_json ? JSON.parse(String(row.noisy_result_json)) : null,
      sensitiveResultRedacted: !isOwnQuery && Boolean(row.noisy_result_json),
      recommendedAction: row.recommended_action,
      createdAt: row.created_at,
    },
    similarities,
  });
});

function handleDeleteSingleQuery(req: AuthRequest, res: import('express').Response) {
  const queryId = Number(req.params.id);
  if (!Number.isInteger(queryId) || queryId <= 0) {
    res.status(400).json({ error: 'Invalid query ID.' });
    return;
  }

  const db = getDb();
  const row = db
    .prepare(`SELECT id, user_id, status FROM queries WHERE id = ? AND deleted_at IS NULL`)
    .get(queryId) as { id: number; user_id: number; status: string } | undefined;

  if (!row) {
    res.status(404).json({ error: 'Query history record not found.' });
    return;
  }

  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `UPDATE queries
       SET deleted_at = datetime('now'), deleted_by = ?, noisy_result_json = NULL
       WHERE id = ? AND deleted_at IS NULL`
    ).run(req.auth!.id, queryId);

    db.prepare(`DELETE FROM query_history WHERE query_id = ?`).run(queryId);

    appendAuditLog(db, {
      userId: req.auth!.id,
      queryId,
      action: 'ADMIN_QUERY_HISTORY_DELETED',
      details: {
        outcome: 'Deleted',
        targetUserId: row.user_id,
        previousStatus: row.status,
        ip: req.ip || 'unknown',
      },
    });
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  res.json({ ok: true, deletedId: queryId });
}

router.delete('/queries/:id', handleDeleteSingleQuery);
router.post('/queries/:id/delete', handleDeleteSingleQuery);

router.post('/queries/delete-batch', (req: AuthRequest, res) => {
  const { ids } = req.body ?? {};
  if (!Array.isArray(ids) || ids.length === 0 || ids.length > 100) {
    res.status(400).json({ error: 'Provide between 1 and 100 query IDs to delete.' });
    return;
  }

  const normalizedIds = Array.from(
    new Set(ids.map((val) => Number(val)).filter((n) => Number.isInteger(n) && n > 0))
  );
  if (normalizedIds.length === 0 || normalizedIds.length !== ids.length) {
    res.status(400).json({ error: 'All query IDs must be valid positive integers.' });
    return;
  }

  const db = getDb();
  const placeholders = normalizedIds.map(() => '?').join(', ');
  const existing = db
    .prepare(`SELECT id FROM queries WHERE id IN (${placeholders}) AND deleted_at IS NULL`)
    .all(...normalizedIds) as Array<{ id: number }>;

  if (existing.length === 0) {
    res.status(404).json({ error: 'No matching active query history records found.' });
    return;
  }

  const activeIds = existing.map((r) => r.id);
  const activePlaceholders = activeIds.map(() => '?').join(', ');

  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `UPDATE queries
       SET deleted_at = datetime('now'), deleted_by = ?, noisy_result_json = NULL
       WHERE id IN (${activePlaceholders})`
    ).run(req.auth!.id, ...activeIds);

    db.prepare(`DELETE FROM query_history WHERE query_id IN (${activePlaceholders})`).run(...activeIds);

    appendAuditLog(db, {
      userId: req.auth!.id,
      action: 'ADMIN_QUERY_HISTORY_BATCH_DELETED',
      details: {
        outcome: 'Deleted',
        deletedCount: activeIds.length,
        deletedQueryIds: activeIds,
        ip: req.ip || 'unknown',
      },
    });
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  res.json({ ok: true, deletedCount: activeIds.length, deletedIds: activeIds });
});

export default router;
