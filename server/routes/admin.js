import { Router } from 'express';
import { getActiveDbStatus, getDb, switchSqliteDbFile } from '../db.js';
import { requireAdmin, requireAuth } from '../middleware/auth.js';
import { appendAuditLog, getSanitizedAuditLogs, verifyAuditHashChain } from '../services/auditLogger.js';
import { hashPassword, verifyPassword } from '../services/crypto.js';
import { branchPasscodeFingerprint, verifyServerAdminPasscode } from '../services/passcode.js';

const router = Router();
router.use(requireAuth, requireAdmin);

const BRANCH_CODE_RE = /^[a-z0-9][a-z0-9_-]{1,30}$/;

router.get('/overview', (req, res) => {
  const db = getDb();
  const branchId = req.auth.branchId;

  const userStats = db
    .prepare(
      `SELECT COUNT(*) AS totalUsers,
              COALESCE(SUM(CASE WHEN is_active = 1 THEN 1 ELSE 0 END), 0) AS activeUsers
       FROM users
       WHERE branch_id = ?`
    )
    .get(branchId);

  const queryStats = db
    .prepare(
      `SELECT COUNT(*) AS totalQueries,
              COALESCE(SUM(CASE WHEN q.status = 'Allowed' THEN 1 ELSE 0 END), 0) AS allowedQueries,
              COALESCE(SUM(CASE WHEN q.status = 'Blocked' THEN 1 ELSE 0 END), 0) AS blockedQueries
       FROM queries q
       INNER JOIN users u ON u.id = q.user_id
       WHERE u.branch_id = ? AND q.deleted_at IS NULL`
    )
    .get(branchId);

  const leakageStats = db
    .prepare(
      `SELECT COUNT(*) AS alertCount
       FROM leakage_alerts a
       INNER JOIN users u ON u.id = a.user_id
       WHERE u.branch_id = ?`
    )
    .get(branchId);

  const budgetStats = db
    .prepare(
      `SELECT COALESCE(SUM(pb.total_epsilon), 0) AS totalAllocated,
              COALESCE(SUM(pb.used_epsilon), 0) AS totalConsumed
       FROM privacy_budgets pb
       INNER JOIN users u ON u.id = pb.user_id
       WHERE u.branch_id = ?`
    )
    .get(branchId);

  const users = db
    .prepare(
      `SELECT u.id, u.username, u.full_name AS fullName, u.email, r.name AS role, u.auth_provider AS authProvider,
              u.is_active AS isActive, u.email_verified AS emailVerified, u.created_at AS createdAt,
              u.branch_id AS branchId, b.name AS branchName, b.code AS branchCode,
              pb.total_epsilon AS totalEpsilon, pb.used_epsilon AS usedEpsilon,
              (SELECT COUNT(*) FROM queries q WHERE q.user_id = u.id AND q.deleted_at IS NULL) AS queryCount,
              (SELECT COUNT(*) FROM queries q WHERE q.user_id = u.id AND q.status = 'Blocked' AND q.deleted_at IS NULL) AS blockedCount
       FROM users u
       INNER JOIN roles r ON r.id = u.role_id
       INNER JOIN branches b ON b.id = u.branch_id
       LEFT JOIN privacy_budgets pb ON pb.user_id = u.id
       WHERE u.branch_id = ?
       ORDER BY u.id ASC`
    )
    .all(branchId);

  const recentActivity = db
    .prepare(
      `SELECT q.id, u.email AS userEmail, q.dataset_name AS datasetName, q.operation_type AS operationType,
              q.target_attribute AS targetAttribute, q.status, q.similarity_score AS similarityScore,
              q.risk_score AS riskScore, q.risk_level AS riskLevel, q.epsilon_cost AS epsilonCost,
              q.block_reason AS blockReason, q.created_at AS createdAt
       FROM queries q
       INNER JOIN users u ON u.id = q.user_id
       WHERE u.branch_id = ? AND q.deleted_at IS NULL
       ORDER BY q.id DESC
       LIMIT 40`
    )
    .all(branchId);

  const recentAlerts = db
    .prepare(
      `SELECT a.id, u.email AS userEmail, a.query_id AS queryId, a.alert_type AS alertType,
              a.severity, a.description, a.recommended_action AS recommendedAction, a.created_at AS createdAt
       FROM leakage_alerts a
       INNER JOIN users u ON u.id = a.user_id
       WHERE u.branch_id = ?
       ORDER BY a.id DESC
       LIMIT 30`
    )
    .all(branchId);

  const passcodeRequests = db
    .prepare(
      `SELECT pr.id, pr.user_id AS userId, u.email AS userEmail, u.full_name AS userName, r.name AS role,
              pr.reason, pr.created_at AS createdAt
       FROM passcode_reset_requests pr
       INNER JOIN users u ON u.id = pr.user_id
       INNER JOIN roles r ON r.id = u.role_id
       WHERE u.branch_id = ? AND pr.status = 'Pending'
       ORDER BY pr.id DESC
       LIMIT 30`
    )
    .all(branchId);

  const evalStats = db
    .prepare(
      `SELECT COALESCE(SUM(CASE WHEN q.risk_score >= 60 OR q.status = 'Blocked' THEN 1 ELSE 0 END), 0) AS highRiskCount,
              COALESCE(SUM(CASE WHEN q.status = 'Blocked' THEN 1 ELSE 0 END), 0) AS highRiskBlockedCount,
              COALESCE(SUM(CASE WHEN q.status = 'Allowed' AND q.noisy_result_json IS NOT NULL THEN 1 ELSE 0 END), 0) AS dpProtectedCount
       FROM queries q
       INNER JOIN users u ON u.id = q.user_id
       WHERE u.branch_id = ? AND q.deleted_at IS NULL`
    )
    .get(branchId);

  const perfStats = db
    .prepare(
      `SELECT COUNT(*) AS monitoredEvents,
              COALESCE(ROUND(AVG(qh.execution_ms), 1), 0) AS avgExecutionMs,
              COALESCE(MAX(qh.execution_ms), 0) AS maxExecutionMs
       FROM query_history qh
       INNER JOIN users u ON u.id = qh.user_id
       WHERE u.branch_id = ?`
    )
    .get(branchId);

  const auditVerification = verifyAuditHashChain(db);

  res.json({
    branch: {
      id: branchId,
      name: req.auth.branchName,
      code: req.auth.branchCode,
    },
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
    evaluation: {
      leakageDetection: {
        totalEvaluated: queryStats.totalQueries,
        leakageProbesBlocked: queryStats.blockedQueries,
        leakageAlertsLogged: leakageStats.alertCount,
        blockCaptureRatePct:
          queryStats.totalQueries > 0
            ? Number(((queryStats.blockedQueries / queryStats.totalQueries) * 100).toFixed(1))
            : null,
      },
      disclosureReduction: {
        highRiskProbesDetected: evalStats.highRiskCount,
        highRiskProbesBlocked: evalStats.highRiskBlockedCount,
        unauthorizedDisclosureReductionPct:
          evalStats.highRiskCount > 0
            ? Number(((evalStats.highRiskBlockedCount / evalStats.highRiskCount) * 100).toFixed(1))
            : null,
        rawRecordsExposed: 0,
      },
      queryMonitoringEfficiency: {
        avgExecutionMs: perfStats.avgExecutionMs,
        maxExecutionMs: perfStats.maxExecutionMs,
        monitoredEvents: perfStats.monitoredEvents,
      },
      dataProtectionEffectiveness: {
        dpProtectedReleases: evalStats.dpProtectedCount,
        dpCoveragePct:
          queryStats.allowedQueries > 0
            ? Number(((evalStats.dpProtectedCount / queryStats.allowedQueries) * 100).toFixed(1))
            : null,
        auditChainValid: auditVerification.valid,
        verifiedAuditRecords: auditVerification.verifiedRecords,
        encryptionStandard: 'AES-256-GCM + SHA-256',
      },
    },
    users,
    recentActivity,
    recentAlerts,
    passcodeRequests,
  });
});

router.patch('/users/:id/status', (req, res) => {
  const targetUserId = Number(req.params.id);
  const { isActive } = req.body ?? {};
  if (!Number.isInteger(targetUserId) || targetUserId <= 0 || typeof isActive !== 'boolean') {
    res.status(400).json({ error: 'Valid user ID and boolean isActive are required.' });
    return;
  }
  if (targetUserId === req.auth.id && !isActive) {
    res.status(400).json({ error: 'Administrators cannot deactivate their own active session account.' });
    return;
  }

  const db = getDb();
  const result = db
    .prepare(`UPDATE users SET is_active = ?, updated_at = datetime('now') WHERE id = ? AND branch_id = ?`)
    .run(isActive ? 1 : 0, targetUserId, req.auth.branchId);
  if (result.changes === 0) {
    res.status(404).json({ error: 'User not found in your branch.' });
    return;
  }

  if (!isActive) {
    db.prepare(`UPDATE user_sessions SET revoked_at = datetime('now') WHERE user_id = ? AND revoked_at IS NULL`).run(
      targetUserId
    );
  }

  appendAuditLog(db, {
    userId: req.auth.id,
    action: isActive ? 'ADMIN_USER_ACTIVATED' : 'ADMIN_USER_DEACTIVATED',
    details: { outcome: 'Updated', targetUserId, ip: req.ip || 'unknown' },
  });

  res.json({ ok: true });
});

router.patch('/users/:id/role', (req, res) => {
  const targetUserId = Number(req.params.id);
  const { role } = req.body ?? {};
  if (!Number.isInteger(targetUserId) || targetUserId <= 0 || (role !== 'Admin' && role !== 'User')) {
    res.status(400).json({ error: 'Valid user ID and role ("Admin" or "User") are required.' });
    return;
  }
  if (targetUserId === req.auth.id && role !== 'Admin') {
    res.status(400).json({ error: 'Administrators cannot demote themselves while signed in.' });
    return;
  }

  const db = getDb();
  const roleRow = db.prepare(`SELECT id FROM roles WHERE name = ?`).get(role);
  if (!roleRow) {
    res.status(400).json({ error: 'Role not found.' });
    return;
  }

  const result = db
    .prepare(`UPDATE users SET role_id = ?, updated_at = datetime('now') WHERE id = ? AND branch_id = ?`)
    .run(roleRow.id, targetUserId, req.auth.branchId);
  if (result.changes === 0) {
    res.status(404).json({ error: 'User not found in your branch.' });
    return;
  }

  appendAuditLog(db, {
    userId: req.auth.id,
    action: 'ADMIN_ROLE_ASSIGNED',
    details: { outcome: 'Updated', targetUserId, newRole: role, ip: req.ip || 'unknown' },
  });

  res.json({ ok: true });
});

router.patch('/users/:id/budget', (req, res) => {
  const targetUserId = Number(req.params.id);
  const { totalEpsilon } = req.body ?? {};
  const val = Number(totalEpsilon);
  if (!Number.isInteger(targetUserId) || !Number.isFinite(val) || val < 1 || val > 50) {
    res.status(400).json({ error: 'Total epsilon budget must be between 1.0 and 50.0.' });
    return;
  }

  const db = getDb();
  const current = db
    .prepare(
      `SELECT pb.total_epsilon, pb.used_epsilon
       FROM privacy_budgets pb
       INNER JOIN users u ON u.id = pb.user_id
       WHERE pb.user_id = ? AND u.branch_id = ?`
    )
    .get(targetUserId, req.auth.branchId);
  if (!current) {
    res.status(404).json({ error: 'Privacy budget record not found in your branch.' });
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
    userId: req.auth.id,
    action: 'ADMIN_PRIVACY_BUDGET_ADJUSTED',
    details: { outcome: 'Updated', targetUserId, newTotalEpsilon: val, ip: req.ip || 'unknown' },
  });

  res.json({ ok: true });
});

router.post('/users/:id/passcode', (req, res) => {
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
  const target = db.prepare(`SELECT id, email FROM users WHERE id = ? AND branch_id = ?`).get(targetUserId, req.auth.branchId);
  if (!target) {
    res.status(404).json({ error: 'User not found in your branch.' });
    return;
  }

  const nextHash = hashPassword(newPasscode);
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(`UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?`).run(
      nextHash,
      targetUserId
    );
    if (targetUserId !== req.auth.id) {
      db.prepare(`UPDATE user_sessions SET revoked_at = datetime('now') WHERE user_id = ? AND revoked_at IS NULL`).run(
        targetUserId
      );
    }
    db.prepare(
      `UPDATE passcode_reset_requests
       SET status = 'Resolved', resolved_by = ?, resolved_at = datetime('now')
       WHERE user_id = ? AND status = 'Pending'`
    ).run(req.auth.id, targetUserId);
    appendAuditLog(db, {
      userId: req.auth.id,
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

router.post('/passcode-requests/:id/dismiss', (req, res) => {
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
    .run(req.auth.id, reqId);
  if (result.changes === 0) {
    res.status(404).json({ error: 'Pending passcode reset request not found.' });
    return;
  }
  appendAuditLog(db, {
    userId: req.auth.id,
    action: 'ADMIN_PASSCODE_REQUEST_DISMISSED',
    details: { outcome: 'Dismissed', requestId: reqId, ip: req.ip || 'unknown' },
  });
  res.json({ ok: true });
});

router.get('/settings/admin-passcode', (req, res) => {
  const db = getDb();
  const branchId = req.auth.branchId;
  const branchRow = db
    .prepare(`SELECT id, name, code, server_admin_passcode_hash, updated_at FROM branches WHERE id = ?`)
    .get(branchId);

  const globalRow = db
    .prepare(`SELECT updated_at FROM system_settings WHERE setting_key = 'admin_setup_passcode_hash'`)
    .get();

  res.json({
    branchId,
    branchName: branchRow?.name || req.auth.branchName,
    branchCode: branchRow?.code || req.auth.branchCode,
    envPasscodeActive: Boolean(process.env.LEAKLOCK_ADMIN_PASSCODE?.trim()),
    dbPasscodeSet: Boolean(branchRow?.server_admin_passcode_hash || globalRow),
    branchPasscodeSet: Boolean(branchRow?.server_admin_passcode_hash),
    updatedAt: branchRow?.server_admin_passcode_hash ? branchRow.updated_at : globalRow?.updated_at || null,
  });
});

router.post('/settings/admin-passcode', (req, res) => {
  const { newPasscode } = req.body ?? {};
  if (typeof newPasscode !== 'string' || newPasscode.trim().length < 8) {
    res.status(400).json({ error: 'Server Admin Passcode must be at least 8 characters long.' });
    return;
  }

  const db = getDb();
  const branchId = req.auth.branchId;
  const trimmed = newPasscode.trim();
  const fp = branchPasscodeFingerprint(db, trimmed);
  const conflict = db
    .prepare(`SELECT id, name FROM branches WHERE server_admin_passcode_fp = ? AND id != ?`)
    .get(fp, branchId);

  if (conflict) {
    res.status(409).json({ error: `That Server Admin Passcode is already used by branch "${conflict.name}".` });
    return;
  }

  const passcodeHash = hashPassword(trimmed);
  db.prepare(
    `UPDATE branches SET server_admin_passcode_hash = ?, server_admin_passcode_fp = ?, updated_at = datetime('now') WHERE id = ?`
  ).run(passcodeHash, fp, branchId);

  appendAuditLog(db, {
    userId: req.auth.id,
    action: 'BRANCH_ADMIN_PASSCODE_UPDATED',
    details: { outcome: 'Updated', branchId, ip: req.ip || 'unknown' },
  });

  res.json({
    ok: true,
    envPasscodeActive: Boolean(process.env.LEAKLOCK_ADMIN_PASSCODE?.trim()),
    dbPasscodeSet: true,
    branchPasscodeSet: true,
    message: `Unique Server Admin Passcode updated for ${req.auth.branchName}.`,
  });
});

router.post('/settings/admin-passcode/reset', (req, res) => {
  const db = getDb();
  const branchId = req.auth.branchId;
  db.prepare(
    `UPDATE branches SET server_admin_passcode_hash = NULL, server_admin_passcode_fp = NULL, updated_at = datetime('now') WHERE id = ?`
  ).run(branchId);
  db.prepare(`DELETE FROM system_settings WHERE setting_key = 'admin_setup_passcode_hash'`).run();

  appendAuditLog(db, {
    userId: req.auth.id,
    action: 'ADMIN_SETUP_PASSCODE_RESET',
    details: { outcome: 'ResetToDefault', branchId, ip: req.ip || 'unknown' },
  });

  res.json({
    ok: true,
    envPasscodeActive: Boolean(process.env.LEAKLOCK_ADMIN_PASSCODE?.trim()),
    dbPasscodeSet: false,
    branchPasscodeSet: false,
    message: 'Branch Server Admin Passcode cleared.',
  });
});

router.get('/branches', (_req, res) => {
  const db = getDb();
  const rows = db
    .prepare(
      `SELECT b.id, b.name, b.code, b.db_connection_name AS dbConnectionName,
              CASE WHEN b.server_admin_passcode_hash IS NOT NULL THEN 1 ELSE 0 END AS hasUniquePasscode,
              b.created_at AS createdAt, b.updated_at AS updatedAt,
              (SELECT COUNT(*) FROM users u WHERE u.branch_id = b.id AND u.is_active = 1) AS userCount
       FROM branches b
       WHERE b.deleted_at IS NULL
       ORDER BY b.id ASC`
    )
    .all();

  res.json({ branches: rows });
});

router.post('/branches', (req, res) => {
  const body = req.body ?? {};
  const name = String(body.name || '').trim();
  if (name.length < 2 || name.length > 80) {
    res.status(400).json({ error: 'Branch name must be 2-80 characters.' });
    return;
  }

  const code = String(body.code || name)
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^[-_]+|[-_]+$/g, '')
    .slice(0, 30);

  if (!BRANCH_CODE_RE.test(code)) {
    res.status(400).json({ error: 'Invalid branch code.' });
    return;
  }

  const serverAdminPasscode = String(body.serverAdminPasscode || '').trim();
  if (serverAdminPasscode.length < 8) {
    res.status(400).json({ error: 'Unique Server Admin Passcode >=8 characters is required.' });
    return;
  }

  const db = getDb();
  if (db.prepare(`SELECT id FROM branches WHERE code = ?`).get(code)) {
    res.status(409).json({ error: `Branch code "${code}" already exists.` });
    return;
  }

  const fp = branchPasscodeFingerprint(db, serverAdminPasscode);
  const dup = db.prepare(`SELECT id, name FROM branches WHERE server_admin_passcode_fp = ?`).get(fp);
  if (dup) {
    res.status(409).json({ error: `That Server Admin Passcode is already assigned to branch "${dup.name}".` });
    return;
  }

  let dbConnectionName = String(body.dbConnectionName || 'leaklock.db').trim();
  if (!/^[a-zA-Z0-9_-]{2,48}\.(db|duckdb)$/.test(dbConnectionName)) {
    dbConnectionName = 'leaklock.db';
  }

  const info = db
    .prepare(
      `INSERT INTO branches (name, code, server_admin_passcode_hash, server_admin_passcode_fp, db_connection_name)
       VALUES (?, ?, ?, ?, ?)`
    )
    .run(name, code, hashPassword(serverAdminPasscode), fp, dbConnectionName);

  appendAuditLog(db, {
    userId: req.auth.id,
    action: 'ADMIN_BRANCH_CREATED',
    details: { outcome: 'Created', branchCode: code, ip: req.ip || 'unknown' },
  });

  res.status(201).json({
    ok: true,
    branch: {
      id: Number(info.lastInsertRowid),
      name,
      code,
      dbConnectionName,
      hasUniquePasscode: 1,
    },
  });
});

function handleDeleteBranch(req, res) {
  const branchId = Number(req.params.id);
  if (!Number.isInteger(branchId) || branchId <= 0) {
    res.status(400).json({ error: 'Invalid branch ID.' });
    return;
  }

  const rawPasscode = String(req.body?.adminPasscode || req.body?.passcode || '').trim();
  if (!rawPasscode) {
    res.status(400).json({ error: 'Admin passcode verification is required to delete a branch.' });
    return;
  }

  const db = getDb();
  const branch = db
    .prepare(`SELECT id, name, code, server_admin_passcode_hash FROM branches WHERE id = ? AND deleted_at IS NULL`)
    .get(branchId);

  if (!branch) {
    res.status(404).json({ error: 'Branch not found.' });
    return;
  }
  if (branch.id === 1 || branch.code === 'main') {
    res.status(400).json({ error: 'Main Branch cannot be deleted.' });
    return;
  }
  if (branch.id === req.auth.branchId) {
    res.status(400).json({ error: 'You cannot delete the branch of your currently active session.' });
    return;
  }

  const isMainAdmin = req.auth.branchId === 1 || req.auth.branchCode === 'main';
  const adminUser = db.prepare(`SELECT password_hash FROM users WHERE id = ?`).get(req.auth.id);
  const matchesOwnAdminLogin = Boolean(adminUser?.password_hash && verifyPassword(rawPasscode, adminUser.password_hash));
  const matchesTargetBranchPasscode = Boolean(
    branch.server_admin_passcode_hash && verifyPassword(rawPasscode, branch.server_admin_passcode_hash)
  );
  const globalCheck = !branch.server_admin_passcode_hash
    ? verifyServerAdminPasscode(db, rawPasscode, branch.id)
    : { configured: true, valid: matchesTargetBranchPasscode };

  const authorized = isMainAdmin
    ? matchesOwnAdminLogin || (globalCheck.configured && globalCheck.valid)
    : matchesTargetBranchPasscode;

  if (!authorized) {
    appendAuditLog(db, {
      userId: req.auth.id,
      action: 'ADMIN_BRANCH_DELETE_DENIED',
      details: {
        outcome: 'Denied',
        targetBranchId: branch.id,
        branchCode: branch.code,
        ip: req.ip || 'unknown',
      },
    });
    res.status(isMainAdmin ? 401 : 403).json({
      error: isMainAdmin
        ? 'Invalid Admin passcode. Enter your Admin login passcode or the branch Server Admin Passcode.'
        : 'Invalid branch Server Admin Passcode. Only a Main Branch Admin or an Admin with the target branch passcode can delete this branch.',
    });
    return;
  }

  const archivedCode = `${branch.code}__deleted_${branch.id}_${Date.now()}`;
  let deactivatedUsers = 0;

  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `UPDATE user_sessions
       SET revoked_at = datetime('now')
       WHERE revoked_at IS NULL AND user_id IN (SELECT id FROM users WHERE branch_id = ?)`
    ).run(branchId);

    const userUpdate = db
      .prepare(`UPDATE users SET is_active = 0, updated_at = datetime('now') WHERE branch_id = ? AND is_active = 1`)
      .run(branchId);
    deactivatedUsers = Number(userUpdate.changes || 0);

    db.prepare(
      `UPDATE branches
       SET deleted_at = datetime('now'),
           deleted_by = ?,
           code = ?,
           server_admin_passcode_hash = NULL,
           server_admin_passcode_fp = NULL,
           updated_at = datetime('now')
       WHERE id = ? AND deleted_at IS NULL`
    ).run(req.auth.id, archivedCode, branchId);

    appendAuditLog(db, {
      userId: req.auth.id,
      action: 'ADMIN_BRANCH_DELETED',
      details: {
        outcome: 'Deleted',
        deletedBranchId: branch.id,
        branchName: branch.name,
        branchCode: branch.code,
        deactivatedUsers,
        ip: req.ip || 'unknown',
      },
    });
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  res.json({
    ok: true,
    deletedBranchId: branch.id,
    message: `Branch "${branch.name}" (${branch.code}) deleted.`,
  });
}

router.delete('/branches/:id', handleDeleteBranch);
router.post('/branches/:id/delete', handleDeleteBranch);

router.get('/database', (_req, res) => {
  res.json({ status: getActiveDbStatus() });
});

router.post('/database/test', (req, res) => {
  const db = getDb();
  const status = getActiveDbStatus();
  appendAuditLog(db, {
    userId: req.auth.id,
    action: 'ADMIN_DB_CONNECTION_TESTED',
    details: { outcome: 'Connected', fileName: status.fileName, ip: req.ip || 'unknown' },
  });
  res.json({
    ok: true,
    status,
    message: `Database connection verified (${status.latencyMs} ms).`,
  });
});

router.post('/database/connect', (req, res) => {
  const fileName = String(req.body?.fileName || '').trim();
  try {
    const status = switchSqliteDbFile(fileName, req.auth.id);
    const db = getDb();
    db.prepare(`UPDATE branches SET db_connection_name = ?, updated_at = datetime('now') WHERE id = ?`).run(
      status.fileName,
      req.auth.branchId
    );
    appendAuditLog(db, {
      userId: req.auth.id,
      action: 'ADMIN_DB_CONNECTION_SWITCHED',
      details: { outcome: 'Connected', fileName: status.fileName, ip: req.ip || 'unknown' },
    });
    res.json({
      ok: true,
      status,
      message: `Connected to database ${status.fileName}.`,
    });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to switch database.' });
  }
});

router.get('/audit-logs', (_req, res) => {
  const db = getDb();
  const logs = getSanitizedAuditLogs(db, 100);
  const verification = verifyAuditHashChain(db);
  res.json({ logs, verification });
});

router.post('/audit-logs/verify', (req, res) => {
  const db = getDb();
  const verification = verifyAuditHashChain(db);
  appendAuditLog(db, {
    userId: req.auth.id,
    action: 'AUDIT_INTEGRITY_VERIFICATION',
    details: {
      outcome: verification.valid ? 'Verified' : 'TamperDetected',
      verifiedRecords: verification.verifiedRecords,
      ip: req.ip || 'unknown',
    },
  });
  res.json({ verification });
});

router.get('/report', (req, res) => {
  const db = getDb();
  const verification = verifyAuditHashChain(db);
  const overview = db
    .prepare(
      `SELECT COUNT(*) AS totalQueries,
              COALESCE(SUM(CASE WHEN status = 'Allowed' THEN 1 ELSE 0 END), 0) AS allowedQueries,
              COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0) AS blockedQueries,
              COALESCE(ROUND(AVG(risk_score), 2), 0) AS meanRiskScore
       FROM queries
       WHERE deleted_at IS NULL`
    )
    .get();

  const perfOverview = db
    .prepare(
      `SELECT COUNT(*) AS monitoredEvents,
              COALESCE(ROUND(AVG(execution_ms), 1), 0) AS avgExecutionMs,
              COALESCE(MAX(execution_ms), 0) AS maxExecutionMs
       FROM query_history`
    )
    .get();

  const riskOverview = db
    .prepare(
      `SELECT COALESCE(SUM(CASE WHEN risk_score >= 60 OR status = 'Blocked' THEN 1 ELSE 0 END), 0) AS highRiskCount,
              COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0) AS highRiskBlockedCount,
              COALESCE(SUM(CASE WHEN status = 'Allowed' AND noisy_result_json IS NOT NULL THEN 1 ELSE 0 END), 0) AS dpProtectedCount
       FROM queries
       WHERE deleted_at IS NULL`
    )
    .get();

  appendAuditLog(db, {
    userId: req.auth.id,
    action: 'ADMIN_REPORT_EXPORTED',
    details: { outcome: 'Exported', ip: req.ip || 'unknown' },
  });

  res.json({
    generatedAt: new Date().toISOString(),
    system: 'Leak Lock: A Privacy-Preserving Framework for Cumulative Information Leakage Detection and Control in Repeated Query Systems',
    sdgAlignment: [
      {
        goal: 'SDG 16 (Target 16.10)',
        title: 'Peace, Justice, and Strong Institutions',
        contribution: 'Protects sensitive information and fundamental freedoms by reducing unauthorized data disclosure.',
      },
      {
        goal: 'SDG 9',
        title: 'Industry, Innovation, and Infrastructure',
        contribution: 'Applies cryptographic techniques (AES-256-GCM, SHA-256) and differential privacy to develop secure digital infrastructure.',
      },
    ],
    auditIntegrity: verification,
    metrics: overview,
    evaluationIndicators: {
      leakageDetectionAccuracy: {
        evaluatedQueries: overview.totalQueries,
        blockedQueries: overview.blockedQueries,
      },
      unauthorizedDisclosureReduction: {
        highRiskProbesDetected: riskOverview.highRiskCount,
        highRiskProbesBlocked: riskOverview.highRiskBlockedCount,
        reductionRatePct:
          riskOverview.highRiskCount > 0
            ? Number(((riskOverview.highRiskBlockedCount / riskOverview.highRiskCount) * 100).toFixed(1))
            : null,
      },
      queryMonitoringEfficiency: perfOverview,
      dataProtectionEffectiveness: {
        dpProtectedReleases: riskOverview.dpProtectedCount,
        auditChainValid: verification.valid,
        verifiedAuditRecords: verification.verifiedRecords,
      },
    },
  });
});

router.get('/queries/history', (req, res) => {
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

  const whereParts = ['u.branch_id = ?', 'q.deleted_at IS NULL'];
  const params = [req.auth.branchId];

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
      `SELECT COUNT(*) AS total
       FROM queries q
       INNER JOIN users u ON u.id = q.user_id
       WHERE ${whereSql}`
    )
    .get(...params);

  const rows = db
    .prepare(
      `SELECT q.id, q.user_id, u.email AS user_email, u.full_name AS user_name,
              q.dataset_name, q.query_text, q.operation_type, q.target_attribute, q.filter_predicate,
              q.status, q.block_reason, q.similarity_score, q.risk_score, q.risk_level, q.epsilon_cost,
              q.noisy_result_json, q.recommended_action, q.created_at
       FROM queries q
       INNER JOIN users u ON u.id = q.user_id
       WHERE ${whereSql}
       ORDER BY q.id DESC
       LIMIT ? OFFSET ?`
    )
    .all(...params, pageSize, offset);

  res.json({
    total: countRow.total,
    page,
    pageSize,
    totalPages: Math.max(1, Math.ceil(countRow.total / pageSize)),
    items: rows.map((r) => {
      const isOwnQuery = Number(r.user_id) === req.auth.id;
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

router.get('/queries/:id', (req, res) => {
  const queryId = Number(req.params.id);
  if (!Number.isInteger(queryId) || queryId <= 0) {
    res.status(400).json({ error: 'Invalid query ID.' });
    return;
  }

  const db = getDb();
  const row = db
    .prepare(
      `SELECT q.id, q.user_id, u.email AS user_email, u.full_name AS user_name,
              q.dataset_name, q.query_text, q.operation_type, q.target_attribute, q.filter_predicate,
              q.status, q.block_reason, q.similarity_score, q.risk_score, q.risk_level, q.epsilon_cost,
              q.noisy_result_json, q.recommended_action, q.created_at
       FROM queries q
       INNER JOIN users u ON u.id = q.user_id
       WHERE q.id = ? AND u.branch_id = ? AND q.deleted_at IS NULL`
    )
    .get(queryId, req.auth.branchId);

  if (!row) {
    res.status(404).json({ error: 'Query not found in your branch.' });
    return;
  }

  const isOwnQuery = Number(row.user_id) === req.auth.id;

  const similarities = db
    .prepare(
      `SELECT qs.compared_query_id,
              CASE WHEN q.deleted_at IS NULL THEN q.query_text ELSE '[Deleted from history by administrator]' END AS query_text,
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

function handleDeleteSingleQuery(req, res) {
  const queryId = Number(req.params.id);
  if (!Number.isInteger(queryId) || queryId <= 0) {
    res.status(400).json({ error: 'Invalid query ID.' });
    return;
  }

  const db = getDb();
  const row = db
    .prepare(
      `SELECT q.id, q.user_id, q.status
       FROM queries q
       INNER JOIN users u ON u.id = q.user_id
       WHERE q.id = ? AND u.branch_id = ? AND q.deleted_at IS NULL`
    )
    .get(queryId, req.auth.branchId);

  if (!row) {
    res.status(404).json({ error: 'Query history record not found in your branch.' });
    return;
  }

  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `UPDATE queries
       SET deleted_at = datetime('now'), deleted_by = ?, noisy_result_json = NULL
       WHERE id = ? AND deleted_at IS NULL`
    ).run(req.auth.id, queryId);

    db.prepare(`DELETE FROM query_history WHERE query_id = ?`).run(queryId);

    appendAuditLog(db, {
      userId: req.auth.id,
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

router.post('/queries/delete-batch', (req, res) => {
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
    .prepare(
      `SELECT q.id
       FROM queries q
       INNER JOIN users u ON u.id = q.user_id
       WHERE q.id IN (${placeholders}) AND u.branch_id = ? AND q.deleted_at IS NULL`
    )
    .all(...normalizedIds, req.auth.branchId);

  if (existing.length === 0) {
    res.status(404).json({ error: 'No matching active query history records found in your branch.' });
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
    ).run(req.auth.id, ...activeIds);

    db.prepare(`DELETE FROM query_history WHERE query_id IN (${activePlaceholders})`).run(...activeIds);

    appendAuditLog(db, {
      userId: req.auth.id,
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
