import { Router } from 'express';
import {
  backupAndDeleteBranchStorage,
  closeBranchDataDb,
  getActiveDbStatus,
  getDb,
  provisionBranchStorage,
  switchSqliteDbFile,
} from '../db.js';
import {
  isAdminRole,
  isSuperAdminAuth,
  requireAdmin,
  requireAuth,
  requireSuperAdmin,
  resolveTargetBranchId,
} from '../middleware/auth.js';
import { appendAuditLog, getSanitizedAuditLogs, verifyAuditHashChain } from '../services/auditLogger.js';
import { hashPassword, verifyPassword } from '../services/crypto.js';
import { branchPasscodeFingerprint, verifyServerAdminPasscode } from '../services/passcode.js';

const router = Router();
router.use(requireAuth, requireAdmin);

const BRANCH_CODE_RE = /^[a-z0-9][a-z0-9_-]{1,30}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const USERNAME_RE = /^[a-zA-Z0-9_.-]{3,32}$/;

function sanitizeReason(val) {
  return typeof val === 'string' && val.trim() ? val.trim().slice(0, 240) : null;
}

function parseSuspendUntil(hoursRaw, untilRaw) {
  if (typeof untilRaw === 'string' && untilRaw.trim()) {
    const ms = Date.parse(untilRaw.trim());
    if (!Number.isFinite(ms) || ms <= Date.now()) {
      return { error: 'Suspension end time must be a valid future timestamp.' };
    }
    return { iso: new Date(ms).toISOString() };
  }
  const hours = Number(hoursRaw ?? 24);
  if (!Number.isFinite(hours) || hours <= 0 || hours > 24 * 365) {
    return { error: 'Suspension duration must be between 1 and 8760 hours.' };
  }
  return { iso: new Date(Date.now() + hours * 3600 * 1000).toISOString() };
}

router.get('/overview', (req, res) => {
  const db = getDb();
  const branchId = resolveTargetBranchId(req, res, db);
  if (!branchId) return;

  const userStats = db
    .prepare(
      `SELECT COUNT(*) AS totalUsers,
              COALESCE(SUM(CASE WHEN is_active = 1 AND COALESCE(account_status, 'Active') = 'Active' THEN 1 ELSE 0 END), 0) AS activeUsers
       FROM users
       WHERE branch_id = ? AND deleted_at IS NULL`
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
              u.is_active AS isActive, COALESCE(u.account_status, CASE WHEN u.is_active = 1 THEN 'Active' ELSE 'Blocked' END) AS accountStatus,
              COALESCE(u.blocked_by_super_admin, 0) AS blockedBySuperAdmin,
              u.suspended_until AS suspendedUntil, u.status_reason AS statusReason,
              u.email_verified AS emailVerified, u.created_at AS createdAt,
              u.branch_id AS branchId, b.name AS branchName, b.code AS branchCode,
              pb.total_epsilon AS totalEpsilon, pb.used_epsilon AS usedEpsilon,
              (SELECT COUNT(*) FROM queries q WHERE q.user_id = u.id AND q.deleted_at IS NULL) AS queryCount,
              (SELECT COUNT(*) FROM queries q WHERE q.user_id = u.id AND q.status = 'Blocked' AND q.deleted_at IS NULL) AS blockedCount
       FROM users u
       INNER JOIN roles r ON r.id = u.role_id
       INNER JOIN branches b ON b.id = u.branch_id
       LEFT JOIN privacy_budgets pb ON pb.user_id = u.id
       WHERE u.branch_id = ? AND u.deleted_at IS NULL
       ORDER BY u.id ASC`
    )
    .all(branchId)
    .map((u) => ({
      ...u,
      isActive: Boolean(u.isActive),
      blockedBySuperAdmin: Boolean(u.blockedBySuperAdmin),
    }));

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
  const branchMeta = db
    .prepare(
      `SELECT id, name, code, COALESCE(is_active, 1) AS isActive,
              COALESCE(status, CASE WHEN COALESCE(is_active, 1) = 1 THEN 'Active' ELSE 'Blocked' END) AS status,
              suspended_until AS suspendedUntil, status_reason AS statusReason,
              COALESCE(db_access_enabled, 1) AS dbAccessEnabled,
              COALESCE(api_credentials_revoked, 0) AS apiCredentialsRevoked,
              COALESCE(api_key_version, 1) AS apiKeyVersion,
              COALESCE(leakage_threshold, 75.0) AS leakageThreshold,
              db_connection_name AS dbName, db_user AS dbUser
       FROM branches WHERE id = ?`
    )
    .get(branchId);

  let masterOverview = null;
  if (req.auth.isSuperAdmin) {
    const branchCounts = db
      .prepare(
        `SELECT COUNT(*) AS totalBranches,
                COALESCE(SUM(CASE WHEN COALESCE(is_active, 1) = 1 THEN 1 ELSE 0 END), 0) AS activeBranches,
                COALESCE(SUM(CASE WHEN COALESCE(is_active, 1) = 0 THEN 1 ELSE 0 END), 0) AS inactiveBranches
         FROM branches WHERE deleted_at IS NULL`
      )
      .get();
    const globalUsers = db.prepare(`SELECT COUNT(*) AS cnt FROM users WHERE deleted_at IS NULL`).get().cnt;
    const globalQueries = db
      .prepare(
        `SELECT COUNT(*) AS totalQueries,
                COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0) AS blockedQueries
         FROM queries WHERE deleted_at IS NULL`
      )
      .get();
    const globalAlerts = db.prepare(`SELECT COUNT(*) AS cnt FROM leakage_alerts`).get().cnt;
    masterOverview = {
      totalBranches: branchCounts.totalBranches,
      activeBranches: branchCounts.activeBranches,
      inactiveBranches: branchCounts.inactiveBranches,
      totalDatabases: branchCounts.totalBranches,
      totalUsers: globalUsers,
      totalQueries: globalQueries.totalQueries,
      blockedQueries: globalQueries.blockedQueries,
      detectedLeakageIncidents: globalAlerts,
    };
  }

  res.json({
    isSuperAdmin: req.auth.isSuperAdmin,
    masterOverview,
    branch: {
      id: branchId,
      name: branchMeta?.name || req.auth.branchName,
      code: branchMeta?.code || req.auth.branchCode,
      isActive: Boolean(branchMeta?.isActive ?? 1),
      status: branchMeta?.status || 'Active',
      suspendedUntil: branchMeta?.suspendedUntil || null,
      statusReason: branchMeta?.statusReason || null,
      dbAccessEnabled: Boolean(branchMeta?.dbAccessEnabled ?? 1),
      apiCredentialsRevoked: Boolean(branchMeta?.apiCredentialsRevoked ?? 0),
      apiKeyVersion: branchMeta?.apiKeyVersion ?? 1,
      leakageThreshold: branchMeta?.leakageThreshold ?? 75.0,
      dbName: branchMeta?.dbName || `leaklock_branch_${branchId}.db`,
      dbUser: branchMeta?.dbUser || `ll_branch_${branchId}_ro`,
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
  const actorIsSuper = isSuperAdminAuth(req.auth);
  const target = db
    .prepare(
      `SELECT u.id, u.email, u.full_name, u.branch_id, u.deleted_at,
              COALESCE(u.account_status, 'Active') AS account_status,
              COALESCE(u.blocked_by_super_admin, 0) AS blocked_by_super_admin,
              r.name AS role
       FROM users u INNER JOIN roles r ON r.id = u.role_id
       WHERE u.id = ? AND u.deleted_at IS NULL`
    )
    .get(targetUserId);

  if (!target || (!actorIsSuper && target.branch_id !== req.auth.branchId)) {
    res.status(404).json({ error: 'User not found.' });
    return;
  }

  if (!actorIsSuper) {
    if (target.blocked_by_super_admin) {
      res.status(403).json({
        error: 'This account was blocked or suspended by the Main Admin. Only the Main Admin can restore it.',
      });
      return;
    }
    if (target.role === 'Super Admin' || target.branch_id === 1 || isAdminRole(target.role)) {
      res.status(403).json({
        error: 'Only the Main Admin / Super Admin can activate or deactivate Administrator accounts.',
      });
      return;
    }
  } else if (!isActive && (target.role === 'Super Admin' || target.branch_id === 1)) {
    const activeSuperAdmins = db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM users u INNER JOIN roles r ON r.id = u.role_id
         WHERE u.deleted_at IS NULL AND u.is_active = 1 AND COALESCE(u.account_status, 'Active') = 'Active'
           AND (r.name = 'Super Admin' OR (u.branch_id = 1 AND r.name IN ('Admin', 'Branch Admin')))
           AND u.id != ?`
      )
      .get(targetUserId).cnt;
    if (activeSuperAdmins === 0) {
      res.status(400).json({ error: 'Cannot block or deactivate the last remaining active Super Administrator.' });
      return;
    }
  }

  const nextBlockedFlag = !isActive && actorIsSuper ? 1 : 0;
  const nextStatus = isActive ? 'Active' : 'Blocked';
  const nextReason = isActive
    ? null
    : actorIsSuper
      ? 'Blocked by Main Administrator'
      : 'Deactivated by Branch Administrator';

  db.prepare(
    `UPDATE users
     SET is_active = ?, account_status = ?, blocked_by_super_admin = ?, suspended_until = NULL, status_reason = ?, updated_at = datetime('now')
     WHERE id = ?`
  ).run(isActive ? 1 : 0, nextStatus, nextBlockedFlag, nextReason, targetUserId);

  if (!isActive) {
    db.prepare(`UPDATE user_sessions SET revoked_at = datetime('now') WHERE user_id = ? AND revoked_at IS NULL`).run(
      targetUserId
    );
  }

  appendAuditLog(db, {
    userId: req.auth.id,
    action: isActive ? 'ADMIN_USER_ACTIVATED' : 'ADMIN_USER_DEACTIVATED',
    details: { outcome: 'Updated', targetUserId, targetEmail: target.email, bySuperAdmin: actorIsSuper, ip: req.ip || 'unknown' },
  });

  res.json({ ok: true });
});

router.patch('/users/:id/role', (req, res) => {
  const targetUserId = Number(req.params.id);
  const { role } = req.body ?? {};
  const allowedRoles = new Set(['Admin', 'User', 'Super Admin', 'Branch Admin', 'Branch User']);
  if (!Number.isInteger(targetUserId) || targetUserId <= 0 || !allowedRoles.has(role)) {
    res.status(400).json({ error: 'Valid user ID and recognized LeakLock role are required.' });
    return;
  }
  const actorIsSuper = isSuperAdminAuth(req.auth);
  if (isAdminRole(role) && !actorIsSuper) {
    res.status(403).json({ error: 'Only the Main Admin / Super Admin can assign Administrator roles.' });
    return;
  }
  if (targetUserId === req.auth.id && !isAdminRole(role)) {
    res.status(400).json({ error: 'Administrators cannot demote themselves while signed in.' });
    return;
  }

  const db = getDb();
  const target = db
    .prepare(
      `SELECT u.id, u.email, u.branch_id, COALESCE(u.blocked_by_super_admin, 0) AS blocked_by_super_admin, r.name AS current_role
       FROM users u INNER JOIN roles r ON r.id = u.role_id
       WHERE u.id = ? AND u.deleted_at IS NULL`
    )
    .get(targetUserId);
  if (!target || (!actorIsSuper && target.branch_id !== req.auth.branchId)) {
    res.status(404).json({ error: 'User not found.' });
    return;
  }
  if (!actorIsSuper) {
    if (target.blocked_by_super_admin) {
      res.status(403).json({ error: 'Cannot change the role of an account blocked by the Main Admin.' });
      return;
    }
    if (target.current_role === 'Super Admin' || target.branch_id === 1 || isAdminRole(target.current_role)) {
      res.status(403).json({ error: 'Only the Main Admin / Super Admin can modify Administrator roles.' });
      return;
    }
  }

  const roleRow = db.prepare(`SELECT id FROM roles WHERE name = ?`).get(role);
  if (!roleRow) {
    res.status(400).json({ error: 'Role not found.' });
    return;
  }

  db.prepare(`UPDATE users SET role_id = ?, updated_at = datetime('now') WHERE id = ?`).run(roleRow.id, targetUserId);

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
  const actorIsSuper = isSuperAdminAuth(req.auth);
  const current = db
    .prepare(
      `SELECT pb.total_epsilon, pb.used_epsilon, u.branch_id,
              COALESCE(u.blocked_by_super_admin, 0) AS blocked_by_super_admin, r.name AS role
       FROM privacy_budgets pb
       INNER JOIN users u ON u.id = pb.user_id
       INNER JOIN roles r ON r.id = u.role_id
       WHERE pb.user_id = ? AND u.deleted_at IS NULL`
    )
    .get(targetUserId);

  if (!current || (!actorIsSuper && current.branch_id !== req.auth.branchId)) {
    res.status(404).json({ error: 'Privacy budget record not found.' });
    return;
  }
  if (!actorIsSuper) {
    if (current.blocked_by_super_admin) {
      res.status(403).json({ error: 'Cannot adjust privacy budget for an account blocked by the Main Admin.' });
      return;
    }
    if (current.role === 'Super Admin' || current.branch_id === 1) {
      res.status(403).json({ error: 'Branch Administrators cannot modify Super Admin or Main Branch budgets.' });
      return;
    }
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
  const actorIsSuper = isSuperAdminAuth(req.auth);
  const target = db
    .prepare(
      `SELECT u.id, u.email, u.branch_id, u.is_active,
              COALESCE(u.account_status, 'Active') AS account_status,
              COALESCE(u.blocked_by_super_admin, 0) AS blocked_by_super_admin,
              r.name AS role
       FROM users u INNER JOIN roles r ON r.id = u.role_id
       WHERE u.id = ? AND u.deleted_at IS NULL`
    )
    .get(targetUserId);
  if (!target || (!actorIsSuper && target.branch_id !== req.auth.branchId)) {
    res.status(404).json({ error: 'User not found.' });
    return;
  }
  if (!actorIsSuper) {
    if (target.blocked_by_super_admin || target.account_status !== 'Active' || !target.is_active) {
      res.status(403).json({
        error: 'Cannot reset passcode for an account blocked or suspended by an administrator.',
      });
      return;
    }
    if (target.role === 'Super Admin' || target.branch_id === 1 || (isAdminRole(target.role) && target.id !== req.auth.id)) {
      res.status(403).json({ error: 'Only the Main Admin / Super Admin can change another Administrator passcode.' });
      return;
    }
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
  const existing = db
    .prepare(
      `SELECT pr.id, u.branch_id, COALESCE(u.blocked_by_super_admin, 0) AS blocked_by_super_admin
       FROM passcode_reset_requests pr
       INNER JOIN users u ON u.id = pr.user_id
       WHERE pr.id = ? AND pr.status = 'Pending'`
    )
    .get(reqId);
  if (!existing || (!isSuperAdminAuth(req.auth) && existing.branch_id !== req.auth.branchId)) {
    res.status(404).json({ error: 'Pending passcode reset request not found.' });
    return;
  }
  if (!isSuperAdminAuth(req.auth) && existing.blocked_by_super_admin) {
    res.status(403).json({ error: 'Only the Main Admin can manage requests for accounts blocked by Main Admin.' });
    return;
  }
  db.prepare(
    `UPDATE passcode_reset_requests
     SET status = 'Dismissed', resolved_by = ?, resolved_at = datetime('now')
     WHERE id = ? AND status = 'Pending'`
  ).run(req.auth.id, reqId);
  appendAuditLog(db, {
    userId: req.auth.id,
    action: 'ADMIN_PASSCODE_REQUEST_DISMISSED',
    details: { outcome: 'Dismissed', requestId: reqId, ip: req.ip || 'unknown' },
  });
  res.json({ ok: true });
});

router.get('/settings/admin-passcode', (req, res) => {
  const db = getDb();
  const branchId = resolveTargetBranchId(req, res, db);
  if (!branchId) return;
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
  const branchId = resolveTargetBranchId(req, res, db);
  if (!branchId) return;
  const branchName = req.targetBranch?.name || req.auth.branchName;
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
    message: `Unique Server Admin Passcode updated for ${branchName}.`,
  });
});

router.post('/settings/admin-passcode/reset', (req, res) => {
  const db = getDb();
  const branchId = resolveTargetBranchId(req, res, db);
  if (!branchId) return;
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

router.get('/master-overview', requireSuperAdmin, (_req, res) => {
  const db = getDb();
  const branchCounts = db
    .prepare(
      `SELECT COUNT(*) AS totalBranches,
              COALESCE(SUM(CASE WHEN COALESCE(is_active, 1) = 1 THEN 1 ELSE 0 END), 0) AS activeBranches,
              COALESCE(SUM(CASE WHEN COALESCE(is_active, 1) = 0 THEN 1 ELSE 0 END), 0) AS inactiveBranches
       FROM branches WHERE deleted_at IS NULL`
    )
    .get();
  const totalUsers = db.prepare(`SELECT COUNT(*) AS cnt FROM users`).get().cnt;
  const queryTotals = db
    .prepare(
      `SELECT COUNT(*) AS totalQueries,
              COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0) AS blockedQueries
       FROM queries WHERE deleted_at IS NULL`
    )
    .get();
  const detectedLeakageIncidents = db.prepare(`SELECT COUNT(*) AS cnt FROM leakage_alerts`).get().cnt;
  const branches = db
    .prepare(
      `SELECT b.id, b.name, b.code, COALESCE(b.is_active, 1) AS isActive,
              b.db_connection_name AS dbConnectionName, b.db_user AS dbUser,
              COALESCE(b.leakage_threshold, 75.0) AS leakageThreshold,
              (SELECT COUNT(*) FROM users u WHERE u.branch_id = b.id) AS userCount,
              (SELECT COUNT(*) FROM queries q INNER JOIN users u ON u.id = q.user_id WHERE u.branch_id = b.id AND q.deleted_at IS NULL) AS totalQueries,
              (SELECT COUNT(*) FROM queries q INNER JOIN users u ON u.id = q.user_id WHERE u.branch_id = b.id AND q.status = 'Blocked' AND q.deleted_at IS NULL) AS blockedQueries,
              (SELECT COUNT(*) FROM leakage_alerts a INNER JOIN users u ON u.id = a.user_id WHERE u.branch_id = b.id) AS leakageIncidentCount
       FROM branches b
       WHERE b.deleted_at IS NULL
       ORDER BY b.id ASC`
    )
    .all();

  res.json({
    ...branchCounts,
    totalDatabases: branchCounts.totalBranches,
    totalUsers,
    totalQueries: queryTotals.totalQueries,
    blockedQueries: queryTotals.blockedQueries,
    detectedLeakageIncidents,
    branches: branches.map((b) => ({ ...b, isActive: Boolean(b.isActive) })),
  });
});

router.get('/admins', requireSuperAdmin, (_req, res) => {
  const db = getDb();
  const rows = db
    .prepare(
      `SELECT u.id, u.username, u.full_name AS fullName, u.email, r.name AS role,
              u.branch_id AS branchId, b.name AS branchName, b.code AS branchCode,
              b.db_connection_name AS dbConnectionName,
              u.auth_provider AS authProvider, u.is_active AS isActive,
              COALESCE(u.account_status, CASE WHEN u.is_active = 1 THEN 'Active' ELSE 'Blocked' END) AS accountStatus,
              COALESCE(u.blocked_by_super_admin, 0) AS blockedBySuperAdmin,
              u.suspended_until AS suspendedUntil, u.status_reason AS statusReason,
              u.created_at AS createdAt, u.updated_at AS updatedAt,
              (SELECT COUNT(*) FROM user_sessions s
               WHERE s.user_id = u.id AND s.revoked_at IS NULL AND datetime(s.expires_at) > datetime('now')) AS activeSessions,
              (SELECT MAX(s.created_at) FROM user_sessions s WHERE s.user_id = u.id) AS lastLoginAt,
              (SELECT COUNT(*) FROM queries q WHERE q.user_id = u.id AND q.deleted_at IS NULL) AS queryCount
       FROM users u
       INNER JOIN roles r ON r.id = u.role_id
       INNER JOIN branches b ON b.id = u.branch_id
       WHERE u.deleted_at IS NULL
         AND COALESCE(u.account_status, 'Active') != 'Deleted'
         AND r.name IN ('Super Admin', 'Branch Admin', 'Admin')
       ORDER BY u.id ASC`
    )
    .all();

  res.json({
    admins: rows.map((a) => ({
      ...a,
      isActive: Boolean(a.isActive),
      blockedBySuperAdmin: Boolean(a.blockedBySuperAdmin),
    })),
  });
});

router.post('/admins', requireSuperAdmin, (req, res) => {
  const body = req.body ?? {};
  const fullName = String(body.fullName || '').trim();
  const email = String(body.email || '').trim().toLowerCase();
  const rawUsername = String(body.username || '').trim().toLowerCase();
  const username = rawUsername || (email ? email.split('@')[0].replace(/[^a-z0-9_.-]+/g, '_').slice(0, 24) : '');
  const password = body.password;
  const branchId = Number(body.branchId || 1);
  const roleName = ['Super Admin', 'Branch Admin', 'Admin'].includes(body.role) ? body.role : 'Branch Admin';

  if (fullName.length < 2 || fullName.length > 100 || !EMAIL_RE.test(email)) {
    res.status(400).json({ error: 'Valid full name (2-100 chars) and email are required.' });
    return;
  }
  if (!USERNAME_RE.test(username)) {
    res.status(400).json({ error: 'Username must be 3-32 valid characters.' });
    return;
  }
  if (
    typeof password !== 'string' ||
    password.length < 8 ||
    !/[A-Z]/.test(password) ||
    !/[a-z]/.test(password) ||
    !/[0-9]/.test(password)
  ) {
    res.status(400).json({
      error: 'Password must be at least 8 characters with uppercase, lowercase, and numeric characters.',
    });
    return;
  }

  const db = getDb();
  const branch = db
    .prepare(`SELECT id, name, code FROM branches WHERE id = ? AND deleted_at IS NULL`)
    .get(branchId);
  if (!branch) {
    res.status(404).json({ error: 'Target branch not found or deleted.' });
    return;
  }
  if (db.prepare(`SELECT id FROM users WHERE LOWER(email) = ?`).get(email)) {
    res.status(409).json({ error: 'An account with this email already exists.' });
    return;
  }
  if (db.prepare(`SELECT id FROM users WHERE LOWER(username) = ?`).get(username)) {
    res.status(409).json({ error: 'An account with this username already exists.' });
    return;
  }

  const roleRow = db.prepare(`SELECT id FROM roles WHERE name = ?`).get(roleName);
  if (!roleRow) {
    res.status(400).json({ error: 'Requested administrator role was not found.' });
    return;
  }

  const info = db
    .prepare(
      `INSERT INTO users
       (username, full_name, email, password_hash, role_id, branch_id, auth_provider, is_active, account_status, email_verified)
       VALUES (?, ?, ?, ?, ?, ?, 'local', 1, 'Active', 1)`
    )
    .run(username, fullName, email, hashPassword(password), roleRow.id, branchId);

  const newAdminId = Number(info.lastInsertRowid);
  db.prepare(
    `INSERT OR IGNORE INTO privacy_budgets (user_id, total_epsilon, used_epsilon, max_query_epsilon)
     VALUES (?, 5.0, 0.0, 1.0)`
  ).run(newAdminId);

  appendAuditLog(db, {
    userId: req.auth.id,
    action: 'SUPER_ADMIN_CREATED_BRANCH_ADMIN',
    details: {
      outcome: 'Created',
      actorEmail: req.auth.email,
      targetAdminId: newAdminId,
      targetEmail: email,
      role: roleName,
      branchId: branch.id,
      branchCode: branch.code,
      ip: req.ip || 'unknown',
    },
  });

  res.status(201).json({
    ok: true,
    admin: {
      id: newAdminId,
      username,
      fullName,
      email,
      role: roleName,
      branchId: branch.id,
      branchName: branch.name,
      branchCode: branch.code,
      isActive: true,
      accountStatus: 'Active',
    },
    message: `Administrator "${fullName}" (${email}) created for ${branch.name}.`,
  });
});

router.get('/admins/:id', requireSuperAdmin, (req, res) => {
  const adminId = Number(req.params.id);
  if (!Number.isInteger(adminId) || adminId <= 0) {
    res.status(400).json({ error: 'Invalid administrator ID.' });
    return;
  }

  const db = getDb();
  const admin = db
    .prepare(
      `SELECT u.id, u.username, u.full_name AS fullName, u.email, r.name AS role,
              u.branch_id AS branchId, b.name AS branchName, b.code AS branchCode,
              b.db_connection_name AS dbConnectionName,
              u.auth_provider AS authProvider, u.is_active AS isActive,
              COALESCE(u.account_status, CASE WHEN u.is_active = 1 THEN 'Active' ELSE 'Blocked' END) AS accountStatus,
              u.suspended_until AS suspendedUntil, u.status_reason AS statusReason,
              u.created_at AS createdAt, u.updated_at AS updatedAt
       FROM users u
       INNER JOIN roles r ON r.id = u.role_id
       INNER JOIN branches b ON b.id = u.branch_id
       WHERE u.id = ? AND u.deleted_at IS NULL AND r.name IN ('Super Admin', 'Branch Admin', 'Admin')`
    )
    .get(adminId);

  if (!admin) {
    res.status(404).json({ error: 'Branch administrator not found.' });
    return;
  }

  const sessions = db
    .prepare(
      `SELECT id, remember_me AS rememberMe, ip_address AS ipAddress, user_agent AS userAgent,
              expires_at AS expiresAt, revoked_at AS revokedAt, created_at AS createdAt
       FROM user_sessions
       WHERE user_id = ?
       ORDER BY id DESC LIMIT 20`
    )
    .all(adminId);

  const allAudit = getSanitizedAuditLogs(db, 120);
  const activityHistory = allAudit
    .filter((log) => log.userId === adminId || log.summary?.targetAdminId === adminId || log.summary?.targetUserId === adminId)
    .slice(0, 30);

  res.json({
    admin: { ...admin, isActive: Boolean(admin.isActive) },
    sessions: sessions.map((s) => ({
      ...s,
      rememberMe: Boolean(s.rememberMe),
      active: !s.revokedAt && Date.parse(s.expiresAt) > Date.now(),
    })),
    activityHistory,
  });
});

router.put('/admins/:id', requireSuperAdmin, (req, res) => {
  const adminId = Number(req.params.id);
  if (!Number.isInteger(adminId) || adminId <= 0) {
    res.status(400).json({ error: 'Invalid administrator ID.' });
    return;
  }

  const db = getDb();
  const target = db
    .prepare(
      `SELECT u.id, u.full_name, u.email, u.username, u.branch_id, r.name AS role
       FROM users u
       INNER JOIN roles r ON r.id = u.role_id
       WHERE u.id = ? AND u.deleted_at IS NULL AND r.name IN ('Super Admin', 'Branch Admin', 'Admin')`
    )
    .get(adminId);
  if (!target) {
    res.status(404).json({ error: 'Administrator not found.' });
    return;
  }

  const body = req.body ?? {};
  const nextFullName = 'fullName' in body ? String(body.fullName || '').trim() : target.full_name;
  const nextEmail = 'email' in body ? String(body.email || '').trim().toLowerCase() : target.email;
  const nextUsername = 'username' in body ? String(body.username || '').trim().toLowerCase() : target.username;
  const nextBranchId = 'branchId' in body ? Number(body.branchId) : target.branch_id;
  const nextRoleName = 'role' in body ? String(body.role || '') : target.role;

  if (nextFullName.length < 2 || nextFullName.length > 100 || !EMAIL_RE.test(nextEmail)) {
    res.status(400).json({ error: 'Valid full name and email are required.' });
    return;
  }
  if (nextUsername && !USERNAME_RE.test(nextUsername)) {
    res.status(400).json({ error: 'Username must be 3-32 valid characters.' });
    return;
  }
  if (!['Super Admin', 'Branch Admin', 'Admin'].includes(nextRoleName)) {
    res.status(400).json({ error: 'Invalid administrator role.' });
    return;
  }
  if (adminId === req.auth.id && target.role === 'Super Admin' && nextRoleName !== 'Super Admin') {
    res.status(400).json({ error: 'Cannot demote your own Super Admin role while signed in.' });
    return;
  }

  const branch = db.prepare(`SELECT id, name FROM branches WHERE id = ? AND deleted_at IS NULL`).get(nextBranchId);
  if (!branch) {
    res.status(404).json({ error: 'Target branch not found.' });
    return;
  }
  if (db.prepare(`SELECT id FROM users WHERE LOWER(email) = ? AND id != ?`).get(nextEmail, adminId)) {
    res.status(409).json({ error: 'Another user already uses that email address.' });
    return;
  }
  if (nextUsername && db.prepare(`SELECT id FROM users WHERE LOWER(username) = ? AND id != ?`).get(nextUsername, adminId)) {
    res.status(409).json({ error: 'Another user already uses that username.' });
    return;
  }

  const roleRow = db.prepare(`SELECT id FROM roles WHERE name = ?`).get(nextRoleName);
  db.prepare(
    `UPDATE users
     SET full_name = ?, email = ?, username = ?, branch_id = ?, role_id = ?, updated_at = datetime('now')
     WHERE id = ?`
  ).run(nextFullName, nextEmail, nextUsername || null, nextBranchId, roleRow.id, adminId);

  appendAuditLog(db, {
    userId: req.auth.id,
    action: 'SUPER_ADMIN_UPDATED_BRANCH_ADMIN',
    details: {
      outcome: 'Updated',
      actorEmail: req.auth.email,
      targetAdminId: adminId,
      targetEmail: nextEmail,
      branchId: nextBranchId,
      role: nextRoleName,
      ip: req.ip || 'unknown',
    },
  });

  res.json({ ok: true, message: `Administrator "${nextFullName}" updated.` });
});

function blockAccountBySuperAdmin(req, res, { adminOnly }) {
  const targetId = Number(req.params.id);
  if (!Number.isInteger(targetId) || targetId <= 0) {
    res.status(400).json({ error: adminOnly ? 'Invalid administrator ID.' : 'Invalid user ID.' });
    return;
  }
  if (targetId === req.auth.id) {
    res.status(400).json({ error: 'You cannot block your own active account.' });
    return;
  }

  const db = getDb();
  const roleFilter = adminOnly ? `AND r.name IN ('Super Admin', 'Branch Admin', 'Admin')` : '';
  const target = db
    .prepare(
      `SELECT u.id, u.email, u.full_name, u.branch_id, r.name AS role
       FROM users u INNER JOIN roles r ON r.id = u.role_id
       WHERE u.id = ? AND u.deleted_at IS NULL ${roleFilter}`
    )
    .get(targetId);
  if (!target) {
    res.status(404).json({ error: adminOnly ? 'Administrator not found.' : 'User not found.' });
    return;
  }

  if (target.role === 'Super Admin' || (isAdminRole(target.role) && target.branch_id === 1)) {
    const activeSuperAdmins = db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM users u INNER JOIN roles r ON r.id = u.role_id
         WHERE u.deleted_at IS NULL AND u.is_active = 1 AND COALESCE(u.account_status, 'Active') = 'Active'
           AND (r.name = 'Super Admin' OR (u.branch_id = 1 AND r.name IN ('Admin', 'Branch Admin')))
           AND u.id != ?`
      )
      .get(targetId).cnt;
    if (activeSuperAdmins === 0) {
      res.status(400).json({ error: 'Cannot block the last remaining active Super Administrator account.' });
      return;
    }
  }

  const reason = sanitizeReason(req.body?.reason) || 'Blocked by Main Administrator';
  let revokedSessions = 0;
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `UPDATE users
       SET is_active = 0, account_status = 'Blocked', blocked_by_super_admin = 1, suspended_until = NULL, status_reason = ?, updated_at = datetime('now')
       WHERE id = ?`
    ).run(reason, targetId);
    const rev = db
      .prepare(`UPDATE user_sessions SET revoked_at = datetime('now') WHERE user_id = ? AND revoked_at IS NULL`)
      .run(targetId);
    revokedSessions = Number(rev.changes || 0);
    appendAuditLog(db, {
      userId: req.auth.id,
      action: isAdminRole(target.role) ? 'SUPER_ADMIN_BLOCKED_ADMIN' : 'SUPER_ADMIN_BLOCKED_USER',
      details: {
        outcome: 'Blocked',
        actorEmail: req.auth.email,
        targetAdminId: isAdminRole(target.role) ? targetId : undefined,
        targetUserId: targetId,
        targetEmail: target.email,
        targetRole: target.role,
        branchId: target.branch_id,
        revokedSessions,
        reason,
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
    adminId: isAdminRole(target.role) ? targetId : undefined,
    userId: targetId,
    accountStatus: 'Blocked',
    blockedBySuperAdmin: true,
    revokedSessions,
    message: `${isAdminRole(target.role) ? 'Administrator' : 'User'} "${target.full_name}" blocked and ${revokedSessions} session(s) revoked. Branch database remains intact.`,
  });
}

function unblockAccountBySuperAdmin(req, res, { adminOnly }) {
  const targetId = Number(req.params.id);
  if (!Number.isInteger(targetId) || targetId <= 0) {
    res.status(400).json({ error: adminOnly ? 'Invalid administrator ID.' : 'Invalid user ID.' });
    return;
  }

  const db = getDb();
  const roleFilter = adminOnly ? `AND r.name IN ('Super Admin', 'Branch Admin', 'Admin')` : '';
  const target = db
    .prepare(
      `SELECT u.id, u.email, u.full_name, u.branch_id, r.name AS role
       FROM users u INNER JOIN roles r ON r.id = u.role_id
       WHERE u.id = ? AND u.deleted_at IS NULL ${roleFilter}`
    )
    .get(targetId);
  if (!target) {
    res.status(404).json({ error: adminOnly ? 'Administrator not found.' : 'User not found.' });
    return;
  }

  const reason = sanitizeReason(req.body?.reason) || 'Unblocked by Main Administrator';
  db.prepare(
    `UPDATE users
     SET is_active = 1, account_status = 'Active', blocked_by_super_admin = 0, suspended_until = NULL, status_reason = NULL, updated_at = datetime('now')
     WHERE id = ?`
  ).run(targetId);

  appendAuditLog(db, {
    userId: req.auth.id,
    action: isAdminRole(target.role) ? 'SUPER_ADMIN_UNBLOCKED_ADMIN' : 'SUPER_ADMIN_UNBLOCKED_USER',
    details: {
      outcome: 'Unblocked',
      actorEmail: req.auth.email,
      targetAdminId: isAdminRole(target.role) ? targetId : undefined,
      targetUserId: targetId,
      targetEmail: target.email,
      targetRole: target.role,
      branchId: target.branch_id,
      reason,
      ip: req.ip || 'unknown',
    },
  });

  res.json({
    ok: true,
    adminId: isAdminRole(target.role) ? targetId : undefined,
    userId: targetId,
    accountStatus: 'Active',
    blockedBySuperAdmin: false,
    message: `${isAdminRole(target.role) ? 'Administrator' : 'User'} "${target.full_name}" unblocked and restored.`,
  });
}

function suspendAccountBySuperAdmin(req, res, { adminOnly }) {
  const targetId = Number(req.params.id);
  if (!Number.isInteger(targetId) || targetId <= 0) {
    res.status(400).json({ error: adminOnly ? 'Invalid administrator ID.' : 'Invalid user ID.' });
    return;
  }
  if (targetId === req.auth.id) {
    res.status(400).json({ error: 'You cannot suspend your own active account.' });
    return;
  }

  const parsedUntil = parseSuspendUntil(req.body?.durationHours, req.body?.suspendedUntil);
  if (parsedUntil.error) {
    res.status(400).json({ error: parsedUntil.error });
    return;
  }

  const db = getDb();
  const roleFilter = adminOnly ? `AND r.name IN ('Super Admin', 'Branch Admin', 'Admin')` : '';
  const target = db
    .prepare(
      `SELECT u.id, u.email, u.full_name, u.branch_id, r.name AS role
       FROM users u INNER JOIN roles r ON r.id = u.role_id
       WHERE u.id = ? AND u.deleted_at IS NULL ${roleFilter}`
    )
    .get(targetId);
  if (!target) {
    res.status(404).json({ error: adminOnly ? 'Administrator not found.' : 'User not found.' });
    return;
  }

  if (target.role === 'Super Admin' || (isAdminRole(target.role) && target.branch_id === 1)) {
    const activeSuperAdmins = db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM users u INNER JOIN roles r ON r.id = u.role_id
         WHERE u.deleted_at IS NULL AND u.is_active = 1 AND COALESCE(u.account_status, 'Active') = 'Active'
           AND (r.name = 'Super Admin' OR (u.branch_id = 1 AND r.name IN ('Admin', 'Branch Admin')))
           AND u.id != ?`
      )
      .get(targetId).cnt;
    if (activeSuperAdmins === 0) {
      res.status(400).json({ error: 'Cannot suspend the last remaining active Super Administrator account.' });
      return;
    }
  }

  const reason = sanitizeReason(req.body?.reason) || 'Temporarily suspended by Main Administrator';
  let revokedSessions = 0;
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `UPDATE users
       SET is_active = 0, account_status = 'Suspended', blocked_by_super_admin = 1, suspended_until = ?, status_reason = ?, updated_at = datetime('now')
       WHERE id = ?`
    ).run(parsedUntil.iso, reason, targetId);
    const rev = db
      .prepare(`UPDATE user_sessions SET revoked_at = datetime('now') WHERE user_id = ? AND revoked_at IS NULL`)
      .run(targetId);
    revokedSessions = Number(rev.changes || 0);
    appendAuditLog(db, {
      userId: req.auth.id,
      action: isAdminRole(target.role) ? 'SUPER_ADMIN_SUSPENDED_ADMIN' : 'SUPER_ADMIN_SUSPENDED_USER',
      details: {
        outcome: 'Suspended',
        actorEmail: req.auth.email,
        targetAdminId: isAdminRole(target.role) ? targetId : undefined,
        targetUserId: targetId,
        targetEmail: target.email,
        targetRole: target.role,
        branchId: target.branch_id,
        suspendedUntil: parsedUntil.iso,
        revokedSessions,
        reason,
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
    adminId: isAdminRole(target.role) ? targetId : undefined,
    userId: targetId,
    accountStatus: 'Suspended',
    blockedBySuperAdmin: true,
    suspendedUntil: parsedUntil.iso,
    revokedSessions,
    message: `${isAdminRole(target.role) ? 'Administrator' : 'User'} "${target.full_name}" suspended until ${new Date(parsedUntil.iso).toLocaleString()}.`,
  });
}

router.patch('/admins/:id/block', requireSuperAdmin, (req, res) => blockAccountBySuperAdmin(req, res, { adminOnly: true }));
router.post('/admins/:id/block', requireSuperAdmin, (req, res) => blockAccountBySuperAdmin(req, res, { adminOnly: true }));
router.patch('/admins/:id/unblock', requireSuperAdmin, (req, res) => unblockAccountBySuperAdmin(req, res, { adminOnly: true }));
router.post('/admins/:id/unblock', requireSuperAdmin, (req, res) => unblockAccountBySuperAdmin(req, res, { adminOnly: true }));
router.patch('/admins/:id/suspend', requireSuperAdmin, (req, res) => suspendAccountBySuperAdmin(req, res, { adminOnly: true }));
router.post('/admins/:id/suspend', requireSuperAdmin, (req, res) => suspendAccountBySuperAdmin(req, res, { adminOnly: true }));

router.patch('/users/:id/block', requireSuperAdmin, (req, res) => blockAccountBySuperAdmin(req, res, { adminOnly: false }));
router.post('/users/:id/block', requireSuperAdmin, (req, res) => blockAccountBySuperAdmin(req, res, { adminOnly: false }));
router.patch('/users/:id/unblock', requireSuperAdmin, (req, res) => unblockAccountBySuperAdmin(req, res, { adminOnly: false }));
router.post('/users/:id/unblock', requireSuperAdmin, (req, res) => unblockAccountBySuperAdmin(req, res, { adminOnly: false }));
router.patch('/users/:id/suspend', requireSuperAdmin, (req, res) => suspendAccountBySuperAdmin(req, res, { adminOnly: false }));
router.post('/users/:id/suspend', requireSuperAdmin, (req, res) => suspendAccountBySuperAdmin(req, res, { adminOnly: false }));

router.post('/admins/:id/reset-password', requireSuperAdmin, (req, res) => {
  const adminId = Number(req.params.id);
  const newPassword = req.body?.newPassword;
  if (!Number.isInteger(adminId) || adminId <= 0) {
    res.status(400).json({ error: 'Invalid administrator ID.' });
    return;
  }
  if (
    typeof newPassword !== 'string' ||
    newPassword.length < 8 ||
    !/[A-Z]/.test(newPassword) ||
    !/[a-z]/.test(newPassword) ||
    !/[0-9]/.test(newPassword)
  ) {
    res.status(400).json({
      error: 'New password must be at least 8 characters with uppercase, lowercase, and numeric characters.',
    });
    return;
  }

  const db = getDb();
  const target = db
    .prepare(
      `SELECT u.id, u.email, u.full_name FROM users u INNER JOIN roles r ON r.id = u.role_id
       WHERE u.id = ? AND u.deleted_at IS NULL AND r.name IN ('Super Admin', 'Branch Admin', 'Admin')`
    )
    .get(adminId);
  if (!target) {
    res.status(404).json({ error: 'Administrator not found.' });
    return;
  }

  const reason = sanitizeReason(req.body?.reason) || 'Password reset by Super Administrator';
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(`UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?`).run(
      hashPassword(newPassword),
      adminId
    );
    if (adminId !== req.auth.id) {
      db.prepare(`UPDATE user_sessions SET revoked_at = datetime('now') WHERE user_id = ? AND revoked_at IS NULL`).run(
        adminId
      );
    }
    appendAuditLog(db, {
      userId: req.auth.id,
      action: 'SUPER_ADMIN_RESET_ADMIN_PASSWORD',
      details: {
        outcome: 'Reset',
        actorEmail: req.auth.email,
        targetAdminId: adminId,
        targetEmail: target.email,
        reason,
        ip: req.ip || 'unknown',
      },
    });
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  res.json({ ok: true, message: `Password reset for administrator "${target.full_name}" (${target.email}).` });
});

router.post('/admins/:id/revoke-sessions', requireSuperAdmin, (req, res) => {
  const adminId = Number(req.params.id);
  if (!Number.isInteger(adminId) || adminId <= 0) {
    res.status(400).json({ error: 'Invalid administrator ID.' });
    return;
  }
  const db = getDb();
  const target = db
    .prepare(`SELECT id, email, full_name FROM users WHERE id = ? AND deleted_at IS NULL`)
    .get(adminId);
  if (!target) {
    res.status(404).json({ error: 'Administrator not found.' });
    return;
  }
  const rev = db
    .prepare(`UPDATE user_sessions SET revoked_at = datetime('now') WHERE user_id = ? AND revoked_at IS NULL`)
    .run(adminId);
  const revokedCount = Number(rev.changes || 0);

  appendAuditLog(db, {
    userId: req.auth.id,
    action: 'SUPER_ADMIN_REVOKED_ADMIN_SESSIONS',
    details: {
      outcome: 'Revoked',
      actorEmail: req.auth.email,
      targetAdminId: adminId,
      targetEmail: target.email,
      revokedSessions: revokedCount,
      reason: sanitizeReason(req.body?.reason) || 'Manual session & refresh token revocation',
      ip: req.ip || 'unknown',
    },
  });

  res.json({
    ok: true,
    revokedSessions: revokedCount,
    message: `Revoked ${revokedCount} active session(s) and refresh token(s) for ${target.email}.`,
  });
});

function handleDeleteAdmin(req, res) {
  const adminId = Number(req.params.id);
  if (!Number.isInteger(adminId) || adminId <= 0) {
    res.status(400).json({ error: 'Invalid administrator ID.' });
    return;
  }
  if (adminId === req.auth.id) {
    res.status(400).json({ error: 'You cannot delete your own active Super Administrator account.' });
    return;
  }

  const body = req.body ?? {};
  const db = getDb();
  const target = db
    .prepare(
      `SELECT u.id, u.email, u.username, u.full_name, u.branch_id, r.name AS role,
              b.name AS branch_name, b.code AS branch_code, b.deleted_at AS branch_deleted_at
       FROM users u
       INNER JOIN roles r ON r.id = u.role_id
       INNER JOIN branches b ON b.id = u.branch_id
       WHERE u.id = ? AND u.deleted_at IS NULL AND r.name IN ('Super Admin', 'Branch Admin', 'Admin')`
    )
    .get(adminId);

  if (!target) {
    res.status(404).json({ error: 'Administrator not found or already deleted.' });
    return;
  }

  if (target.role === 'Super Admin' || target.branch_id === 1) {
    const otherSuperAdmins = db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM users u INNER JOIN roles r ON r.id = u.role_id
         WHERE u.deleted_at IS NULL AND u.is_active = 1 AND COALESCE(u.account_status, 'Active') = 'Active'
           AND (r.name = 'Super Admin' OR (u.branch_id = 1 AND r.name IN ('Admin', 'Branch Admin')))
           AND u.id != ?`
      )
      .get(adminId).cnt;
    if (otherSuperAdmins === 0) {
      res.status(400).json({ error: 'Cannot delete the last remaining active Super Administrator account.' });
      return;
    }
  }

  const confirmText = String(body.confirmText || '').trim().toLowerCase();
  if (body.confirmDelete !== true && confirmText !== target.email.toLowerCase()) {
    res.status(400).json({
      error: `Explicit confirmation is required. Enter "${target.email}" or confirm deletion.`,
    });
    return;
  }

  const otherBranchAdmins = db
    .prepare(
      `SELECT COUNT(*) AS cnt FROM users u INNER JOIN roles r ON r.id = u.role_id
       WHERE u.branch_id = ? AND u.id != ? AND u.deleted_at IS NULL
         AND u.is_active = 1 AND COALESCE(u.account_status, 'Active') = 'Active'
         AND r.name IN ('Super Admin', 'Branch Admin', 'Admin')`
    )
    .get(target.branch_id, adminId).cnt;

  const reassignToUserId = body.reassignToAdminId ? Number(body.reassignToAdminId) : null;
  let reassignedEmail = null;
  if (!target.branch_deleted_at && target.branch_id !== 1 && otherBranchAdmins === 0) {
    if (!reassignToUserId || !Number.isInteger(reassignToUserId) || reassignToUserId === adminId) {
      res.status(409).json({
        error: `Administrator "${target.full_name}" is the sole active admin for branch "${target.branch_name}". Reassign branch ownership to another administrator or branch user before deletion.`,
        requiresReassignment: true,
        branchId: target.branch_id,
      });
      return;
    }
    const candidate = db
      .prepare(
        `SELECT id, email, full_name FROM users
         WHERE id = ? AND deleted_at IS NULL AND is_active = 1
           AND COALESCE(account_status, 'Active') = 'Active'
           AND COALESCE(blocked_by_super_admin, 0) = 0`
      )
      .get(reassignToUserId);
    if (!candidate) {
      res.status(404).json({ error: 'Selected replacement administrator was not found or is inactive.' });
      return;
    }
    const branchAdminRole = db.prepare(`SELECT id FROM roles WHERE name = 'Branch Admin'`).get()
      || db.prepare(`SELECT id FROM roles WHERE name = 'Admin'`).get();
    db.prepare(`UPDATE users SET branch_id = ?, role_id = ?, updated_at = datetime('now') WHERE id = ?`).run(
      target.branch_id,
      branchAdminRole.id,
      candidate.id
    );
    reassignedEmail = candidate.email;
  }

  const reason = sanitizeReason(body.reason) || 'Permanently deleted by Super Administrator';
  const suffix = `__deleted_${adminId}_${Date.now()}`;
  const archivedEmail = `${target.email}${suffix}`;
  const archivedUser = target.username ? `${target.username}${suffix}` : null;

  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(`UPDATE user_sessions SET revoked_at = datetime('now') WHERE user_id = ? AND revoked_at IS NULL`).run(
      adminId
    );
    db.prepare(
      `UPDATE users
       SET is_active = 0,
           account_status = 'Deleted',
           password_hash = NULL,
           google_sub = NULL,
           verification_token = NULL,
           status_reason = ?,
           email = ?,
           username = ?,
           deleted_at = datetime('now'),
           deleted_by = ?,
           updated_at = datetime('now')
       WHERE id = ?`
    ).run(reason, archivedEmail, archivedUser, req.auth.id, adminId);

    appendAuditLog(db, {
      userId: req.auth.id,
      action: 'SUPER_ADMIN_DELETED_ADMIN',
      details: {
        outcome: 'Deleted',
        actorEmail: req.auth.email,
        targetAdminId: adminId,
        targetEmail: target.email,
        branchId: target.branch_id,
        reassignedTo: reassignedEmail,
        reason,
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
    deletedAdminId: adminId,
    reassignedTo: reassignedEmail,
    message: `Administrator "${target.full_name}" (${target.email}) permanently removed; audit history preserved.${reassignedEmail ? ` Ownership transferred to ${reassignedEmail}.` : ''}`,
  });
}

router.delete('/admins/:id', requireSuperAdmin, handleDeleteAdmin);
router.post('/admins/:id/delete', requireSuperAdmin, handleDeleteAdmin);

router.get('/branches', (req, res) => {
  const db = getDb();
  const whereClause = isSuperAdminAuth(req.auth) ? 'b.deleted_at IS NULL' : 'b.deleted_at IS NULL AND b.id = ?';
  const params = isSuperAdminAuth(req.auth) ? [] : [req.auth.branchId];
  const rows = db
    .prepare(
      `SELECT b.id, b.name, b.code, b.db_connection_name AS dbConnectionName,
              b.db_user AS dbUser, COALESCE(b.is_active, 1) AS isActive,
              COALESCE(b.status, CASE WHEN COALESCE(b.is_active, 1) = 1 THEN 'Active' ELSE 'Blocked' END) AS status,
              b.suspended_until AS suspendedUntil, b.status_reason AS statusReason,
              COALESCE(b.db_access_enabled, 1) AS dbAccessEnabled,
              COALESCE(b.api_credentials_revoked, 0) AS apiCredentialsRevoked,
              COALESCE(b.api_key_version, 1) AS apiKeyVersion,
              COALESCE(b.leakage_threshold, 75.0) AS leakageThreshold,
              CASE WHEN b.server_admin_passcode_hash IS NOT NULL THEN 1 ELSE 0 END AS hasUniquePasscode,
              b.created_at AS createdAt, b.updated_at AS updatedAt,
              (SELECT COUNT(*) FROM users u WHERE u.branch_id = b.id AND u.deleted_at IS NULL AND u.is_active = 1) AS userCount,
              (SELECT COUNT(*) FROM branch_datasets bd WHERE bd.branch_id = b.id) AS datasetCount,
              (SELECT COUNT(*) FROM queries q INNER JOIN users u ON u.id = q.user_id WHERE u.branch_id = b.id AND q.deleted_at IS NULL) AS totalQueries,
              (SELECT COUNT(*) FROM queries q INNER JOIN users u ON u.id = q.user_id WHERE u.branch_id = b.id AND q.status = 'Blocked' AND q.deleted_at IS NULL) AS blockedQueries,
              (SELECT COUNT(*) FROM leakage_alerts a INNER JOIN users u ON u.id = a.user_id WHERE u.branch_id = b.id) AS leakageIncidentCount,
              (SELECT u.email FROM users u INNER JOIN roles r ON r.id = u.role_id
               WHERE u.branch_id = b.id AND u.deleted_at IS NULL AND r.name IN ('Admin', 'Branch Admin', 'Super Admin')
               ORDER BY u.id ASC LIMIT 1) AS primaryAdminEmail,
              (SELECT GROUP_CONCAT(u.email, ', ') FROM users u INNER JOIN roles r ON r.id = u.role_id
               WHERE u.branch_id = b.id AND u.deleted_at IS NULL AND r.name IN ('Admin', 'Branch Admin', 'Super Admin')) AS adminEmails
       FROM branches b
       WHERE ${whereClause}
       ORDER BY b.id ASC`
    )
    .all(...params);

  res.json({
    branches: rows.map((r) => ({
      ...r,
      isActive: Boolean(r.isActive),
      dbAccessEnabled: Boolean(r.dbAccessEnabled),
      apiCredentialsRevoked: Boolean(r.apiCredentialsRevoked),
    })),
  });
});

router.get('/branches/:id', requireSuperAdmin, (req, res) => {
  const branchId = Number(req.params.id);
  if (!Number.isInteger(branchId) || branchId <= 0) {
    res.status(400).json({ error: 'Invalid branch ID.' });
    return;
  }
  const db = getDb();
  const branch = db
    .prepare(
      `SELECT id, name, code, db_connection_name AS dbConnectionName, db_user AS dbUser,
              COALESCE(is_active, 1) AS isActive,
              COALESCE(status, CASE WHEN COALESCE(is_active, 1) = 1 THEN 'Active' ELSE 'Blocked' END) AS status,
              suspended_until AS suspendedUntil, status_reason AS statusReason,
              COALESCE(db_access_enabled, 1) AS dbAccessEnabled,
              COALESCE(api_credentials_revoked, 0) AS apiCredentialsRevoked,
              COALESCE(api_key_version, 1) AS apiKeyVersion,
              COALESCE(leakage_threshold, 75.0) AS leakageThreshold,
              created_at AS createdAt, updated_at AS updatedAt
       FROM branches WHERE id = ? AND deleted_at IS NULL`
    )
    .get(branchId);
  if (!branch) {
    res.status(404).json({ error: 'Branch not found.' });
    return;
  }
  const admins = db
    .prepare(
      `SELECT u.id, u.full_name AS fullName, u.email, r.name AS role,
              COALESCE(u.account_status, CASE WHEN u.is_active = 1 THEN 'Active' ELSE 'Blocked' END) AS accountStatus
       FROM users u INNER JOIN roles r ON r.id = u.role_id
       WHERE u.branch_id = ? AND u.deleted_at IS NULL AND r.name IN ('Super Admin', 'Branch Admin', 'Admin')`
    )
    .all(branchId);
  const recentQueries = db
    .prepare(
      `SELECT q.id, u.email AS userEmail, q.operation_type AS operationType, q.target_attribute AS targetAttribute,
              q.status, q.risk_score AS riskScore, q.created_at AS createdAt
       FROM queries q INNER JOIN users u ON u.id = q.user_id
       WHERE u.branch_id = ? AND q.deleted_at IS NULL
       ORDER BY q.id DESC LIMIT 12`
    )
    .all(branchId);
  const backups = db
    .prepare(
      `SELECT id, backup_path AS backupPath, checksum_sha256 AS checksumSha256,
              table_count AS tableCount, row_count AS rowCount, verified, created_at AS createdAt
       FROM branch_backups WHERE branch_id = ? ORDER BY id DESC LIMIT 10`
    )
    .all(branchId);

  res.json({
    branch: {
      ...branch,
      isActive: Boolean(branch.isActive),
      dbAccessEnabled: Boolean(branch.dbAccessEnabled),
      apiCredentialsRevoked: Boolean(branch.apiCredentialsRevoked),
    },
    admins,
    recentQueries,
    backups,
  });
});

router.post('/branches', requireSuperAdmin, (req, res) => {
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

  const leakageThreshold =
    body.leakageThreshold !== undefined ? Number(body.leakageThreshold) : 75.0;
  if (!Number.isFinite(leakageThreshold) || leakageThreshold < 10 || leakageThreshold > 100) {
    res.status(400).json({ error: 'Leakage threshold must be between 10 and 100.' });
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

  const info = db
    .prepare(
      `INSERT INTO branches (name, code, server_admin_passcode_hash, server_admin_passcode_fp, is_active, leakage_threshold)
       VALUES (?, ?, ?, ?, 1, ?)`
    )
    .run(name, code, hashPassword(serverAdminPasscode), fp, leakageThreshold);

  const newBranchId = Number(info.lastInsertRowid);
  const provisioned = provisionBranchStorage(db, newBranchId, code);

  appendAuditLog(db, {
    userId: req.auth.id,
    action: 'ADMIN_BRANCH_CREATED',
    details: {
      outcome: 'Created',
      branchId: newBranchId,
      branchCode: code,
      dbName: provisioned.dbName,
      leakageThreshold,
      ip: req.ip || 'unknown',
    },
  });

  res.status(201).json({
    ok: true,
    branch: {
      id: newBranchId,
      name,
      code,
      dbConnectionName: provisioned.dbName,
      dbUser: provisioned.dbUser,
      isActive: true,
      leakageThreshold,
      hasUniquePasscode: 1,
    },
  });
});

router.put('/branches/:id', requireSuperAdmin, (req, res) => {
  const branchId = Number(req.params.id);
  if (!Number.isInteger(branchId) || branchId <= 0) {
    res.status(400).json({ error: 'Invalid branch ID.' });
    return;
  }

  const db = getDb();
  const branch = db
    .prepare(
      `SELECT id, name, code, COALESCE(is_active, 1) AS isActive, COALESCE(leakage_threshold, 75.0) AS leakageThreshold
       FROM branches WHERE id = ? AND deleted_at IS NULL`
    )
    .get(branchId);
  if (!branch) {
    res.status(404).json({ error: 'Branch not found.' });
    return;
  }

  const body = req.body ?? {};
  let nextName = branch.name;
  if ('name' in body) {
    const trimmed = String(body.name || '').trim();
    if (trimmed.length < 2 || trimmed.length > 80) {
      res.status(400).json({ error: 'Branch name must be 2-80 characters.' });
      return;
    }
    nextName = trimmed;
  }

  let nextActive = Boolean(branch.isActive);
  if ('isActive' in body) {
    if (typeof body.isActive !== 'boolean') {
      res.status(400).json({ error: 'isActive must be a boolean.' });
      return;
    }
    if ((branch.id === 1 || branch.code === 'main') && !body.isActive) {
      res.status(400).json({ error: 'Main Branch cannot be deactivated.' });
      return;
    }
    if (branch.id === req.auth.branchId && !body.isActive) {
      res.status(400).json({ error: 'Cannot deactivate your own active session branch.' });
      return;
    }
    nextActive = body.isActive;
  }

  let nextThreshold = Number(branch.leakageThreshold);
  if ('leakageThreshold' in body) {
    const val = Number(body.leakageThreshold);
    if (!Number.isFinite(val) || val < 10 || val > 100) {
      res.status(400).json({ error: 'Leakage threshold must be between 10 and 100.' });
      return;
    }
    nextThreshold = val;
  }

  db.prepare(
    `UPDATE branches
     SET name = ?,
         is_active = ?,
         status = CASE WHEN ? = 1 THEN 'Active' ELSE 'Blocked' END,
         suspended_until = CASE WHEN ? = 1 THEN NULL ELSE suspended_until END,
         db_access_enabled = CASE WHEN ? = 1 THEN 1 ELSE 0 END,
         leakage_threshold = ?,
         updated_at = datetime('now')
     WHERE id = ?`
  ).run(nextName, nextActive ? 1 : 0, nextActive ? 1 : 0, nextActive ? 1 : 0, nextActive ? 1 : 0, nextThreshold, branchId);

  if (!nextActive) {
    db.prepare(
      `UPDATE user_sessions SET revoked_at = datetime('now')
       WHERE revoked_at IS NULL AND user_id IN (SELECT id FROM users WHERE branch_id = ?)`
    ).run(branchId);
  }

  let assignedAdminEmail = null;
  if (typeof body.assignAdminEmail === 'string' && body.assignAdminEmail.trim()) {
    const targetEmail = body.assignAdminEmail.trim().toLowerCase();
    const targetUser = db
      .prepare(
        `SELECT id, email, branch_id, deleted_at, is_active,
                COALESCE(account_status, 'Active') AS account_status,
                COALESCE(blocked_by_super_admin, 0) AS blocked_by_super_admin
         FROM users WHERE LOWER(email) = ?`
      )
      .get(targetEmail);
    if (!targetUser || targetUser.deleted_at) {
      res.status(404).json({ error: `No active user found with email "${targetEmail}".` });
      return;
    }
    if (targetUser.blocked_by_super_admin || targetUser.account_status !== 'Active' || !targetUser.is_active) {
      res.status(409).json({
        error: `Account "${targetEmail}" is currently blocked or suspended. Unblock the account before assigning branch admin ownership.`,
      });
      return;
    }
    const branchAdminRole = db.prepare(`SELECT id FROM roles WHERE name = 'Branch Admin'`).get()
      || db.prepare(`SELECT id FROM roles WHERE name = 'Admin'`).get();
    db.prepare(`UPDATE users SET branch_id = ?, role_id = ?, updated_at = datetime('now') WHERE id = ?`).run(
      branchId,
      branchAdminRole.id,
      targetUser.id
    );
    assignedAdminEmail = targetUser.email;
  }

  appendAuditLog(db, {
    userId: req.auth.id,
    action: 'ADMIN_BRANCH_UPDATED',
    details: {
      outcome: 'Updated',
      branchId,
      name: nextName,
      isActive: nextActive,
      leakageThreshold: nextThreshold,
      assignedAdminEmail,
      ip: req.ip || 'unknown',
    },
  });

  res.json({
    ok: true,
    branch: {
      id: branchId,
      name: nextName,
      code: branch.code,
      isActive: nextActive,
      leakageThreshold: nextThreshold,
      assignedAdminEmail,
    },
  });
});

function handleBlockBranch(req, res) {
  const branchId = Number(req.params.id);
  if (!Number.isInteger(branchId) || branchId <= 0) {
    res.status(400).json({ error: 'Invalid branch ID.' });
    return;
  }

  const db = getDb();
  const branch = db
    .prepare(`SELECT id, name, code, COALESCE(is_active, 1) AS isActive FROM branches WHERE id = ? AND deleted_at IS NULL`)
    .get(branchId);

  if (!branch) {
    res.status(404).json({ error: 'Branch not found.' });
    return;
  }
  if (branch.id === 1 || branch.code === 'main') {
    res.status(400).json({ error: 'Main Branch cannot be blocked.' });
    return;
  }
  if (branch.id === req.auth.branchId) {
    res.status(400).json({ error: 'Cannot block your own active session branch.' });
    return;
  }

  const reason = sanitizeReason(req.body?.reason) || 'Blocked by Super Administrator';
  let revokedSessions = 0;
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `UPDATE branches
       SET is_active = 0, status = 'Blocked', db_access_enabled = 0, suspended_until = NULL, status_reason = ?, updated_at = datetime('now')
       WHERE id = ?`
    ).run(reason, branchId);
    const rev = db
      .prepare(
        `UPDATE user_sessions SET revoked_at = datetime('now')
         WHERE revoked_at IS NULL AND user_id IN (SELECT id FROM users WHERE branch_id = ?)`
      )
      .run(branchId);
    revokedSessions = Number(rev.changes || 0);

    appendAuditLog(db, {
      userId: req.auth.id,
      action: 'ADMIN_BRANCH_BLOCKED',
      details: {
        outcome: 'Blocked',
        actorEmail: req.auth.email,
        branchId,
        branchName: branch.name,
        branchCode: branch.code,
        revokedSessions,
        reason,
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
    branch: { id: branch.id, name: branch.name, code: branch.code, isActive: false, status: 'Blocked', dbAccessEnabled: false },
    revokedSessions,
    message: `Branch "${branch.name}" (${branch.code}) blocked. All user logins, sessions, and app database access disabled; branch data safely preserved.`,
  });
}

function handleUnblockBranch(req, res) {
  const branchId = Number(req.params.id);
  if (!Number.isInteger(branchId) || branchId <= 0) {
    res.status(400).json({ error: 'Invalid branch ID.' });
    return;
  }

  const db = getDb();
  const branch = db
    .prepare(`SELECT id, name, code FROM branches WHERE id = ? AND deleted_at IS NULL`)
    .get(branchId);

  if (!branch) {
    res.status(404).json({ error: 'Branch not found.' });
    return;
  }

  const reason = sanitizeReason(req.body?.reason) || 'Restored by Super Administrator';
  db.prepare(
    `UPDATE branches
     SET is_active = 1, status = 'Active', db_access_enabled = 1, suspended_until = NULL, status_reason = NULL, updated_at = datetime('now')
     WHERE id = ?`
  ).run(branchId);
  appendAuditLog(db, {
    userId: req.auth.id,
    action: 'ADMIN_BRANCH_UNBLOCKED',
    details: {
      outcome: 'Unblocked',
      actorEmail: req.auth.email,
      branchId,
      branchName: branch.name,
      branchCode: branch.code,
      reason,
      ip: req.ip || 'unknown',
    },
  });

  res.json({
    ok: true,
    branch: { id: branch.id, name: branch.name, code: branch.code, isActive: true, status: 'Active', dbAccessEnabled: true },
    message: `Branch "${branch.name}" (${branch.code}) unblocked and restored.`,
  });
}

function handleSuspendBranch(req, res) {
  const branchId = Number(req.params.id);
  if (!Number.isInteger(branchId) || branchId <= 0) {
    res.status(400).json({ error: 'Invalid branch ID.' });
    return;
  }

  const parsedUntil = parseSuspendUntil(req.body?.durationHours, req.body?.suspendedUntil);
  if (parsedUntil.error) {
    res.status(400).json({ error: parsedUntil.error });
    return;
  }

  const db = getDb();
  const branch = db
    .prepare(`SELECT id, name, code FROM branches WHERE id = ? AND deleted_at IS NULL`)
    .get(branchId);

  if (!branch) {
    res.status(404).json({ error: 'Branch not found.' });
    return;
  }
  if (branch.id === 1 || branch.code === 'main') {
    res.status(400).json({ error: 'Main Branch cannot be suspended.' });
    return;
  }
  if (branch.id === req.auth.branchId) {
    res.status(400).json({ error: 'Cannot suspend your own active session branch.' });
    return;
  }

  const reason = sanitizeReason(req.body?.reason) || 'Temporarily suspended by Super Administrator';
  let revokedSessions = 0;
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `UPDATE branches
       SET is_active = 0, status = 'Suspended', db_access_enabled = 0, suspended_until = ?, status_reason = ?, updated_at = datetime('now')
       WHERE id = ?`
    ).run(parsedUntil.iso, reason, branchId);
    const rev = db
      .prepare(
        `UPDATE user_sessions SET revoked_at = datetime('now')
         WHERE revoked_at IS NULL AND user_id IN (SELECT id FROM users WHERE branch_id = ?)`
      )
      .run(branchId);
    revokedSessions = Number(rev.changes || 0);

    appendAuditLog(db, {
      userId: req.auth.id,
      action: 'ADMIN_BRANCH_SUSPENDED',
      details: {
        outcome: 'Suspended',
        actorEmail: req.auth.email,
        branchId,
        branchName: branch.name,
        branchCode: branch.code,
        suspendedUntil: parsedUntil.iso,
        revokedSessions,
        reason,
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
    branch: {
      id: branch.id,
      name: branch.name,
      code: branch.code,
      isActive: false,
      status: 'Suspended',
      suspendedUntil: parsedUntil.iso,
      dbAccessEnabled: false,
    },
    revokedSessions,
    message: `Branch "${branch.name}" (${branch.code}) suspended until ${new Date(parsedUntil.iso).toLocaleString()}.`,
  });
}

function handleToggleBranchDbAccess(req, res) {
  const branchId = Number(req.params.id);
  const enabled = req.body?.enabled;
  if (!Number.isInteger(branchId) || branchId <= 0 || typeof enabled !== 'boolean') {
    res.status(400).json({ error: 'Valid branch ID and boolean enabled flag are required.' });
    return;
  }
  const db = getDb();
  const branch = db
    .prepare(`SELECT id, name, code FROM branches WHERE id = ? AND deleted_at IS NULL`)
    .get(branchId);
  if (!branch) {
    res.status(404).json({ error: 'Branch not found.' });
    return;
  }
  const reason = sanitizeReason(req.body?.reason) || (enabled ? 'Database access enabled' : 'Database access disabled');
  db.prepare(`UPDATE branches SET db_access_enabled = ?, updated_at = datetime('now') WHERE id = ?`).run(
    enabled ? 1 : 0,
    branchId
  );
  appendAuditLog(db, {
    userId: req.auth.id,
    action: enabled ? 'SUPER_ADMIN_BRANCH_DB_ENABLED' : 'SUPER_ADMIN_BRANCH_DB_DISABLED',
    details: {
      outcome: enabled ? 'Enabled' : 'Disabled',
      actorEmail: req.auth.email,
      branchId,
      branchCode: branch.code,
      reason,
      ip: req.ip || 'unknown',
    },
  });
  res.json({
    ok: true,
    branchId,
    dbAccessEnabled: enabled,
    message: `Database access ${enabled ? 'enabled' : 'disabled'} for branch "${branch.name}".`,
  });
}

router.patch('/branches/:id/block', requireSuperAdmin, handleBlockBranch);
router.post('/branches/:id/block', requireSuperAdmin, handleBlockBranch);
router.patch('/branches/:id/unblock', requireSuperAdmin, handleUnblockBranch);
router.post('/branches/:id/unblock', requireSuperAdmin, handleUnblockBranch);
router.patch('/branches/:id/suspend', requireSuperAdmin, handleSuspendBranch);
router.post('/branches/:id/suspend', requireSuperAdmin, handleSuspendBranch);
router.patch('/branches/:id/db-access', requireSuperAdmin, handleToggleBranchDbAccess);
router.post('/branches/:id/db-access', requireSuperAdmin, handleToggleBranchDbAccess);

router.post('/branches/:id/revoke-credentials', requireSuperAdmin, (req, res) => {
  const branchId = Number(req.params.id);
  if (!Number.isInteger(branchId) || branchId <= 0) {
    res.status(400).json({ error: 'Invalid branch ID.' });
    return;
  }
  const db = getDb();
  const branch = db
    .prepare(`SELECT id, name, code, COALESCE(api_key_version, 1) AS apiKeyVersion FROM branches WHERE id = ? AND deleted_at IS NULL`)
    .get(branchId);
  if (!branch) {
    res.status(404).json({ error: 'Branch not found.' });
    return;
  }
  if (branch.id === 1 || branch.code === 'main') {
    res.status(400).json({ error: 'Main Branch master API credentials cannot be revoked directly.' });
    return;
  }
  const reason = sanitizeReason(req.body?.reason) || 'API and database credentials revoked by Super Administrator';
  let revokedSessions = 0;
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `UPDATE branches
       SET api_credentials_revoked = 1,
           db_credentials_enc = NULL,
           api_key_version = COALESCE(api_key_version, 1) + 1,
           updated_at = datetime('now')
       WHERE id = ?`
    ).run(branchId);
    const rev = db
      .prepare(
        `UPDATE user_sessions SET revoked_at = datetime('now')
         WHERE revoked_at IS NULL AND user_id IN (SELECT id FROM users WHERE branch_id = ?)`
      )
      .run(branchId);
    revokedSessions = Number(rev.changes || 0);
    appendAuditLog(db, {
      userId: req.auth.id,
      action: 'SUPER_ADMIN_BRANCH_CREDENTIALS_REVOKED',
      details: {
        outcome: 'Revoked',
        actorEmail: req.auth.email,
        branchId,
        branchCode: branch.code,
        revokedSessions,
        reason,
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
    branchId,
    apiCredentialsRevoked: true,
    revokedSessions,
    message: `API and database credentials revoked for "${branch.name}" (${revokedSessions} active session(s) cleared).`,
  });
});

router.post('/branches/:id/rotate-credentials', requireSuperAdmin, (req, res) => {
  const branchId = Number(req.params.id);
  if (!Number.isInteger(branchId) || branchId <= 0) {
    res.status(400).json({ error: 'Invalid branch ID.' });
    return;
  }
  const db = getDb();
  const branch = db
    .prepare(`SELECT id, name, code FROM branches WHERE id = ? AND deleted_at IS NULL`)
    .get(branchId);
  if (!branch) {
    res.status(404).json({ error: 'Branch not found.' });
    return;
  }
  const provisioned = provisionBranchStorage(db, branchId, branch.code);
  db.prepare(
    `UPDATE branches
     SET api_credentials_revoked = 0,
         api_key_version = COALESCE(api_key_version, 1) + 1,
         updated_at = datetime('now')
     WHERE id = ?`
  ).run(branchId);
  appendAuditLog(db, {
    userId: req.auth.id,
    action: 'SUPER_ADMIN_BRANCH_CREDENTIALS_ROTATED',
    details: {
      outcome: 'Rotated',
      actorEmail: req.auth.email,
      branchId,
      branchCode: branch.code,
      dbName: provisioned.dbName,
      ip: req.ip || 'unknown',
    },
  });
  res.json({
    ok: true,
    branchId,
    apiCredentialsRevoked: false,
    message: `Fresh encrypted database credentials provisioned for "${branch.name}".`,
  });
});

function handleDeleteBranch(req, res) {
  const branchId = Number(req.params.id);
  if (!Number.isInteger(branchId) || branchId <= 0) {
    res.status(400).json({ error: 'Invalid branch ID.' });
    return;
  }

  const isMainAdmin = isSuperAdminAuth(req.auth);
  if (!isMainAdmin) {
    res.status(403).json({
      error: 'Only a Main Branch Admin or Super Admin can delete admin branches.',
    });
    return;
  }

  const body = req.body ?? {};
  const rawPasscode = String(body.adminPasscode || body.passcode || '').trim();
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

  const confirmCode = String(body.confirmBranchCode || '').trim().toLowerCase();
  if (body.confirmDelete !== true && confirmCode !== branch.code.toLowerCase()) {
    res.status(400).json({
      error: `Explicit confirmation is required before deleting branch "${branch.name}".`,
    });
    return;
  }

  const adminUser = db.prepare(`SELECT password_hash, auth_provider FROM users WHERE id = ?`).get(req.auth.id);
  const hasLocalPassword = Boolean(adminUser?.password_hash);
  const mainServerCheck = verifyServerAdminPasscode(db, rawPasscode, 1);

  if (!rawPasscode && (hasLocalPassword || mainServerCheck.configured)) {
    res.status(400).json({ error: 'Main Admin passcode verification is required to delete a branch.' });
    return;
  }

  const matchesOwnAdminLogin = Boolean(hasLocalPassword && verifyPassword(rawPasscode, adminUser.password_hash));
  const matchesMainServerPasscode = Boolean(mainServerCheck.configured && mainServerCheck.valid);
  const matchesTargetBranchPasscode = Boolean(
    branch.server_admin_passcode_hash && verifyPassword(rawPasscode, branch.server_admin_passcode_hash)
  );
  const matchesGoogleEmailConfirm = Boolean(
    !hasLocalPassword &&
      !mainServerCheck.configured &&
      (body.confirmDelete === true || rawPasscode.toLowerCase() === req.auth.email.toLowerCase())
  );

  const authorized =
    matchesOwnAdminLogin ||
    matchesMainServerPasscode ||
    matchesTargetBranchPasscode ||
    matchesGoogleEmailConfirm;

  if (!authorized) {
    appendAuditLog(db, {
      userId: req.auth.id,
      action: 'ADMIN_BRANCH_DELETE_DENIED',
      details: {
        outcome: 'Denied',
        actorEmail: req.auth.email,
        targetBranchId: branch.id,
        branchCode: branch.code,
        ip: req.ip || 'unknown',
      },
    });
    res.status(401).json({
      error:
        'Invalid passcode. Enter your Main Admin login passcode, Main Server Admin Passcode, or the target branch Server Admin Passcode.',
    });
    return;
  }

  let backupInfo;
  try {
    backupInfo = backupAndDeleteBranchStorage(db, branch, req.auth.id);
  } catch (backupErr) {
    res.status(500).json({
      error: backupErr instanceof Error ? backupErr.message : 'Verified branch backup failed; branch database was not deleted.',
    });
    return;
  }

  const archivedCode = `${branch.code}__deleted_${branch.id}_${Date.now()}`;
  const reason = sanitizeReason(body.reason) || 'Permanently deleted by Super Administrator after verified backup';
  let deactivatedUsers = 0;

  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(
      `UPDATE user_sessions
       SET revoked_at = datetime('now')
       WHERE revoked_at IS NULL AND user_id IN (SELECT id FROM users WHERE branch_id = ?)`
    ).run(branchId);

    const userUpdate = db
      .prepare(`UPDATE users SET is_active = 0, account_status = 'Blocked', updated_at = datetime('now') WHERE branch_id = ? AND is_active = 1`)
      .run(branchId);
    deactivatedUsers = Number(userUpdate.changes || 0);

    db.prepare(
      `UPDATE branches
       SET deleted_at = datetime('now'),
           deleted_by = ?,
           is_active = 0,
           status = 'Deleted',
           status_reason = ?,
           db_access_enabled = 0,
           api_credentials_revoked = 1,
           db_credentials_enc = NULL,
           code = ?,
           server_admin_passcode_hash = NULL,
           server_admin_passcode_fp = NULL,
           updated_at = datetime('now')
       WHERE id = ? AND deleted_at IS NULL`
    ).run(req.auth.id, reason, archivedCode, branchId);

    appendAuditLog(db, {
      userId: req.auth.id,
      action: 'ADMIN_BRANCH_DELETED',
      details: {
        outcome: 'Deleted',
        actorEmail: req.auth.email,
        deletedBranchId: branch.id,
        branchName: branch.name,
        branchCode: branch.code,
        deactivatedUsers,
        backupFile: backupInfo.backupFile,
        backupChecksumSha256: backupInfo.checksumSha256,
        reason,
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
    backup: backupInfo,
    message: `Branch "${branch.name}" (${branch.code}) deleted after verified backup (${backupInfo.backupFile}).`,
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
  const branchId = resolveTargetBranchId(req, res, db);
  if (!branchId) return;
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
  const params = [branchId];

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
  const row = isSuperAdminAuth(req.auth)
    ? db
        .prepare(
          `SELECT q.id, q.user_id, u.email AS user_email, u.full_name AS user_name,
                  q.dataset_name, q.query_text, q.operation_type, q.target_attribute, q.filter_predicate,
                  q.status, q.block_reason, q.similarity_score, q.risk_score, q.risk_level, q.epsilon_cost,
                  q.noisy_result_json, q.recommended_action, q.created_at
           FROM queries q
           INNER JOIN users u ON u.id = q.user_id
           WHERE q.id = ? AND q.deleted_at IS NULL`
        )
        .get(queryId)
    : db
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
  const row = isSuperAdminAuth(req.auth)
    ? db
        .prepare(
          `SELECT q.id, q.user_id, q.status
           FROM queries q
           WHERE q.id = ? AND q.deleted_at IS NULL`
        )
        .get(queryId)
    : db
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
  const existing = isSuperAdminAuth(req.auth)
    ? db
        .prepare(
          `SELECT q.id
           FROM queries q
           WHERE q.id IN (${placeholders}) AND q.deleted_at IS NULL`
        )
        .all(...normalizedIds)
    : db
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
