import { Router } from 'express';
import { getDb } from '../db.js';
import { requireAuth } from '../middleware/auth.js';

export const dashboardRouter = Router();
dashboardRouter.use(requireAuth);

dashboardRouter.get('/summary', (req, res) => {
  const db = getDb();
  const userId = req.auth.id;

  const stats = db
    .prepare(
      `SELECT COUNT(*) AS totalQueries,
              COALESCE(SUM(CASE WHEN status = 'Allowed' THEN 1 ELSE 0 END), 0) AS allowedQueries,
              COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0) AS blockedQueries,
              COALESCE(ROUND(AVG(risk_score), 1), 0) AS avgRiskScore,
              COALESCE(MAX(risk_score), 0) AS peakRiskScore
       FROM queries
       WHERE user_id = ? AND deleted_at IS NULL`
    )
    .get(userId);

  const budget = db
    .prepare(`SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id = ?`)
    .get(userId);

  const totalEps = budget?.total_epsilon ?? 5.0;
  const usedEps = budget?.used_epsilon ?? 0.0;
  const remaining = Math.round(Math.max(0, totalEps - usedEps) * 10000) / 10000;

  const unread = db
    .prepare(`SELECT COUNT(*) AS cnt FROM leakage_alerts WHERE user_id = ? AND is_read = 0`)
    .get(userId).cnt;

  const daily = db
    .prepare(
      `SELECT date(created_at) AS day, COUNT(*) AS total,
              COALESCE(SUM(CASE WHEN status = 'Allowed' THEN 1 ELSE 0 END), 0) AS allowed,
              COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0) AS blocked,
              COALESCE(ROUND(AVG(risk_score), 1), 0) AS avgRisk
       FROM queries
       WHERE user_id = ? AND deleted_at IS NULL
       GROUP BY date(created_at)
       ORDER BY day ASC
       LIMIT 14`
    )
    .all(userId);

  const risk = db
    .prepare(
      `SELECT id, risk_score AS riskScore, similarity_score AS similarityScore,
              status, created_at AS createdAt
       FROM queries
       WHERE user_id = ? AND deleted_at IS NULL
       ORDER BY id DESC
       LIMIT 16`
    )
    .all(userId);

  const recent = db
    .prepare(
      `SELECT id, query_text AS queryText, status, risk_level AS riskLevel,
              risk_score AS riskScore, similarity_score AS similarityScore,
              epsilon_cost AS epsilonCost, created_at AS createdAt
       FROM queries
       WHERE user_id = ? AND deleted_at IS NULL
       ORDER BY id DESC
       LIMIT 8`
    )
    .all(userId);

  const alerts = db
    .prepare(
      `SELECT id, query_id AS queryId, alert_type AS alertType, severity, description,
              recommended_action AS recommendedAction, is_read AS isRead, created_at AS createdAt
       FROM leakage_alerts
       WHERE user_id = ?
       ORDER BY id DESC
       LIMIT 5`
    )
    .all(userId);

  const evalStats = db
    .prepare(
      `SELECT COALESCE(SUM(CASE WHEN status = 'Allowed' AND noisy_result_json IS NOT NULL THEN 1 ELSE 0 END), 0) AS dpProtectedReleases,
              COALESCE(SUM(CASE WHEN risk_score >= 60 OR status = 'Blocked' THEN 1 ELSE 0 END), 0) AS highRiskProbes,
              COALESCE(SUM(CASE WHEN status = 'Blocked' AND (risk_score >= 60 OR status = 'Blocked') THEN 1 ELSE 0 END), 0) AS highRiskBlocked
       FROM queries
       WHERE user_id = ? AND deleted_at IS NULL`
    )
    .get(userId);

  const latencyStats = db
    .prepare(
      `SELECT COUNT(*) AS monitoredEvents,
              COALESCE(ROUND(AVG(execution_ms), 1), 0) AS avgExecutionMs
       FROM query_history
       WHERE user_id = ?`
    )
    .get(userId);

  res.json({
    kpis: {
      totalQueries: stats.totalQueries,
      allowedQueries: stats.allowedQueries,
      blockedQueries: stats.blockedQueries,
      avgRiskScore: stats.avgRiskScore,
      peakRiskScore: stats.peakRiskScore,
      totalEpsilon: totalEps,
      usedEpsilon: usedEps,
      remainingEpsilon: remaining,
      consumptionPct: totalEps > 0 ? Math.round((usedEps / totalEps) * 1000) / 10 : 0,
      unreadAlertCount: unread,
    },
    evaluation: {
      evaluatedQueries: stats.totalQueries,
      preventedDisclosures: stats.blockedQueries,
      dpProtectedReleases: evalStats.dpProtectedReleases,
      highRiskProbes: evalStats.highRiskProbes,
      highRiskBlocked: evalStats.highRiskBlocked,
      avgMonitoringMs: latencyStats.avgExecutionMs,
      monitoredEvents: latencyStats.monitoredEvents,
    },
    charts: {
      dailyActivity: daily,
      riskTrends: [...risk].reverse(),
    },
    recentQueries: recent,
    recentAlerts: alerts,
  });
});

export const privacyRouter = Router();
privacyRouter.use(requireAuth);

privacyRouter.get('/budget', (req, res) => {
  const db = getDb();
  const budget = db
    .prepare(`SELECT total_epsilon, used_epsilon, max_query_epsilon, updated_at FROM privacy_budgets WHERE user_id = ?`)
    .get(req.auth.id);

  if (!budget) {
    res.status(404).json({ error: 'Privacy budget record not found.' });
    return;
  }

  const transactions = db
    .prepare(
      `SELECT t.id, t.query_id AS queryId, t.epsilon_delta AS epsilonDelta,
              t.balance_before AS balanceBefore, t.balance_after AS balanceAfter,
              t.reason, t.created_at AS createdAt,
              CASE WHEN q.deleted_at IS NULL THEN q.query_text ELSE NULL END AS queryText
       FROM privacy_budget_transactions t
       LEFT JOIN queries q ON q.id = t.query_id
       WHERE t.user_id = ?
       ORDER BY t.id DESC
       LIMIT 50`
    )
    .all(req.auth.id);

  const remaining = Math.round(Math.max(0, budget.total_epsilon - budget.used_epsilon) * 10000) / 10000;
  res.json({
    budget: {
      totalEpsilon: budget.total_epsilon,
      usedEpsilon: budget.used_epsilon,
      remainingEpsilon: remaining,
      consumptionPct:
        budget.total_epsilon > 0 ? Math.round((budget.used_epsilon / budget.total_epsilon) * 1000) / 10 : 0,
      maxQueryEpsilon: budget.max_query_epsilon,
      updatedAt: budget.updated_at,
    },
    transactions,
  });
});

export const alertsRouter = Router();
alertsRouter.use(requireAuth);

alertsRouter.get('/', (req, res) => {
  const db = getDb();
  const rows = db
    .prepare(
      `SELECT id, query_id AS queryId, alert_type AS alertType, severity, description,
              recommended_action AS recommendedAction, is_read AS isRead, created_at AS createdAt
       FROM leakage_alerts
       WHERE user_id = ?
       ORDER BY id DESC
       LIMIT 60`
    )
    .all(req.auth.id);
  res.json({ alerts: rows });
});

alertsRouter.post('/read-all', (req, res) => {
  const db = getDb();
  db.prepare(`UPDATE leakage_alerts SET is_read = 1 WHERE user_id = ? AND is_read = 0`).run(req.auth.id);
  res.json({ ok: true });
});

function handleMarkAlertRead(req, res) {
  const alertId = Number(req.params.id);
  if (!Number.isInteger(alertId) || alertId <= 0) {
    res.status(400).json({ error: 'Invalid alert ID.' });
    return;
  }
  const db = getDb();
  const info = db
    .prepare(`UPDATE leakage_alerts SET is_read = 1 WHERE id = ? AND user_id = ?`)
    .run(alertId, req.auth.id);
  if (info.changes === 0) {
    res.status(404).json({ error: 'Alert not found.' });
    return;
  }
  res.json({ ok: true });
}

alertsRouter.post('/:id/read', handleMarkAlertRead);
alertsRouter.patch('/:id/read', handleMarkAlertRead);
