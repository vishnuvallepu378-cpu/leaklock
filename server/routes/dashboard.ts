import { Router } from 'express';
import { getDb } from '../db.ts';
import { requireAuth, type AuthRequest } from '../middleware/auth.ts';

const router = Router();
router.use(requireAuth);

router.get('/summary', (req: AuthRequest, res) => {
  const db = getDb();
  const userId = req.auth!.id;

  const stats = db
    .prepare(
      `SELECT COUNT(*) as totalQueries,
              COALESCE(SUM(CASE WHEN status = 'Allowed' THEN 1 ELSE 0 END), 0) as allowedQueries,
              COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0) as blockedQueries,
              COALESCE(ROUND(AVG(risk_score), 1), 0) as avgRiskScore,
              COALESCE(MAX(risk_score), 0) as peakRiskScore
       FROM queries
       WHERE user_id = ? AND deleted_at IS NULL`
    )
    .get(userId) as {
    totalQueries: number;
    allowedQueries: number;
    blockedQueries: number;
    avgRiskScore: number;
    peakRiskScore: number;
  };

  const budget = db
    .prepare(`SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id = ?`)
    .get(userId) as { total_epsilon: number; used_epsilon: number } | undefined;

  const totalEps = budget?.total_epsilon ?? 5.0;
  const usedEps = budget?.used_epsilon ?? 0.0;
  const remainingEps = Number(Math.max(0, totalEps - usedEps).toFixed(4));
  const consumptionPct = totalEps > 0 ? Number(((usedEps / totalEps) * 100).toFixed(1)) : 0;

  const unreadAlerts = db
    .prepare(`SELECT COUNT(*) as cnt FROM leakage_alerts WHERE user_id = ? AND is_read = 0`)
    .get(userId) as { cnt: number };

  const dailyActivity = db
    .prepare(
      `SELECT date(created_at) as day,
              COUNT(*) as total,
              COALESCE(SUM(CASE WHEN status = 'Allowed' THEN 1 ELSE 0 END), 0) as allowed,
              COALESCE(SUM(CASE WHEN status = 'Blocked' THEN 1 ELSE 0 END), 0) as blocked,
              COALESCE(ROUND(AVG(risk_score), 1), 0) as avgRisk
       FROM queries
       WHERE user_id = ? AND deleted_at IS NULL
       GROUP BY date(created_at)
       ORDER BY day ASC
       LIMIT 14`
    )
    .all(userId);

  const riskTrends = db
    .prepare(
      `SELECT id, risk_score as riskScore, similarity_score as similarityScore, status, created_at as createdAt
       FROM queries
       WHERE user_id = ? AND deleted_at IS NULL
       ORDER BY id DESC
       LIMIT 16`
    )
    .all(userId)
    .reverse();

  const recentQueries = db
    .prepare(
      `SELECT id, query_text as queryText, status, risk_level as riskLevel, risk_score as riskScore,
              similarity_score as similarityScore, epsilon_cost as epsilonCost, created_at as createdAt
       FROM queries
       WHERE user_id = ? AND deleted_at IS NULL
       ORDER BY id DESC
       LIMIT 8`
    )
    .all(userId);

  const recentAlerts = db
    .prepare(
      `SELECT id, query_id as queryId, alert_type as alertType, severity, description,
              recommended_action as recommendedAction, is_read as isRead, created_at as createdAt
       FROM leakage_alerts
       WHERE user_id = ?
       ORDER BY id DESC
       LIMIT 5`
    )
    .all(userId);

  res.json({
    kpis: {
      totalQueries: stats.totalQueries,
      allowedQueries: stats.allowedQueries,
      blockedQueries: stats.blockedQueries,
      avgRiskScore: stats.avgRiskScore,
      peakRiskScore: stats.peakRiskScore,
      totalEpsilon: totalEps,
      usedEpsilon: usedEps,
      remainingEpsilon: remainingEps,
      consumptionPct,
      unreadAlertCount: unreadAlerts.cnt,
    },
    charts: {
      dailyActivity,
      riskTrends,
    },
    recentQueries,
    recentAlerts,
  });
});

export default router;
