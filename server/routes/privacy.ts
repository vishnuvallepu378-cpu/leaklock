import { Router } from 'express';
import { getDb } from '../db.ts';
import { requireAuth, type AuthRequest } from '../middleware/auth.ts';

const router = Router();
router.use(requireAuth);

router.get('/budget', (req: AuthRequest, res) => {
  const db = getDb();
  const userId = req.auth!.id;

  const budget = db
    .prepare(
      `SELECT total_epsilon, used_epsilon, max_query_epsilon, updated_at
       FROM privacy_budgets
       WHERE user_id = ?`
    )
    .get(userId) as
    | { total_epsilon: number; used_epsilon: number; max_query_epsilon: number; updated_at: string }
    | undefined;

  if (!budget) {
    res.status(404).json({ error: 'Privacy budget record not found.' });
    return;
  }

  const remaining = Number(Math.max(0, budget.total_epsilon - budget.used_epsilon).toFixed(4));
  const consumptionPct =
    budget.total_epsilon > 0 ? Number(((budget.used_epsilon / budget.total_epsilon) * 100).toFixed(1)) : 0;

  const transactions = db
    .prepare(
      `SELECT t.id, t.query_id as queryId, t.epsilon_delta as epsilonDelta,
              t.balance_before as balanceBefore, t.balance_after as balanceAfter,
              t.reason, t.created_at as createdAt,
              CASE WHEN q.deleted_at IS NULL THEN q.query_text ELSE NULL END as queryText
       FROM privacy_budget_transactions t
       LEFT JOIN queries q ON q.id = t.query_id
       WHERE t.user_id = ?
       ORDER BY t.id DESC
       LIMIT 50`
    )
    .all(userId);

  res.json({
    budget: {
      totalEpsilon: budget.total_epsilon,
      usedEpsilon: budget.used_epsilon,
      remainingEpsilon: remaining,
      consumptionPct,
      maxQueryEpsilon: budget.max_query_epsilon,
      updatedAt: budget.updated_at,
    },
    transactions,
  });
});

export default router;
