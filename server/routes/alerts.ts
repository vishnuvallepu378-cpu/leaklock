import { Router } from 'express';
import { getDb } from '../db.ts';
import { requireAuth, type AuthRequest } from '../middleware/auth.ts';

const router = Router();
router.use(requireAuth);

router.get('/', (req: AuthRequest, res) => {
  const db = getDb();
  const alerts = db
    .prepare(
      `SELECT id, query_id as queryId, alert_type as alertType, severity, description,
              recommended_action as recommendedAction, is_read as isRead, created_at as createdAt
       FROM leakage_alerts
       WHERE user_id = ?
       ORDER BY id DESC
       LIMIT 60`
    )
    .all(req.auth!.id);

  res.json({ alerts });
});

function handleMarkRead(req: AuthRequest, res: import('express').Response) {
  const alertId = Number(req.params.id);
  if (!Number.isInteger(alertId) || alertId <= 0) {
    res.status(400).json({ error: 'Invalid alert ID.' });
    return;
  }
  const db = getDb();
  const result = db
    .prepare(`UPDATE leakage_alerts SET is_read = 1 WHERE id = ? AND user_id = ?`)
    .run(alertId, req.auth!.id);

  if (result.changes === 0) {
    res.status(404).json({ error: 'Alert not found.' });
    return;
  }
  res.json({ ok: true });
}

router.patch('/:id/read', handleMarkRead);
router.post('/:id/read', handleMarkRead);

router.post('/read-all', (req: AuthRequest, res) => {
  const db = getDb();
  db.prepare(`UPDATE leakage_alerts SET is_read = 1 WHERE user_id = ? AND is_read = 0`).run(req.auth!.id);
  res.json({ ok: true });
});

export default router;
