import { Router } from 'express';
import { getDb } from '../db.ts';
import { requireAuth, type AuthRequest } from '../middleware/auth.ts';
import { evaluateCohortAndValues, parseAndValidateAnalyticalQuery } from '../services/queryParser.ts';
import { analyzeQuerySimilarity } from '../services/querySimilarity.ts';
import { assessLeakageRisk } from '../services/leakageDetection.ts';
import { computeDifferentiallyPrivateResult, deductPrivacyBudgetAtomic } from '../services/differentialPrivacy.ts';
import { appendAuditLog } from '../services/auditLogger.ts';

const router = Router();
router.use(requireAuth);

router.get('/schema-info', (_req, res) => {
  res.json({
    approvedTable: 'employees',
    operations: ['AVG', 'COUNT', 'SUM', 'MIN', 'MAX'],
    attributes: [
      { name: 'salary', label: 'Annual Salary (INR)', unit: 'INR', bounds: [30000, 350000] },
      { name: 'bonus', label: 'Annual Bonus (INR)', unit: 'INR', bounds: [0, 120000] },
      { name: 'performance_score', label: 'Performance Rating', unit: 'points', bounds: [1, 5] },
      { name: 'tenure_years', label: 'Tenure', unit: 'years', bounds: [0, 40] },
    ],
    filters: {
      department: ['Department A', 'Department B', 'Department C', 'Department D'],
      gender: ['Female', 'Male'],
      role_level: ['Associate', 'Senior', 'Manager', 'Director'],
      age_bracket: ['25-34', '35-44', '45-54', '55+'],
    },
    presets: [
      {
        label: 'Dept A Mean Salary',
        query: "SELECT AVG(salary) FROM employees WHERE department = 'Department A'",
        epsilonCost: 0.5,
      },
      {
        label: 'Dept A Female Mean Salary',
        query: "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND gender = 'Female'",
        epsilonCost: 0.5,
      },
      {
        label: 'Dept A Male Mean Salary (Differencing Test)',
        query: "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND gender = 'Male'",
        epsilonCost: 0.5,
      },
      {
        label: 'Small-Cohort Probe (Director Dept A)',
        query: "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND role_level = 'Director'",
        epsilonCost: 0.4,
      },
      {
        label: 'Company-Wide Count',
        query: 'SELECT COUNT(*) FROM employees',
        epsilonCost: 0.3,
      },
    ],
  });
});

router.post('/submit', (req: AuthRequest, res) => {
  const startedAt = Date.now();
  const { queryText, encodedQuery, epsilonCost } = req.body ?? {};
  const userId = req.auth!.id;

  let resolvedQueryText = queryText;
  if (typeof encodedQuery === 'string' && encodedQuery.trim()) {
    try {
      resolvedQueryText = Buffer.from(encodedQuery.trim(), 'base64').toString('utf8');
    } catch {
      res.status(400).json({ error: 'Invalid encoded query payload.' });
      return;
    }
  }

  const parsedEpsilon = Number(epsilonCost ?? 0.5);
  if (!Number.isFinite(parsedEpsilon) || parsedEpsilon < 0.1 || parsedEpsilon > 2.0) {
    res.status(400).json({ error: 'Epsilon cost per query must be between 0.1 and 2.0.' });
    return;
  }

  const db = getDb();
  const budgetRow = db
    .prepare(`SELECT total_epsilon, used_epsilon, max_query_epsilon FROM privacy_budgets WHERE user_id = ?`)
    .get(userId) as { total_epsilon: number; used_epsilon: number; max_query_epsilon: number } | undefined;

  if (!budgetRow) {
    res.status(404).json({ error: 'Privacy budget record not found.' });
    return;
  }

  const remainingEpsilon = Number(Math.max(0, budgetRow.total_epsilon - budgetRow.used_epsilon).toFixed(4));
  const parseRes = parseAndValidateAnalyticalQuery(resolvedQueryText);

  if (!parseRes.ok) {
    const rawStr = typeof resolvedQueryText === 'string' ? resolvedQueryText.trim().slice(0, 400) : '';
    const info = db
      .prepare(
        `INSERT INTO queries
         (user_id, dataset_name, query_text, normalized_signature, operation_type, target_attribute,
          filter_predicate, cohort_size, status, block_reason, similarity_score, risk_score, risk_level,
          epsilon_cost, noisy_result_json, recommended_action)
         VALUES (?, 'employees', ?, 'BLOCKED_INVALID_SYNTAX', 'INVALID', 'none', '{}', 0, 'Blocked', ?, 0, 95, 'Critical', 0, NULL, ?)`
      )
      .run(
        userId,
        rawStr || '<empty>',
        parseRes.reason,
        'Rewrite using approved single-aggregate SELECT syntax on employees.'
      );
    const queryId = Number(info.lastInsertRowid);

    db.prepare(
      `INSERT INTO leakage_alerts (user_id, query_id, alert_type, severity, description, recommended_action)
       VALUES (?, ?, 'SQL_FIREWALL_BLOCK', 'Critical', ?, ?)`
    ).run(
      userId,
      queryId,
      parseRes.reason,
      'Use only approved single-aggregate queries on employees.'
    );

    db.prepare(
      `INSERT INTO query_history (query_id, user_id, event_type, execution_ms, details)
       VALUES (?, ?, 'QUERY_BLOCKED_FIREWALL', ?, ?)`
    ).run(queryId, userId, Math.max(1, Date.now() - startedAt), parseRes.reason);

    appendAuditLog(db, {
      userId,
      queryId,
      action: 'QUERY_BLOCKED_SQL_FIREWALL',
      details: { outcome: 'Blocked', reason: parseRes.reason, ip: req.ip || 'unknown' },
    });

    res.status(400).json({
      queryId,
      status: 'Blocked',
      blockReason: parseRes.reason,
      riskScore: 95,
      riskLevel: 'Critical',
      similarityScore: 0,
      epsilonCost: 0,
      recommendedAction: 'Rewrite using approved single-aggregate SELECT syntax on employees.',
      relatedQueries: [],
      dpResult: null,
      budget: {
        totalEpsilon: budgetRow.total_epsilon,
        usedEpsilon: budgetRow.used_epsilon,
        remainingEpsilon,
      },
      executionMs: Math.max(1, Date.now() - startedAt),
    });
    return;
  }

  const parsed = parseRes.parsed;
  const evaluated = evaluateCohortAndValues(db, parsed);
  const similarity = analyzeQuerySimilarity(db, userId, parsed, evaluated.rowIds);
  const assessment = assessLeakageRisk({
    parsed,
    cohortSize: evaluated.cohortSize,
    epsilonCost: parsedEpsilon,
    remainingEpsilon,
    similarity,
  });

  let finalStatus: 'Allowed' | 'Blocked' = assessment.allowed ? 'Allowed' : 'Blocked';
  let blockReason = assessment.blockReason;
  let chargedEpsilon = 0;
  let noisyResult: ReturnType<typeof computeDifferentiallyPrivateResult> | null = null;

  const qInfo = db
    .prepare(
      `INSERT INTO queries
       (user_id, dataset_name, query_text, normalized_signature, operation_type, target_attribute,
        filter_predicate, cohort_size, status, block_reason, similarity_score, risk_score, risk_level,
        epsilon_cost, noisy_result_json, recommended_action)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`
    )
    .run(
      userId,
      parsed.dataset,
      parsed.rawText,
      parsed.normalizedSignature,
      parsed.operation,
      parsed.attribute,
      JSON.stringify(parsed.filters),
      evaluated.cohortSize,
      finalStatus,
      blockReason,
      assessment.similarityScore,
      assessment.riskScore,
      assessment.riskLevel,
      0,
      assessment.recommendedAction
    );

  const queryId = Number(qInfo.lastInsertRowid);

  const insertSim = db.prepare(
    `INSERT INTO query_similarity
     (query_id, compared_query_id, lexical_similarity, structural_similarity, subset_overlap_score, composite_similarity, differencing_attack_flag)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  );
  for (const rel of assessment.relatedQueries) {
    insertSim.run(
      queryId,
      rel.comparedQueryId,
      rel.lexicalSimilarity,
      rel.structuralSimilarity,
      rel.subsetOverlapScore,
      rel.compositeSimilarity,
      rel.differencingFlag ? 1 : 0
    );
  }

  if (finalStatus === 'Allowed') {
    const budgetDeduct = deductPrivacyBudgetAtomic(
      db,
      userId,
      queryId,
      parsedEpsilon,
      `${parsed.operation}(${parsed.attribute}) on ${parsed.dataset}`
    );

    if (!budgetDeduct.ok) {
      finalStatus = 'Blocked';
      blockReason = budgetDeduct.error;
      db.prepare(`UPDATE queries SET status = 'Blocked', block_reason = ?, epsilon_cost = 0 WHERE id = ?`).run(
        blockReason,
        queryId
      );
    } else {
      chargedEpsilon = parsedEpsilon;
      noisyResult = computeDifferentiallyPrivateResult(
        parsed.operation,
        parsed.attribute,
        evaluated.values,
        parsedEpsilon
      );
      db.prepare(`UPDATE queries SET epsilon_cost = ?, noisy_result_json = ? WHERE id = ?`).run(
        chargedEpsilon,
        JSON.stringify(noisyResult),
        queryId
      );
    }
  }

  if (assessment.alert) {
    db.prepare(
      `INSERT INTO leakage_alerts (user_id, query_id, alert_type, severity, description, recommended_action)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).run(
      userId,
      queryId,
      assessment.alert.alertType,
      assessment.alert.severity,
      assessment.alert.description,
      assessment.alert.recommendedAction
    );
  }

  const executionMs = Math.max(1, Date.now() - startedAt);
  db.prepare(
    `INSERT INTO query_history (query_id, user_id, event_type, execution_ms, details)
     VALUES (?, ?, ?, ?, ?)`
  ).run(
    queryId,
    userId,
    finalStatus === 'Allowed' ? 'DP_QUERY_EXECUTED' : 'QUERY_BLOCKED',
    executionMs,
    blockReason || 'Differentially private result returned'
  );

  appendAuditLog(db, {
    userId,
    queryId,
    action: finalStatus === 'Allowed' ? 'QUERY_ALLOWED_DP_EXECUTED' : 'QUERY_BLOCKED_LEAKAGE_POLICY',
    details: {
      outcome: finalStatus,
      riskLevel: assessment.riskLevel,
      riskScore: assessment.riskScore,
      similarityScore: assessment.similarityScore,
      epsilonCost: chargedEpsilon,
      targetAttribute: parsed.attribute,
      ip: req.ip || 'unknown',
    },
  });

  const updatedBudget = db
    .prepare(`SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id = ?`)
    .get(userId) as { total_epsilon: number; used_epsilon: number };

  res.status(200).json({
    queryId,
    status: finalStatus,
    operation: parsed.operation,
    attribute: parsed.attribute,
    filters: parsed.filters,
    similarityScore: assessment.similarityScore,
    riskScore: assessment.riskScore,
    riskLevel: assessment.riskLevel,
    epsilonCost: chargedEpsilon,
    blockReason,
    recommendedAction: assessment.recommendedAction,
    relatedQueries: assessment.relatedQueries,
    dpResult: noisyResult,
    budget: {
      totalEpsilon: updatedBudget.total_epsilon,
      usedEpsilon: updatedBudget.used_epsilon,
      remainingEpsilon: Number(Math.max(0, updatedBudget.total_epsilon - updatedBudget.used_epsilon).toFixed(4)),
    },
    executionMs,
  });
});

router.get('/history', (req: AuthRequest, res) => {
  const db = getDb();
  const userId = req.auth!.id;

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

  const whereParts = ['q.user_id = ?', 'q.deleted_at IS NULL'];
  const params: Array<string | number> = [userId];

  if (search) {
    whereParts.push('(q.query_text LIKE ? OR q.target_attribute LIKE ?)');
    params.push(`%${search}%`, `%${search}%`);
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
    .prepare(`SELECT COUNT(*) as total FROM queries q WHERE ${whereSql}`)
    .get(...params) as { total: number };

  const rows = db
    .prepare(
      `SELECT q.id, q.dataset_name, q.query_text, q.operation_type, q.target_attribute, q.filter_predicate,
              q.status, q.block_reason, q.similarity_score, q.risk_score, q.risk_level, q.epsilon_cost,
              q.noisy_result_json, q.recommended_action, q.created_at
       FROM queries q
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
    items: rows.map((r) => ({
      id: r.id,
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
      dpResult: r.noisy_result_json ? JSON.parse(String(r.noisy_result_json)) : null,
      recommendedAction: r.recommended_action,
      createdAt: r.created_at,
    })),
  });
});

router.get('/:id', (req: AuthRequest, res) => {
  const queryId = Number(req.params.id);
  if (!Number.isInteger(queryId) || queryId <= 0) {
    res.status(400).json({ error: 'Invalid query ID.' });
    return;
  }

  const db = getDb();
  const row = db
    .prepare(
      `SELECT id, dataset_name, query_text, operation_type, target_attribute, filter_predicate,
              status, block_reason, similarity_score, risk_score, risk_level, epsilon_cost,
              noisy_result_json, recommended_action, created_at
       FROM queries
       WHERE id = ? AND user_id = ? AND deleted_at IS NULL`
    )
    .get(queryId, req.auth!.id) as Record<string, unknown> | undefined;

  if (!row) {
    res.status(404).json({ error: 'Query not found.' });
    return;
  }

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
      dpResult: row.noisy_result_json ? JSON.parse(String(row.noisy_result_json)) : null,
      recommendedAction: row.recommended_action,
      createdAt: row.created_at,
    },
    similarities,
  });
});

export default router;
