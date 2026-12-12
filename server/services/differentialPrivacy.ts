import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { AggregateOp, TargetAttr } from './queryParser.ts';

const BOUNDS: Record<Exclude<TargetAttr, '*'>, [number, number]> = {
  salary: [30000, 350000],
  bonus: [0, 120000],
  performance_score: [1, 5],
  tenure_years: [0, 40],
};

const UNITS: Record<TargetAttr, string> = {
  salary: 'INR',
  bonus: 'INR',
  performance_score: 'points',
  tenure_years: 'years',
  '*': 'records',
};

function sampleLaplace(scale: number): number {
  const bytes = crypto.randomBytes(6);
  const intVal = bytes.readUIntBE(0, 6);
  const u = (intVal / 0xffffffffffff) - 0.5;
  const clampedU = Math.max(-0.4999999, Math.min(0.4999999, u));
  return -scale * Math.sign(clampedU) * Math.log(1 - 2 * Math.abs(clampedU));
}

export function computeDifferentiallyPrivateResult(
  operation: AggregateOp,
  attribute: TargetAttr,
  values: number[],
  epsilon: number
) {
  const n = Math.max(1, values.length);
  const bounds = attribute === '*' ? null : BOUNDS[attribute];
  const clamped = bounds
    ? values.map((v) => Math.max(bounds[0], Math.min(bounds[1], v)))
    : values;

  let rawAgg = 0;
  let sensitivity = 1;

  if (operation === 'COUNT') {
    rawAgg = values.length;
    sensitivity = 1;
  } else if (operation === 'SUM') {
    rawAgg = clamped.reduce((acc, v) => acc + v, 0);
    sensitivity = bounds ? bounds[1] : 1;
  } else if (operation === 'AVG') {
    rawAgg = clamped.reduce((acc, v) => acc + v, 0) / n;
    sensitivity = bounds ? (bounds[1] - bounds[0]) / n : 1 / n;
  } else if (operation === 'MIN') {
    rawAgg = Math.min(...clamped);
    sensitivity = bounds ? (bounds[1] - bounds[0]) / Math.max(2, Math.sqrt(n)) : 1;
  } else if (operation === 'MAX') {
    rawAgg = Math.max(...clamped);
    sensitivity = bounds ? (bounds[1] - bounds[0]) / Math.max(2, Math.sqrt(n)) : 1;
  }

  const scaleB = sensitivity / epsilon;
  const noise = sampleLaplace(scaleB);
  let noisyValue = rawAgg + noise;

  if (operation === 'COUNT') {
    noisyValue = Math.max(0, Math.round(noisyValue));
  } else if (bounds) {
    if (operation !== 'SUM') {
      noisyValue = Math.max(bounds[0], Math.min(bounds[1], noisyValue));
    } else {
      noisyValue = Math.max(0, noisyValue);
    }
    noisyValue = attribute === 'performance_score'
      ? Number(noisyValue.toFixed(2))
      : attribute === 'tenure_years'
        ? Number(noisyValue.toFixed(1))
        : Math.round(noisyValue);
  }

  const noisyCohort = Math.max(5, Math.round(values.length + sampleLaplace(1 / Math.max(0.2, epsilon))));

  return {
    noisyValue,
    unit: UNITS[attribute],
    sensitivity: Number(sensitivity.toFixed(4)),
    scaleB: Number(scaleB.toFixed(4)),
    epsilonUsed: epsilon,
    cohortSizeNoisy: noisyCohort,
    clampingBounds: bounds,
    mechanism: 'Laplace Differential Privacy Mechanism',
  };
}

export function deductPrivacyBudgetAtomic(
  db: DatabaseSync,
  userId: number,
  queryId: number,
  epsilonCost: number,
  reason: string
):
  | { ok: true; balanceBefore: number; balanceAfter: number }
  | { ok: false; error: string } {
  const budgetRow = db
    .prepare(`SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id = ?`)
    .get(userId) as { total_epsilon: number; used_epsilon: number } | undefined;

  if (!budgetRow) {
    return { ok: false, error: 'Privacy budget record not found for analyst.' };
  }

  const remaining = Number((budgetRow.total_epsilon - budgetRow.used_epsilon).toFixed(4));
  if (remaining + 1e-9 < epsilonCost) {
    return {
      ok: false,
      error: `Insufficient remaining privacy budget (${remaining.toFixed(2)} ε left, query requires ${epsilonCost.toFixed(2)} ε).`,
    };
  }

  const res = db
    .prepare(
      `UPDATE privacy_budgets
       SET used_epsilon = ROUND(used_epsilon + ?, 4), updated_at = datetime('now')
       WHERE user_id = ? AND ROUND(total_epsilon - used_epsilon, 4) >= ?`
    )
    .run(epsilonCost, userId, epsilonCost);

  if (res.changes === 0) {
    return {
      ok: false,
      error: 'Insufficient remaining privacy budget to execute query.',
    };
  }

  const afterRow = db
    .prepare(`SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id = ?`)
    .get(userId) as { total_epsilon: number; used_epsilon: number };

  const balanceBefore = remaining;
  const balanceAfter = Number(Math.max(0, afterRow.total_epsilon - afterRow.used_epsilon).toFixed(4));

  db.prepare(
    `INSERT INTO privacy_budget_transactions (user_id, query_id, epsilon_delta, balance_before, balance_after, reason)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).run(userId, queryId, epsilonCost, balanceBefore, balanceAfter, reason);

  return { ok: true, balanceBefore, balanceAfter };
}
