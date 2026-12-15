import crypto from 'node:crypto';
import { Router } from 'express';
import { getBranchDataDb, getDb } from '../db.js';
import { ensureBranchDbAccess, requireAuth, resolveTargetBranchId } from '../middleware/auth.js';
import { appendAuditLog } from '../services/auditLogger.js';

const router = Router();
router.use(requireAuth);

const SAFE_IDENT_RE = /^[a-zA-Z_][a-zA-Z0-9_]{0,47}$/;

const FILTER_COLUMNS = {
  department: ['Department A', 'Department B', 'Department C', 'Department D'],
  gender: ['Female', 'Male'],
  role_level: ['Associate', 'Senior', 'Manager', 'Director'],
  age_bracket: ['25-34', '35-44', '45-54', '55+'],
};

const EMPLOYEE_NUMERIC_COLS = new Set(['salary', 'bonus', 'performance_score', 'tenure_years']);

const BANNED_PATTERN =
  /;|--|\/\*|\*\/|\b(DROP|DELETE|UPDATE|INSERT|ALTER|CREATE|ATTACH|PRAGMA|UNION|EXEC|INTO|REPLACE|TRUNCATE|HAVING|GROUP\s+BY|ORDER\s+BY|LIMIT)\b/i;

const SELECT_PATTERN =
  /^SELECT\s+(COUNT|SUM|AVG|MIN|MAX)\s*\(\s*(\*|[a-z0-9_]+)\s*\)\s+FROM\s+([a-z0-9_]+)(?:\s+WHERE\s+(.+))?$/i;

function getBranchDatasetSchemas(masterDb, branchDb, branchId) {
  const registered = masterDb
    .prepare(
      `SELECT table_name AS tableName, display_name AS displayName, row_count AS rowCount
       FROM branch_datasets WHERE branch_id = ? ORDER BY id ASC`
    )
    .all(branchId);

  const map = new Map();
  map.set('employees', {
    tableName: 'employees',
    displayName: 'Employees (Protected Default)',
    isBuiltIn: true,
    numericCols: Array.from(EMPLOYEE_NUMERIC_COLS),
    filterCols: Object.keys(FILTER_COLUMNS),
    filterValues: FILTER_COLUMNS,
  });

  for (const ds of registered) {
    if (!SAFE_IDENT_RE.test(ds.tableName) || ds.tableName === 'employees') continue;
    const exists = branchDb
      .prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`)
      .get(ds.tableName);
    if (!exists) continue;
    const cols = branchDb.prepare(`PRAGMA table_info("${ds.tableName}")`).all();
    const numericCols = [];
    const filterCols = [];
    for (const c of cols) {
      if (c.name === 'id') continue;
      const upper = String(c.type || 'TEXT').toUpperCase();
      if (upper === 'INTEGER' || upper === 'REAL') {
        numericCols.push(c.name);
      } else {
        filterCols.push(c.name);
      }
    }
    map.set(ds.tableName, {
      tableName: ds.tableName,
      displayName: ds.displayName || ds.tableName,
      isBuiltIn: false,
      numericCols,
      filterCols,
      allCols: cols.map((c) => c.name).filter((n) => n !== 'id'),
      filterValues: {},
    });
  }
  return map;
}

function parseQuery(raw, allowedTablesMap = null) {
  if (typeof raw !== 'string') {
    return { parsed: null, error: 'Query text must be a string.' };
  }
  const trimmed = raw.trim().replace(/\s+/g, ' ');
  if (trimmed.length < 10 || trimmed.length > 400) {
    return { parsed: null, error: 'Query must be between 10 and 400 characters.' };
  }
  if (BANNED_PATTERN.test(trimmed)) {
    return {
      parsed: null,
      error: 'SQL injection or disallowed statement syntax detected. Only single read-only SELECT aggregates are permitted.',
    };
  }

  const match = SELECT_PATTERN.exec(trimmed);
  if (!match) {
    return {
      parsed: null,
      error:
        'Only parameterized single-aggregate queries on an approved branch table are allowed (e.g., SELECT AVG(salary) FROM employees WHERE department = \'Department A\'). Raw SELECT * row retrieval is blocked.',
    };
  }

  const operation = match[1].toUpperCase();
  const attribute = match[2].toLowerCase();
  const table = match[3].toLowerCase();
  const where = match[4];

  const tableSchema = allowedTablesMap
    ? allowedTablesMap.get(table)
    : table === 'employees'
      ? {
          tableName: 'employees',
          isBuiltIn: true,
          numericCols: Array.from(EMPLOYEE_NUMERIC_COLS),
          filterCols: Object.keys(FILTER_COLUMNS),
          allCols: [...Object.keys(FILTER_COLUMNS), ...EMPLOYEE_NUMERIC_COLS],
        }
      : null;

  if (!tableSchema) {
    return {
      parsed: null,
      error: `Access denied for table "${table}". Only "employees" and datasets uploaded to your branch are approved.`,
    };
  }

  const numericSet = new Set(tableSchema.numericCols);
  if (attribute === '*') {
    if (operation !== 'COUNT') {
      return { parsed: null, error: 'Wildcard "*" is only allowed inside COUNT(*).' };
    }
  } else if (!numericSet.has(attribute)) {
    return {
      parsed: null,
      error: `Attribute "${attribute}" is not a numeric aggregate column on "${table}" (available: ${tableSchema.numericCols.join(', ') || 'none — use COUNT(*)'}).`,
    };
  }

  const filters = {};
  if (where) {
    for (const clause of where.split(/\s+AND\s+/i)) {
      const clauseMatch = /^([a-z0-9_]+)\s*=\s*'([^']+)'$/i.exec(clause.trim());
      if (!clauseMatch) {
        return {
          parsed: null,
          error:
            "WHERE clause must use equality predicates joined by AND (e.g., department = 'Department A' AND gender = 'Female').",
        };
      }
      const column = clauseMatch[1].toLowerCase();
      const value = clauseMatch[2].trim();

      if (table === 'employees') {
        const allowed = FILTER_COLUMNS[column];
        if (!allowed) {
          return {
            parsed: null,
            error: `Filter column "${column}" is not approved (allowed: department, gender, role_level, age_bracket).`,
          };
        }
        const matched = allowed.find((v) => v.toLowerCase() === value.toLowerCase());
        if (!matched) {
          return {
            parsed: null,
            error: `Invalid value "${value}" for "${column}". Allowed values: ${allowed.join(', ')}.`,
          };
        }
        if (filters[column] && filters[column] !== matched) {
          return { parsed: null, error: `Conflicting predicates on "${column}".` };
        }
        filters[column] = matched;
      } else {
        const validCols = new Set(tableSchema.allCols || []);
        if (!SAFE_IDENT_RE.test(column) || !validCols.has(column)) {
          return {
            parsed: null,
            error: `Filter column "${column}" does not exist on branch dataset "${table}".`,
          };
        }
        if (filters[column] && filters[column] !== value) {
          return { parsed: null, error: `Conflicting predicates on "${column}".` };
        }
        filters[column] = value;
      }
    }
  }

  const sortedKeys = Object.keys(filters).sort();
  const sigFilters = sortedKeys.map((k) => `${k}=${filters[k]}`).join('&');
  return {
    parsed: {
      rawText: trimmed,
      dataset: table,
      operation,
      attribute,
      filters,
      normalizedSignature: `${operation}(${attribute})@${table}[${sigFilters}]`,
    },
    error: null,
  };
}

function evaluateCohort(branchDb, parsed) {
  const sortedKeys = Object.keys(parsed.filters).sort();
  const clauses = sortedKeys.map((col) => `"${col}" = ?`);
  const params = sortedKeys.map((col) => parsed.filters[col]);
  const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  const attrCol = parsed.attribute === '*' ? '1' : `"${parsed.attribute}"`;

  const rows = branchDb
    .prepare(`SELECT id, ${attrCol} AS val FROM "${parsed.dataset}" ${where} ORDER BY id ASC`)
    .all(...params);

  return {
    cohortSize: rows.length,
    rowIds: rows.map((r) => r.id),
    values: rows.map((r) => Number(r.val || 0)),
  };
}

function tokenize(text) {
  const tokens = text.toLowerCase().match(/[a-z0-9_]+/g);
  return new Set(tokens || []);
}

function jaccard(a, b) {
  if (a.size === 0 && b.size === 0) return 1;
  let inter = 0;
  for (const item of a) {
    if (b.has(item)) inter++;
  }
  const union = a.size + b.size - inter;
  return union > 0 ? inter / union : 0;
}

function setOverlap(a, b) {
  if (a.size === 0 || b.size === 0) return 0;
  let inter = 0;
  for (const id of a) {
    if (b.has(id)) inter++;
  }
  return inter / Math.min(a.size, b.size);
}

function isSubset(sub, sup) {
  for (const id of sub) {
    if (!sup.has(id)) return false;
  }
  return true;
}

function countIntersection(a, b) {
  let count = 0;
  for (const id of a) {
    if (b.has(id)) count++;
  }
  return count;
}

function analyzeSimilarity(masterDb, branchDb, userId, current, currentRowIds, allowedTablesMap) {
  const priors = masterDb
    .prepare(
      `SELECT id, dataset_name, query_text, normalized_signature, operation_type, target_attribute,
              filter_predicate, cohort_size, status, created_at
       FROM queries
       WHERE user_id = ? AND deleted_at IS NULL
       ORDER BY id DESC
       LIMIT 40`
    )
    .all(userId);

  const currentTokens = tokenize(current.rawText);
  const currentKeys = new Set(Object.keys(current.filters));
  const currentSet = new Set(currentRowIds);

  const comparisons = [];
  const allowedSets = [];
  let exactRepeatDetected = false;
  let differencingDetected = false;
  let differencingReason = null;

  for (const prior of priors) {
    const priorFilters = JSON.parse(prior.filter_predicate || '{}');
    const { parsed: priorParsed } = parseQuery(prior.query_text, allowedTablesMap);
    const sameDataset = prior.dataset_name === current.dataset;
    const priorRowIds = priorParsed && sameDataset ? evaluateCohort(branchDb, priorParsed).rowIds : [];
    const priorSet = new Set(priorRowIds);

    const lexical = jaccard(currentTokens, tokenize(prior.query_text));
    let structural = 0;
    if (prior.operation_type === current.operation) structural += 0.35;
    if (prior.target_attribute === current.attribute) structural += 0.35;
    structural += 0.3 * jaccard(currentKeys, new Set(Object.keys(priorFilters)));

    const subset = sameDataset ? setOverlap(currentSet, priorSet) : 0;
    const composite = Math.round((0.25 * lexical + 0.35 * structural + 0.4 * subset) * 10000) / 10000;
    const isExact = prior.status === 'Allowed' && prior.normalized_signature === current.normalizedSignature;
    if (isExact) exactRepeatDetected = true;

    let diffFlag = false;
    if (sameDataset && prior.status === 'Allowed' && prior.target_attribute === current.attribute) {
      const inter = countIntersection(currentSet, priorSet);
      const subsetRel =
        (inter === currentSet.size && currentSet.size < priorSet.size) ||
        (inter === priorSet.size && priorSet.size < currentSet.size);
      const sizeDelta = Math.abs(priorSet.size - currentSet.size);
      if (subsetRel && sizeDelta > 0 && sizeDelta <= 4) {
        diffFlag = true;
        differencingDetected = true;
        differencingReason = `Subset differencing detected against Query #${prior.id}: cohort delta is only ${sizeDelta} record(s), risking individual attribute reconstruction.`;
      }
      allowedSets.push({ id: prior.id, attr: prior.target_attribute, rowSet: priorSet });
    }

    comparisons.push({
      comparedQueryId: prior.id,
      comparedQueryText: prior.query_text,
      comparedStatus: prior.status,
      comparedCreatedAt: prior.created_at,
      lexicalSimilarity: Math.round(lexical * 10000) / 10000,
      structuralSimilarity: Math.round(structural * 10000) / 10000,
      subsetOverlapScore: Math.round(subset * 10000) / 10000,
      compositeSimilarity: composite,
      differencingFlag: diffFlag,
      isExactRepeat: isExact,
    });
  }

  if (!differencingDetected && allowedSets.length >= 2) {
    for (let i = 0; i < allowedSets.length && !differencingDetected; i++) {
      for (let j = i + 1; j < allowedSets.length && !differencingDetected; j++) {
        const qa = allowedSets[i];
        const qb = allowedSets[j];
        if (qa.attr !== current.attribute || qb.attr !== current.attribute) continue;
        const superset = qa.rowSet.size >= qb.rowSet.size ? qa : qb;
        const part = superset === qa ? qb : qa;
        if (
          isSubset(part.rowSet, superset.rowSet) &&
          isSubset(currentSet, superset.rowSet) &&
          part.rowSet.size < superset.rowSet.size &&
          currentSet.size < superset.rowSet.size &&
          countIntersection(part.rowSet, currentSet) === 0
        ) {
          const uncovered = superset.rowSet.size - part.rowSet.size - currentSet.size;
          if (uncovered <= 3) {
            differencingDetected = true;
            differencingReason = `Complementary partition leakage detected: combining Query #${superset.id}, Query #${part.id}, and this query partitions or isolates ${uncovered} remaining record(s).`;
            const target = comparisons.find((c) => c.comparedQueryId === part.id);
            if (target) target.differencingFlag = true;
          }
        }
      }
    }
  }

  comparisons.sort((a, b) => b.compositeSimilarity - a.compositeSimilarity);
  const top = comparisons.slice(0, 5);
  return {
    maxSimilarityScore: top.length > 0 ? top[0].compositeSimilarity : 0,
    differencingDetected,
    differencingReason,
    exactRepeatDetected,
    relatedQueries: top,
  };
}

function sampleLaplace(scale) {
  const rand = crypto.randomBytes(6).readUIntBE(0, 6) / 2 ** 48;
  let u = rand - 0.5;
  u = Math.max(-0.4999999, Math.min(0.4999999, u));
  const sign = u < 0 ? -1 : u > 0 ? 1 : 0;
  return -scale * sign * Math.log(1 - 2 * Math.abs(u));
}

function computeDpResult(operation, attribute, values, epsilon) {
  const boundsMap = {
    salary: [30000, 350000],
    bonus: [0, 120000],
    performance_score: [1, 5],
    tenure_years: [0, 40],
  };
  const unitsMap = {
    salary: 'INR',
    bonus: 'INR',
    performance_score: 'points',
    tenure_years: 'years',
    '*': 'records',
  };

  let bounds = boundsMap[attribute];
  if (!bounds && attribute !== '*' && values.length > 0) {
    const maxAbs = Math.max(10, ...values.map((v) => Math.abs(v)));
    const upper = Math.pow(10, Math.ceil(Math.log10(maxAbs + 1)));
    const minVal = Math.min(...values) < 0 ? -upper : 0;
    bounds = [minVal, upper];
  }
  const n = Math.max(1, values.length);
  const clamped = bounds ? values.map((v) => Math.max(bounds[0], Math.min(bounds[1], v))) : values;

  let raw = 0;
  let sensitivity = 1;
  if (operation === 'COUNT') {
    raw = values.length;
    sensitivity = 1;
  } else if (operation === 'SUM') {
    raw = clamped.reduce((acc, v) => acc + v, 0);
    sensitivity = bounds ? bounds[1] : 1;
  } else if (operation === 'AVG') {
    raw = clamped.reduce((acc, v) => acc + v, 0) / n;
    sensitivity = bounds ? (bounds[1] - bounds[0]) / n : 1 / n;
  } else if (operation === 'MIN') {
    raw = Math.min(...clamped);
    sensitivity = bounds ? (bounds[1] - bounds[0]) / Math.max(2, Math.sqrt(n)) : 1;
  } else {
    raw = Math.max(...clamped);
    sensitivity = bounds ? (bounds[1] - bounds[0]) / Math.max(2, Math.sqrt(n)) : 1;
  }

  const scale = sensitivity / epsilon;
  let noisy = raw + sampleLaplace(scale);
  if (operation === 'COUNT') {
    noisy = Math.max(0, Math.round(noisy));
  } else if (bounds) {
    noisy = operation === 'SUM' ? Math.max(0, noisy) : Math.max(bounds[0], Math.min(bounds[1], noisy));
    if (attribute === 'performance_score') noisy = Math.round(noisy * 100) / 100;
    else if (attribute === 'tenure_years') noisy = Math.round(noisy * 10) / 10;
    else noisy = Math.round(noisy * 100) / 100;
    if (boundsMap[attribute]) noisy = attribute === 'performance_score' || attribute === 'tenure_years' ? noisy : Math.round(noisy);
  }

  return {
    noisyValue: noisy,
    unit: unitsMap[attribute] || (attribute === '*' ? 'records' : 'units'),
    sensitivity: Math.round(sensitivity * 10000) / 10000,
    scaleB: Math.round(scale * 10000) / 10000,
    epsilonUsed: epsilon,
    cohortSizeNoisy: Math.max(5, Math.round(values.length + sampleLaplace(1 / Math.max(0.2, epsilon)))),
    clampingBounds: bounds ? [bounds[0], bounds[1]] : null,
    mechanism: 'Laplace Differential Privacy Mechanism',
  };
}

function maxInt(minVal, candidate) {
  return Number.isFinite(candidate) ? Math.max(minVal, Math.floor(candidate)) : minVal;
}

router.get('/schema-info', (req, res) => {
  const masterDb = getDb();
  const branchId = resolveTargetBranchId(req, res, masterDb);
  if (!branchId) return;
  if (!ensureBranchDbAccess(req, res, masterDb, branchId)) return;
  const branchDb = getBranchDataDb(branchId);
  const schemaMap = getBranchDatasetSchemas(masterDb, branchDb, branchId);
  const datasets = Array.from(schemaMap.values()).map((d) => ({
    tableName: d.tableName,
    displayName: d.displayName,
    isBuiltIn: d.isBuiltIn,
    numericCols: d.numericCols,
    filterCols: d.filterCols,
  }));

  res.json({
    branchId,
    branchName: req.targetBranch?.name || req.auth.branchName,
    approvedTable: 'employees',
    datasets,
    operations: ['AVG', 'COUNT', 'SUM', 'MIN', 'MAX'],
    attributes: [
      { name: 'salary', label: 'Annual Salary (INR)', unit: 'INR', bounds: [30000, 350000] },
      { name: 'bonus', label: 'Annual Bonus (INR)', unit: 'INR', bounds: [0, 120000] },
      { name: 'performance_score', label: 'Performance Rating', unit: 'points', bounds: [1, 5] },
      { name: 'tenure_years', label: 'Tenure', unit: 'years', bounds: [0, 40] },
    ],
    filters: FILTER_COLUMNS,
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

router.post('/submit', (req, res) => {
  const started = Date.now();
  const body = req.body ?? {};
  let resolved = body.queryText;

  if (typeof body.encodedQuery === 'string' && body.encodedQuery.trim()) {
    try {
      resolved = Buffer.from(body.encodedQuery.trim(), 'base64').toString('utf8');
    } catch {
      res.status(400).json({ error: 'Invalid encoded query payload.' });
      return;
    }
  }

  const epsilon = Number(body.epsilonCost ?? 0.5);
  if (!Number.isFinite(epsilon) || epsilon < 0.1 || epsilon > 2.0) {
    res.status(400).json({ error: 'Epsilon cost per query must be between 0.1 and 2.0.' });
    return;
  }

  const db = getDb();
  const targetBranchId = resolveTargetBranchId(req, res, db);
  if (!targetBranchId) return;
  if (!ensureBranchDbAccess(req, res, db, targetBranchId)) return;
  const branchDb = getBranchDataDb(targetBranchId);
  const allowedTablesMap = getBranchDatasetSchemas(db, branchDb, targetBranchId);
  const branchThresholdRow = db
    .prepare(`SELECT COALESCE(leakage_threshold, 75.0) AS leakageThreshold FROM branches WHERE id = ?`)
    .get(targetBranchId);
  const branchLeakageThreshold = Number(branchThresholdRow?.leakageThreshold ?? 75.0);

  const userId = req.auth.id;
  const budget = db
    .prepare(`SELECT total_epsilon, used_epsilon, max_query_epsilon FROM privacy_budgets WHERE user_id = ?`)
    .get(userId);

  if (!budget) {
    res.status(404).json({ error: 'Privacy budget record not found.' });
    return;
  }

  const remaining = Math.round(Math.max(0, budget.total_epsilon - budget.used_epsilon) * 10000) / 10000;
  const { parsed, error: parseError } = parseQuery(resolved, allowedTablesMap);

  if (parseError || !parsed) {
    const raw = typeof resolved === 'string' ? resolved.trim().slice(0, 400) : '';
    const info = db
      .prepare(
        `INSERT INTO queries
         (user_id, dataset_name, query_text, normalized_signature, operation_type, target_attribute,
          filter_predicate, cohort_size, status, block_reason, similarity_score, risk_score, risk_level,
          epsilon_cost, noisy_result_json, recommended_action)
         VALUES (?, 'employees', ?, 'BLOCKED_INVALID_SYNTAX', 'INVALID', 'none', '{}', 0,
                 'Blocked', ?, 0, 95, 'Critical', 0, NULL, ?)`
      )
      .run(
        userId,
        raw || '<empty>',
        parseError || 'Invalid query syntax.',
        'Rewrite using approved single-aggregate SELECT syntax on an authorized branch table.'
      );

    const queryId = Number(info.lastInsertRowid);
    db.prepare(
      `INSERT INTO leakage_alerts (user_id, query_id, alert_type, severity, description, recommended_action)
       VALUES (?, ?, 'SQL_FIREWALL_BLOCK', 'Critical', ?, ?)`
    ).run(userId, queryId, parseError || 'Invalid query syntax.', 'Use only approved single-aggregate queries on branch datasets.');

    const executionMs = Math.max(1, Date.now() - started);
    db.prepare(
      `INSERT INTO query_history (query_id, user_id, event_type, execution_ms, details)
       VALUES (?, ?, 'QUERY_BLOCKED_FIREWALL', ?, ?)`
    ).run(queryId, userId, executionMs, parseError || 'Invalid query syntax.');

    appendAuditLog(db, {
      userId,
      queryId,
      action: 'QUERY_BLOCKED_SQL_FIREWALL',
      details: { outcome: 'Blocked', reason: parseError, ip: req.ip || 'unknown' },
    });

    res.json({
      queryId,
      status: 'Blocked',
      blockReason: parseError,
      riskScore: 95,
      riskLevel: 'Critical',
      similarityScore: 0,
      epsilonCost: 0,
      recommendedAction: 'Rewrite using approved single-aggregate SELECT syntax on an authorized branch table.',
      relatedQueries: [],
      dpResult: null,
      budget: {
        totalEpsilon: budget.total_epsilon,
        usedEpsilon: budget.used_epsilon,
        remainingEpsilon: remaining,
      },
      executionMs,
    });
    return;
  }

  const evaluated = evaluateCohort(branchDb, parsed);
  const similarity = analyzeSimilarity(db, branchDb, userId, parsed, evaluated.rowIds, allowedTablesMap);
  const cohortSize = evaluated.cohortSize;

  let allowed = true;
  let blockReason = null;
  let riskScore = 15;
  let riskLevel = 'Low';
  let recommended = 'Safe execution within calibrated Laplace privacy budget.';
  let alert = null;

  if (cohortSize === 0) {
    allowed = false;
    blockReason = 'Zero-record cohort matches these predicates. Empty cohorts cannot be queried.';
    riskScore = 45;
    riskLevel = 'Medium';
    recommended = 'Broaden filter predicates to match an active group of at least 5 records.';
  } else if (cohortSize < 5) {
    allowed = false;
    blockReason = `Small-cohort k-anonymity block: matching cohort has ${cohortSize} record(s), below minimum threshold k = 5.`;
    riskScore = 88;
    riskLevel = 'Critical';
    recommended = 'Remove narrow role or subgroup filters so the cohort contains at least 5 employees.';
    alert = [
      'SMALL_COHORT_PROBE',
      'Critical',
      `Blocked narrow aggregate targeting ${cohortSize} record(s) (k < 5 threshold).`,
      'Broaden query filters to enforce k-anonymity.',
    ];
  } else if (similarity.differencingDetected) {
    allowed = false;
    blockReason =
      similarity.differencingReason || 'Cumulative differencing leakage attack detected across repeated queries.';
    riskScore = 92;
    riskLevel = 'Critical';
    recommended = 'Query blocked to prevent exact subgroup inference via partition subtraction.';
    alert = [
      'CUMULATIVE_DIFFERENCING_ATTACK',
      'Critical',
      similarity.differencingReason || 'Complementary partition differencing detected.',
      'Review analyst query sequence for complementary inference attempts.',
    ];
  } else if (similarity.exactRepeatDetected) {
    allowed = false;
    blockReason = 'Repeated identical aggregate query blocked to prevent noise-averaging variance reduction.';
    riskScore = 82;
    riskLevel = 'High';
    recommended = 'Use your previously issued DP result from Query History instead of re-querying the same cohort.';
    alert = [
      'REPEATED_AVERAGING_PROBE',
      'High',
      'Blocked repeated execution of an identical aggregate signature.',
      'Inspect repeated identical query attempts.',
    ];
  } else if (remaining + 1e-9 < epsilon) {
    allowed = false;
    blockReason = `Insufficient remaining privacy budget (${remaining.toFixed(2)} ε available, ${epsilon.toFixed(2)} ε required).`;
    riskScore = 76;
    riskLevel = 'High';
    recommended = 'Request an Administrator privacy budget increase or use a smaller epsilon per query.';
    alert = [
      'PRIVACY_BUDGET_EXHAUSTED',
      'High',
      `Query blocked because remaining budget (${remaining.toFixed(2)} ε) is below requested cost (${epsilon.toFixed(2)} ε).`,
      'Wait for budget review by an Administrator.',
    ];
  } else {
    const cohortPenalty = cohortSize < 12 ? 22 : cohortSize < 25 ? 10 : 3;
    const simPenalty = Math.round(similarity.maxSimilarityScore * 38);
    const epsPenalty = Math.round(epsilon * 18);
    riskScore = Math.min(95, Math.max(8, cohortPenalty + simPenalty + epsPenalty));
    if (riskScore >= branchLeakageThreshold) {
      allowed = false;
      riskLevel = riskScore >= 80 ? 'Critical' : 'High';
      blockReason = `Cumulative leakage score (${riskScore.toFixed(1)}) exceeded branch threshold (${branchLeakageThreshold.toFixed(1)}).`;
      recommended = 'Broaden cohort filters, reduce epsilon allocation, or review branch threshold settings.';
      alert = [
        'CUMULATIVE_LEAKAGE_THRESHOLD_EXCEEDED',
        riskLevel,
        blockReason,
        'Review cumulative exposure across branch queries before permitting further requests.',
      ];
    } else {
      riskLevel = riskScore >= 60 ? 'High' : riskScore >= 35 ? 'Medium' : 'Low';
      recommended =
        riskLevel === 'Low'
          ? 'Safe execution within calibrated Laplace privacy budget.'
          : 'Monitor cumulative cohort overlap on subsequent queries.';
    }
  }

  const info = db
    .prepare(
      `INSERT INTO queries
       (user_id, dataset_name, query_text, normalized_signature, operation_type, target_attribute,
        filter_predicate, cohort_size, status, block_reason, similarity_score, risk_score, risk_level,
        epsilon_cost, noisy_result_json, recommended_action)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?)`
    )
    .run(
      userId,
      parsed.dataset,
      parsed.rawText,
      parsed.normalizedSignature,
      parsed.operation,
      parsed.attribute,
      JSON.stringify(parsed.filters),
      cohortSize,
      allowed ? 'Allowed' : 'Blocked',
      blockReason,
      similarity.maxSimilarityScore,
      riskScore,
      riskLevel,
      recommended
    );

  const queryId = Number(info.lastInsertRowid);

  const qsCols = new Set(db.prepare(`PRAGMA table_info(query_similarity)`).all().map((c) => c.name));
  for (const rel of similarity.relatedQueries) {
    if (qsCols.has('user_id')) {
      db.prepare(
        `INSERT INTO query_similarity
         (user_id, query_id, compared_query_id, lexical_similarity, structural_similarity,
          subset_overlap_score, composite_similarity, differencing_attack_flag)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        userId,
        queryId,
        rel.comparedQueryId,
        rel.lexicalSimilarity,
        rel.structuralSimilarity,
        rel.subsetOverlapScore,
        rel.compositeSimilarity,
        rel.differencingFlag ? 1 : 0
      );
    } else {
      db.prepare(
        `INSERT INTO query_similarity
         (query_id, compared_query_id, lexical_similarity, structural_similarity,
          subset_overlap_score, composite_similarity, differencing_attack_flag)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      ).run(
        queryId,
        rel.comparedQueryId,
        rel.lexicalSimilarity,
        rel.structuralSimilarity,
        rel.subsetOverlapScore,
        rel.compositeSimilarity,
        rel.differencingFlag ? 1 : 0
      );
    }
  }

  let noisy = null;
  let charged = 0;

  if (allowed) {
    const latest = db
      .prepare(`SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id = ?`)
      .get(userId);
    const available = Math.round((latest.total_epsilon - latest.used_epsilon) * 10000) / 10000;

    if (available + 1e-9 < epsilon) {
      allowed = false;
      blockReason = `Insufficient remaining privacy budget (${available.toFixed(2)} ε left, query requires ${epsilon.toFixed(2)} ε).`;
      db.prepare(`UPDATE queries SET status = 'Blocked', block_reason = ?, epsilon_cost = 0 WHERE id = ?`).run(
        blockReason,
        queryId
      );
    } else {
      const deduct = db
        .prepare(
          `UPDATE privacy_budgets
           SET used_epsilon = ROUND(used_epsilon + ?, 4), updated_at = datetime('now')
           WHERE user_id = ? AND ROUND(total_epsilon - used_epsilon, 4) >= ?`
        )
        .run(epsilon, userId, epsilon);

      if (deduct.changes === 0) {
        allowed = false;
        blockReason = 'Insufficient remaining privacy budget to execute query.';
        db.prepare(`UPDATE queries SET status = 'Blocked', block_reason = ?, epsilon_cost = 0 WHERE id = ?`).run(
          blockReason,
          queryId
        );
      } else {
        charged = epsilon;
        noisy = computeDpResult(parsed.operation, parsed.attribute, evaluated.values, epsilon);
        db.prepare(`UPDATE queries SET epsilon_cost = ?, noisy_result_json = ? WHERE id = ?`).run(
          charged,
          JSON.stringify(noisy),
          queryId
        );

        const after = db
          .prepare(`SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id = ?`)
          .get(userId);

        const balanceAfter = Math.round(Math.max(0, after.total_epsilon - after.used_epsilon) * 10000) / 10000;
        db.prepare(
          `INSERT INTO privacy_budget_transactions
           (user_id, query_id, epsilon_delta, balance_before, balance_after, reason)
           VALUES (?, ?, ?, ?, ?, ?)`
        ).run(
          userId,
          queryId,
          epsilon,
          available,
          balanceAfter,
          `${parsed.operation}(${parsed.attribute}) on ${parsed.dataset}`
        );
      }
    }
  }

  if (alert) {
    db.prepare(
      `INSERT INTO leakage_alerts (user_id, query_id, alert_type, severity, description, recommended_action)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).run(userId, queryId, alert[0], alert[1], alert[2], alert[3]);
  }

  const executionMs = Math.max(1, Date.now() - started);
  db.prepare(
    `INSERT INTO query_history (query_id, user_id, event_type, execution_ms, details)
     VALUES (?, ?, ?, ?, ?)`
  ).run(queryId, userId, allowed ? 'DP_QUERY_EXECUTED' : 'QUERY_BLOCKED', executionMs, blockReason || 'Differentially private result returned');

  appendAuditLog(db, {
    userId,
    queryId,
    action: allowed ? 'QUERY_ALLOWED_DP_EXECUTED' : 'QUERY_BLOCKED_LEAKAGE_POLICY',
    details: {
      outcome: allowed ? 'Allowed' : 'Blocked',
      riskLevel,
      riskScore,
      similarityScore: similarity.maxSimilarityScore,
      epsilonCost: charged,
      targetAttribute: parsed.attribute,
      ip: req.ip || 'unknown',
    },
  });

  const updated = db
    .prepare(`SELECT total_epsilon, used_epsilon FROM privacy_budgets WHERE user_id = ?`)
    .get(userId);

  res.json({
    queryId,
    status: allowed ? 'Allowed' : 'Blocked',
    operation: parsed.operation,
    attribute: parsed.attribute,
    filters: parsed.filters,
    similarityScore: similarity.maxSimilarityScore,
    riskScore,
    riskLevel,
    epsilonCost: charged,
    blockReason,
    recommendedAction: recommended,
    relatedQueries: similarity.relatedQueries,
    dpResult: noisy,
    budget: {
      totalEpsilon: updated.total_epsilon,
      usedEpsilon: updated.used_epsilon,
      remainingEpsilon: Math.round(Math.max(0, updated.total_epsilon - updated.used_epsilon) * 10000) / 10000,
    },
    executionMs,
  });
});

router.get('/history', (req, res) => {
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
  const pageSize = Math.min(50, maxInt(5, Number(req.query.pageSize || 10)));
  const offset = (page - 1) * pageSize;

  const whereParts = ['q.user_id = ?', 'q.deleted_at IS NULL'];
  const params = [req.auth.id];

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
  const total = db.prepare(`SELECT COUNT(*) AS total FROM queries q WHERE ${whereSql}`).get(...params).total;

  const rows = db
    .prepare(
      `SELECT q.id, q.dataset_name, q.query_text, q.operation_type, q.target_attribute,
              q.filter_predicate, q.status, q.block_reason, q.similarity_score,
              q.risk_score, q.risk_level, q.epsilon_cost, q.noisy_result_json,
              q.recommended_action, q.created_at
       FROM queries q
       WHERE ${whereSql}
       ORDER BY q.id DESC
       LIMIT ? OFFSET ?`
    )
    .all(...params, pageSize, offset);

  res.json({
    total,
    page,
    pageSize,
    totalPages: Math.max(1, Math.ceil(total / pageSize)),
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

router.get('/:id', (req, res) => {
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
    .get(queryId, req.auth.id);

  if (!row) {
    res.status(404).json({ error: 'Query not found.' });
    return;
  }

  const similarities = db
    .prepare(
      `SELECT qs.compared_query_id,
              CASE WHEN q.deleted_at IS NULL THEN q.query_text
                   ELSE '[Deleted from history by administrator]' END AS query_text,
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
