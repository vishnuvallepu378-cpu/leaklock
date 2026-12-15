import { Router } from 'express';
import { getBranchDataDb, getDb } from '../db.js';
import { ensureBranchDbAccess, requireAdmin, requireAuth, resolveTargetBranchId } from '../middleware/auth.js';
import { appendAuditLog } from '../services/auditLogger.js';

export const branchRouter = Router();
branchRouter.use(requireAuth);

export const databaseRouter = Router();
databaseRouter.use(requireAuth);

const SAFE_IDENT_RE = /^[a-zA-Z_][a-zA-Z0-9_]{0,47}$/;
const ALLOWED_COL_TYPES = new Set(['TEXT', 'INTEGER', 'REAL']);

function parseCsvRows(csvText) {
  const lines = String(csvText || '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  if (lines.length < 2) {
    throw new Error('CSV must include a header row and at least one data row.');
  }
  if (lines.length > 5001) {
    throw new Error('CSV exceeds maximum 5,000 rows per upload.');
  }

  const splitLine = (line) => {
    const out = [];
    let cur = '';
    let inQuotes = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') {
        if (inQuotes && line[i + 1] === '"') {
          cur += '"';
          i++;
        } else {
          inQuotes = !inQuotes;
        }
      } else if (ch === ',' && !inQuotes) {
        out.push(cur.trim());
        cur = '';
      } else {
        cur += ch;
      }
    }
    out.push(cur.trim());
    return out;
  };

  const rawHeaders = splitLine(lines[0]);
  if (rawHeaders.length === 0 || rawHeaders.length > 25) {
    throw new Error('CSV must contain between 1 and 25 columns.');
  }
  const seen = new Set();
  const headers = rawHeaders.map((h, idx) => {
    let cleaned = h
      .toLowerCase()
      .replace(/[^a-z0-9_]+/g, '_')
      .replace(/^_+|_+$/g, '')
      .slice(0, 40);
    if (!cleaned || /^[0-9]/.test(cleaned) || cleaned === 'id') {
      cleaned = `col_${idx + 1}`;
    }
    while (seen.has(cleaned)) {
      cleaned = `${cleaned}_${idx + 1}`;
    }
    seen.add(cleaned);
    return cleaned;
  });

  const rows = [];
  for (let i = 1; i < lines.length; i++) {
    const vals = splitLine(lines[i]);
    if (vals.length !== headers.length) {
      throw new Error(`Row ${i + 1} has ${vals.length} columns; expected ${headers.length}.`);
    }
    rows.push(vals);
  }
  return { headers, rows };
}

function inferColumnTypes(headers, rows) {
  return headers.map((name, colIdx) => {
    let allInt = true;
    let allNum = true;
    for (let r = 0; r < rows.length; r++) {
      const val = rows[r][colIdx];
      if (val === '') continue;
      if (!/^-?\d+$/.test(val)) allInt = false;
      if (!/^-?\d+(\.\d+)?$/.test(val)) {
        allNum = false;
        break;
      }
    }
    const type = allInt ? 'INTEGER' : allNum ? 'REAL' : 'TEXT';
    return { name, type };
  });
}

function getBranchTables(branchId) {
  const bDb = getBranchDataDb(branchId);
  const rawTables = bDb
    .prepare(
      `SELECT name FROM sqlite_master
       WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
       ORDER BY name ASC`
    )
    .all();

  return rawTables.map((t) => {
    const safeName = t.name;
    const cols = bDb.prepare(`PRAGMA table_info("${safeName}")`).all();
    const countRow = bDb.prepare(`SELECT COUNT(*) AS cnt FROM "${safeName}"`).get();
    return {
      tableName: safeName,
      rowCount: countRow.cnt,
      columns: cols.map((c) => ({
        name: c.name,
        type: c.type || 'TEXT',
        nullable: !c.notnull,
        primaryKey: Boolean(c.pk),
      })),
    };
  });
}

branchRouter.get('/dashboard', (req, res) => {
  const masterDb = getDb();
  const branchId = resolveTargetBranchId(req, res, masterDb);
  if (!branchId) return;
  const branch = masterDb
    .prepare(
      `SELECT id, name, code, db_connection_name AS dbName, db_user AS dbUser,
              COALESCE(is_active, 1) AS isActive, COALESCE(status, 'Active') AS status,
              COALESCE(db_access_enabled, 1) AS dbAccessEnabled,
              COALESCE(api_credentials_revoked, 0) AS apiCredentialsRevoked,
              COALESCE(leakage_threshold, 75.0) AS leakageThreshold,
              created_at AS createdAt
       FROM branches WHERE id = ? AND deleted_at IS NULL`
    )
    .get(branchId);

  if (!branch) {
    res.status(404).json({ error: 'Branch not found.' });
    return;
  }

  const dbConnected = Boolean(branch.dbAccessEnabled && !branch.apiCredentialsRevoked);
  const tables = dbConnected ? getBranchTables(branchId) : [];
  const queryStats = masterDb
    .prepare(
      `SELECT COUNT(*) AS totalQueries,
              COALESCE(SUM(CASE WHEN q.status = 'Allowed' THEN 1 ELSE 0 END), 0) AS allowedQueries,
              COALESCE(SUM(CASE WHEN q.status = 'Blocked' THEN 1 ELSE 0 END), 0) AS blockedQueries,
              COALESCE(ROUND(AVG(q.risk_score), 1), 0) AS avgRiskScore,
              COALESCE(MAX(q.risk_score), 0) AS cumulativeLeakagePeak
       FROM queries q
       INNER JOIN users u ON u.id = q.user_id
       WHERE u.branch_id = ? AND q.deleted_at IS NULL`
    )
    .get(branchId);

  const budgetStats = masterDb
    .prepare(
      `SELECT COALESCE(SUM(pb.total_epsilon), 0) AS totalAllocated,
              COALESCE(SUM(pb.used_epsilon), 0) AS totalUsed
       FROM privacy_budgets pb
       INNER JOIN users u ON u.id = pb.user_id
       WHERE u.branch_id = ?`
    )
    .get(branchId);

  const recentActivity = masterDb
    .prepare(
      `SELECT q.id, u.email AS userEmail, q.dataset_name AS datasetName, q.query_text AS queryText,
              q.status, q.risk_score AS riskScore, q.risk_level AS riskLevel, q.created_at AS createdAt
       FROM queries q
       INNER JOIN users u ON u.id = q.user_id
       WHERE u.branch_id = ? AND q.deleted_at IS NULL
       ORDER BY q.id DESC LIMIT 12`
    )
    .all(branchId);

  res.json({
    branch: {
      ...branch,
      isActive: Boolean(branch.isActive),
      dbAccessEnabled: Boolean(branch.dbAccessEnabled),
      apiCredentialsRevoked: Boolean(branch.apiCredentialsRevoked),
      connected: dbConnected,
    },
    metrics: {
      totalDatasets: tables.length,
      totalTables: tables.length,
      totalQueries: queryStats.totalQueries,
      allowedQueries: queryStats.allowedQueries,
      blockedQueries: queryStats.blockedQueries,
      currentBudgetRemaining: Number(Math.max(0, budgetStats.totalAllocated - budgetStats.totalUsed).toFixed(4)),
      currentBudgetTotal: Number(budgetStats.totalAllocated.toFixed(2)),
      cumulativeLeakageScore: queryStats.avgRiskScore,
      cumulativeLeakagePeak: queryStats.cumulativeLeakagePeak,
    },
    tables,
    recentActivity,
  });
});

branchRouter.get('/database-info', (req, res) => {
  const masterDb = getDb();
  const branchId = resolveTargetBranchId(req, res, masterDb);
  if (!branchId) return;
  const branch = masterDb
    .prepare(
      `SELECT id, name, code, db_connection_name AS dbName, db_user AS dbUser,
              COALESCE(is_active, 1) AS isActive, COALESCE(status, 'Active') AS status,
              COALESCE(db_access_enabled, 1) AS dbAccessEnabled,
              COALESCE(api_credentials_revoked, 0) AS apiCredentialsRevoked,
              COALESCE(leakage_threshold, 75.0) AS leakageThreshold
       FROM branches WHERE id = ? AND deleted_at IS NULL`
    )
    .get(branchId);
  if (!branch) {
    res.status(404).json({ error: 'Branch not found.' });
    return;
  }
  const dbConnected = Boolean(branch.dbAccessEnabled && !branch.apiCredentialsRevoked);
  const tables = dbConnected ? getBranchTables(branchId) : [];
  res.json({
    branchId: branch.id,
    branchName: branch.name,
    branchCode: branch.code,
    databaseName: branch.dbName || `leaklock_branch_${branch.id}.db`,
    databaseUser: branch.dbUser || `ll_branch_${branch.id}_ro`,
    isolated: true,
    connected: dbConnected,
    dbAccessEnabled: Boolean(branch.dbAccessEnabled),
    apiCredentialsRevoked: Boolean(branch.apiCredentialsRevoked),
    leakageThreshold: branch.leakageThreshold,
    tableCount: tables.length,
    tables,
  });
});

databaseRouter.get('/tables', (req, res) => {
  const masterDb = getDb();
  const branchId = resolveTargetBranchId(req, res, masterDb);
  if (!branchId) return;
  if (!ensureBranchDbAccess(req, res, masterDb, branchId)) return;
  const tables = getBranchTables(branchId);
  const datasets = masterDb
    .prepare(
      `SELECT id, table_name AS tableName, display_name AS displayName, row_count AS rowCount,
              columns_json AS columnsJson, created_at AS createdAt
       FROM branch_datasets WHERE branch_id = ? ORDER BY id DESC`
    )
    .all(branchId);

  res.json({
    branchId,
    branchName: req.targetBranch?.name || req.auth.branchName,
    tables,
    datasets: datasets.map((d) => ({
      ...d,
      columns: JSON.parse(d.columnsJson || '[]'),
    })),
  });
});

databaseRouter.post('/tables', requireAdmin, (req, res) => {
  const masterDb = getDb();
  const branchId = resolveTargetBranchId(req, res, masterDb);
  if (!branchId) return;
  if (!ensureBranchDbAccess(req, res, masterDb, branchId)) return;

  const body = req.body ?? {};
  const rawName = String(body.tableName || '').trim().toLowerCase();
  if (!SAFE_IDENT_RE.test(rawName) || rawName === 'employees' || rawName.startsWith('sqlite_')) {
    res.status(400).json({ error: 'Table name must start with a letter/underscore (2-48 alphanumeric/underscore chars) and cannot overwrite system tables.' });
    return;
  }
  const columns = Array.isArray(body.columns) ? body.columns : [];
  if (columns.length === 0 || columns.length > 20) {
    res.status(400).json({ error: 'Provide between 1 and 20 valid column definitions.' });
    return;
  }

  const sanitizedCols = [];
  const seen = new Set(['id']);
  for (const col of columns) {
    const cName = String(col?.name || '').trim().toLowerCase();
    const cType = String(col?.type || 'TEXT').trim().toUpperCase();
    if (!SAFE_IDENT_RE.test(cName) || seen.has(cName)) {
      res.status(400).json({ error: `Invalid or duplicate column name "${col?.name || ''}".` });
      return;
    }
    if (!ALLOWED_COL_TYPES.has(cType)) {
      res.status(400).json({ error: `Unsupported column type "${cType}". Allowed: TEXT, INTEGER, REAL.` });
      return;
    }
    seen.add(cName);
    sanitizedCols.push({ name: cName, type: cType });
  }

  const bDb = getBranchDataDb(branchId);
  const exists = bDb.prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`).get(rawName);
  if (exists) {
    res.status(409).json({ error: `Table "${rawName}" already exists in this branch database.` });
    return;
  }

  const colSql = sanitizedCols.map((c) => `"${c.name}" ${c.type}`).join(', ');
  bDb.exec(`CREATE TABLE "${rawName}" (id INTEGER PRIMARY KEY AUTOINCREMENT, ${colSql})`);

  masterDb
    .prepare(
      `INSERT OR REPLACE INTO branch_datasets (branch_id, table_name, display_name, row_count, columns_json, uploaded_by)
       VALUES (?, ?, ?, 0, ?, ?)`
    )
    .run(branchId, rawName, String(body.displayName || rawName).slice(0, 80), JSON.stringify(sanitizedCols), req.auth.id);

  appendAuditLog(masterDb, {
    userId: req.auth.id,
    action: 'BRANCH_TABLE_CREATED',
    details: { outcome: 'Created', branchId, tableName: rawName },
  });

  res.status(201).json({ ok: true, branchId, tableName: rawName, columns: sanitizedCols });
});

databaseRouter.post('/upload', requireAdmin, (req, res) => {
  const masterDb = getDb();
  const branchId = resolveTargetBranchId(req, res, masterDb);
  if (!branchId) return;
  if (!ensureBranchDbAccess(req, res, masterDb, branchId)) return;
  const body = req.body ?? {};
  const rawName = String(body.tableName || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 44);
  const csvContent = typeof body.csvContent === 'string' ? body.csvContent : '';
  const displayName = String(body.displayName || rawName || 'Uploaded Dataset').trim().slice(0, 80);

  if (!SAFE_IDENT_RE.test(rawName) || rawName === 'employees' || rawName.startsWith('sqlite_')) {
    res.status(400).json({ error: 'Provide a valid table name (letters, numbers, underscores; not "employees").' });
    return;
  }
  if (!csvContent || Buffer.byteLength(csvContent, 'utf8') > 2 * 1024 * 1024) {
    res.status(400).json({ error: 'CSV content is required and must be under 2 MB.' });
    return;
  }

  let parsed;
  try {
    parsed = parseCsvRows(csvContent);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid CSV format.' });
    return;
  }

  const colDefs = inferColumnTypes(parsed.headers, parsed.rows);
  const bDb = getBranchDataDb(branchId);
  const existing = bDb.prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`).get(rawName);
  if (existing) {
    res.status(409).json({ error: `Table "${rawName}" already exists in this branch database. Choose a new name.` });
    return;
  }

  const ddlCols = colDefs.map((c) => `"${c.name}" ${c.type}`).join(', ');
  bDb.exec(`CREATE TABLE "${rawName}" (id INTEGER PRIMARY KEY AUTOINCREMENT, ${ddlCols})`);

  const placeholders = colDefs.map(() => '?').join(', ');
  const colList = colDefs.map((c) => `"${c.name}"`).join(', ');
  const insert = bDb.prepare(`INSERT INTO "${rawName}" (${colList}) VALUES (${placeholders})`);

  bDb.exec('BEGIN');
  try {
    for (const row of parsed.rows) {
      const coerced = row.map((val, idx) => {
        if (val === '') return null;
        if (colDefs[idx].type === 'INTEGER') return Number.parseInt(val, 10);
        if (colDefs[idx].type === 'REAL') return Number.parseFloat(val);
        return val;
      });
      insert.run(...coerced);
    }
    bDb.exec('COMMIT');
  } catch (err) {
    bDb.exec('ROLLBACK');
    bDb.exec(`DROP TABLE IF EXISTS "${rawName}"`);
    res.status(400).json({ error: 'Failed to import CSV rows into branch database.' });
    return;
  }

  masterDb
    .prepare(
      `INSERT OR REPLACE INTO branch_datasets (branch_id, table_name, display_name, row_count, columns_json, uploaded_by)
       VALUES (?, ?, ?, ?, ?, ?)`
    )
    .run(branchId, rawName, displayName, parsed.rows.length, JSON.stringify(colDefs), req.auth.id);

  appendAuditLog(masterDb, {
    userId: req.auth.id,
    action: 'BRANCH_DATASET_UPLOADED',
    details: { outcome: 'Imported', branchId, tableName: rawName, rowCount: parsed.rows.length },
  });

  res.status(201).json({
    ok: true,
    branchId,
    tableName: rawName,
    displayName,
    rowCount: parsed.rows.length,
    columns: colDefs,
  });
});

databaseRouter.get('/tables/:tableName', (req, res) => {
  const masterDb = getDb();
  const branchId = resolveTargetBranchId(req, res, masterDb);
  if (!branchId) return;
  if (!ensureBranchDbAccess(req, res, masterDb, branchId)) return;

  const tableName = String(req.params.tableName || '').trim();
  if (!SAFE_IDENT_RE.test(tableName) || tableName.startsWith('sqlite_')) {
    res.status(400).json({ error: 'Invalid table name.' });
    return;
  }

  const bDb = getBranchDataDb(branchId);
  const exists = bDb.prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`).get(tableName);
  if (!exists) {
    res.status(404).json({ error: 'Table not found in this branch database.' });
    return;
  }

  const columns = bDb.prepare(`PRAGMA table_info("${tableName}")`).all();
  const colNames = columns.map((c) => c.name);
  const search = String(req.query.search || '').trim();
  const page = Math.max(1, Number(req.query.page || 1));
  const pageSize = Math.min(50, Math.max(5, Number(req.query.pageSize || 15)));
  const offset = (page - 1) * pageSize;

  let whereSql = '';
  const params = [];
  if (search && colNames.length > 0) {
    const clauses = colNames.map((col) => `CAST("${col}" AS TEXT) LIKE ?`);
    whereSql = `WHERE (${clauses.join(' OR ')})`;
    for (let i = 0; i < colNames.length; i++) {
      params.push(`%${search}%`);
    }
  }

  const total = bDb.prepare(`SELECT COUNT(*) AS cnt FROM "${tableName}" ${whereSql}`).get(...params).cnt;
  const rows = bDb
    .prepare(`SELECT * FROM "${tableName}" ${whereSql} ORDER BY id DESC LIMIT ? OFFSET ?`)
    .all(...params, pageSize, offset);

  res.json({
    branchId,
    branchName: req.targetBranch?.name || req.auth.branchName,
    tableName,
    total,
    page,
    pageSize,
    totalPages: Math.max(1, Math.ceil(total / pageSize)),
    columns: columns.map((c) => ({
      name: c.name,
      type: c.type || 'TEXT',
      nullable: !c.notnull,
      primaryKey: Boolean(c.pk),
    })),
    rows,
  });
});
