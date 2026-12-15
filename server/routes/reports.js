import { Router } from 'express';
import { getDb } from '../db.js';
import { requireAdmin, requireAuth, requireSuperAdmin, resolveTargetBranchId } from '../middleware/auth.js';
import { appendAuditLog, verifyAuditHashChain } from '../services/auditLogger.js';

export const reportsRouter = Router();
reportsRouter.use(requireAuth, requireAdmin);

function escapeCsvCell(val) {
  const s = val === null || val === undefined ? '' : String(val);
  if (/[",\n\r]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function buildMinimalPdfBuffer(title, lines) {
  const safeText = (str) =>
    String(str)
      .replace(/[^\x20-\x7E]/g, ' ')
      .replace(/\\/g, '\\\\')
      .replace(/\(/g, '\\(')
      .replace(/\)/g, '\\)');

  const contentOps = ['BT', '/F1 13 Tf', '48 760 Td', `(${safeText(title)}) Tj`, '/F1 9.5 Tf', '0 -20 Td'];
  for (const line of lines.slice(0, 42)) {
    contentOps.push(`(${safeText(line)}) Tj`);
    contentOps.push('0 -15 Td');
  }
  contentOps.push('ET');
  const streamData = contentOps.join('\n');

  const objects = [
    '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj',
    '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj',
    '3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj',
    `4 0 obj << /Length ${Buffer.byteLength(streamData, 'utf8')} >> stream\n${streamData}\nendstream endobj`,
    '5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj',
  ];

  let body = '%PDF-1.4\n';
  const offsets = [0];
  for (const obj of objects) {
    offsets.push(Buffer.byteLength(body, 'utf8'));
    body += `${obj}\n`;
  }
  const xrefOffset = Buffer.byteLength(body, 'utf8');
  body += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i <= objects.length; i++) {
    body += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  body += `trailer << /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  return Buffer.from(body, 'utf8');
}

reportsRouter.get('/branch', (req, res) => {
  const db = getDb();
  const branchId = resolveTargetBranchId(req, res, db);
  if (!branchId) return;
  const branchName = req.targetBranch?.name || req.auth.branchName;
  const branchCode = req.targetBranch?.code || req.auth.branchCode;
  const format = String(req.query.format || 'json').toLowerCase();

  const stats = db
    .prepare(
      `SELECT COUNT(*) AS totalQueries,
              COALESCE(SUM(CASE WHEN q.status = 'Allowed' THEN 1 ELSE 0 END), 0) AS allowedQueries,
              COALESCE(SUM(CASE WHEN q.status = 'Blocked' THEN 1 ELSE 0 END), 0) AS blockedQueries,
              COALESCE(ROUND(AVG(q.risk_score), 2), 0) AS meanRiskScore,
              COALESCE(MAX(q.risk_score), 0) AS maxRiskScore
       FROM queries q
       INNER JOIN users u ON u.id = q.user_id
       WHERE u.branch_id = ? AND q.deleted_at IS NULL`
    )
    .get(branchId);

  const alerts = db
    .prepare(
      `SELECT COUNT(*) AS cnt FROM leakage_alerts a
       INNER JOIN users u ON u.id = a.user_id WHERE u.branch_id = ?`
    )
    .get(branchId).cnt;

  const verification = verifyAuditHashChain(db);
  const generatedAt = new Date().toISOString();

  appendAuditLog(db, {
    userId: req.auth.id,
    action: 'BRANCH_REPORT_EXPORTED',
    details: { outcome: 'Exported', branchId, format },
  });

  if (format === 'csv') {
    const rows = db
      .prepare(
        `SELECT q.id, u.email, q.dataset_name, q.operation_type, q.target_attribute,
                q.status, q.similarity_score, q.risk_score, q.risk_level, q.epsilon_cost, q.created_at
         FROM queries q
         INNER JOIN users u ON u.id = q.user_id
         WHERE u.branch_id = ? AND q.deleted_at IS NULL
         ORDER BY q.id DESC LIMIT 200`
      )
      .all(branchId);
    const header = ['QueryID', 'AnalystEmail', 'Dataset', 'Operation', 'Attribute', 'Status', 'Similarity', 'LeakageScore', 'RiskLevel', 'EpsilonCost', 'Timestamp'];
    const csvLines = [header.join(',')];
    for (const r of rows) {
      csvLines.push([
        r.id, r.email, r.dataset_name, r.operation_type, r.target_attribute,
        r.status, r.similarity_score, r.risk_score, r.risk_level, r.epsilon_cost, r.created_at,
      ].map(escapeCsvCell).join(','));
    }
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="leaklock-branch-${branchCode}-report.csv"`);
    res.send(csvLines.join('\n'));
    return;
  }

  if (format === 'pdf') {
    const pdf = buildMinimalPdfBuffer(`LeakLock Branch Report — ${branchName} (${branchCode})`, [
      `Generated At: ${generatedAt}`,
      `Branch ID: ${branchId} | Code: ${branchCode}`,
      `Total Queries Evaluated: ${stats.totalQueries}`,
      `Allowed Queries (Laplace DP): ${stats.allowedQueries}`,
      `Blocked Leakage Probes: ${stats.blockedQueries}`,
      `Mean Leakage Risk Score: ${stats.meanRiskScore} / 100 (Peak: ${stats.maxRiskScore})`,
      `Security Alerts Logged: ${alerts}`,
      `SHA-256 Audit Ledger: ${verification.valid ? 'VERIFIED' : 'ALERT'} (${verification.verifiedRecords} records)`,
      'Framework Alignment: UN SDG 16 (Target 16.10) & SDG 9',
    ]);
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="leaklock-branch-${branchCode}-report.pdf"`);
    res.send(pdf);
    return;
  }

  res.json({
    generatedAt,
    branch: { id: branchId, name: branchName, code: branchCode },
    metrics: { ...stats, securityAlerts: alerts },
    auditIntegrity: verification,
  });
});

reportsRouter.get('/admin', requireSuperAdmin, (req, res) => {
  const db = getDb();
  const format = String(req.query.format || 'json').toLowerCase();
  const branches = db
    .prepare(
      `SELECT b.id, b.name, b.code, COALESCE(b.is_active, 1) AS isActive,
              b.db_connection_name AS dbName, COALESCE(b.leakage_threshold, 75.0) AS leakageThreshold,
              (SELECT COUNT(*) FROM users u WHERE u.branch_id = b.id) AS userCount,
              (SELECT COUNT(*) FROM queries q INNER JOIN users u ON u.id = q.user_id WHERE u.branch_id = b.id AND q.deleted_at IS NULL) AS totalQueries,
              (SELECT COUNT(*) FROM queries q INNER JOIN users u ON u.id = q.user_id WHERE u.branch_id = b.id AND q.status = 'Blocked' AND q.deleted_at IS NULL) AS blockedQueries,
              (SELECT COUNT(*) FROM leakage_alerts a INNER JOIN users u ON u.id = a.user_id WHERE u.branch_id = b.id) AS leakageIncidents
       FROM branches b
       WHERE b.deleted_at IS NULL
       ORDER BY b.id ASC`
    )
    .all();

  const verification = verifyAuditHashChain(db);
  const generatedAt = new Date().toISOString();

  appendAuditLog(db, {
    userId: req.auth.id,
    action: 'MASTER_ADMIN_REPORT_EXPORTED',
    details: { outcome: 'Exported', format, branchCount: branches.length },
  });

  if (format === 'csv') {
    const header = ['BranchID', 'Name', 'Code', 'Status', 'Database', 'Threshold', 'Users', 'TotalQueries', 'BlockedQueries', 'LeakageIncidents'];
    const lines = [header.join(',')];
    for (const b of branches) {
      lines.push([
        b.id, b.name, b.code, b.isActive ? 'Active' : 'Inactive', b.dbName,
        b.leakageThreshold, b.userCount, b.totalQueries, b.blockedQueries, b.leakageIncidents,
      ].map(escapeCsvCell).join(','));
    }
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="leaklock-master-admin-report.csv"');
    res.send(lines.join('\n'));
    return;
  }

  if (format === 'pdf') {
    const totalQ = branches.reduce((s, b) => s + b.totalQueries, 0);
    const totalB = branches.reduce((s, b) => s + b.blockedQueries, 0);
    const totalL = branches.reduce((s, b) => s + b.leakageIncidents, 0);
    const pdf = buildMinimalPdfBuffer('LeakLock Super Admin Multi-Branch Governance Report', [
      `Generated At: ${generatedAt}`,
      `Total Branches: ${branches.length} | Active: ${branches.filter((b) => b.isActive).length}`,
      `Total Queries Across Branches: ${totalQ} | Blocked: ${totalB}`,
      `Total Leakage Incidents: ${totalL}`,
      `SHA-256 Audit Ledger: ${verification.valid ? 'VERIFIED' : 'ALERT'} (${verification.verifiedRecords} records)`,
      '--- Branch Breakdown ---',
      ...branches.map(
        (b) => `#${b.id} ${b.name} (${b.code}) | ${b.isActive ? 'Active' : 'Inactive'} | DB: ${b.dbName} | Users: ${b.userCount} | Queries: ${b.totalQueries} (${b.blockedQueries} blocked)`
      ),
    ]);
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', 'attachment; filename="leaklock-master-admin-report.pdf"');
    res.send(pdf);
    return;
  }

  res.json({
    generatedAt,
    system: 'LeakLock Multi-Branch Privacy Governance',
    branches: branches.map((b) => ({ ...b, isActive: Boolean(b.isActive) })),
    auditIntegrity: verification,
  });
});
