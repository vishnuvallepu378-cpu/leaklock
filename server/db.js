import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { encryptBranchCredential } from './services/crypto.js';

let activeDb = null;
let activeDbPath = resolveDefaultDbPath();
const branchDbPool = new Map();

function resolveDefaultDbPath() {
  const configured = (process.env.LEAKLOCK_DB_PATH || '').trim();
  if (configured) {
    return configured;
  }
  return path.resolve(process.cwd(), 'data', 'leaklock.db');
}

function initSchema(db) {
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS branches (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      code TEXT NOT NULL UNIQUE,
      server_admin_passcode_hash TEXT,
      server_admin_passcode_fp TEXT UNIQUE,
      db_connection_name TEXT NOT NULL DEFAULT 'leaklock.db',
      deleted_at TEXT,
      deleted_by INTEGER,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS roles (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL UNIQUE,
      description TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE,
      full_name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT,
      role_id INTEGER NOT NULL,
      branch_id INTEGER NOT NULL DEFAULT 1,
      auth_provider TEXT NOT NULL DEFAULT 'local',
      google_sub TEXT UNIQUE,
      is_active INTEGER NOT NULL DEFAULT 1,
      email_verified INTEGER NOT NULL DEFAULT 0,
      verification_token TEXT,
      avatar_url TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE RESTRICT,
      FOREIGN KEY (branch_id) REFERENCES branches(id) ON DELETE RESTRICT
    );
    CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
    CREATE INDEX IF NOT EXISTS idx_users_role_id ON users(role_id);

    CREATE TABLE IF NOT EXISTS user_sessions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      token_hash TEXT NOT NULL UNIQUE,
      remember_me INTEGER NOT NULL DEFAULT 0,
      ip_address TEXT,
      user_agent TEXT,
      expires_at TEXT NOT NULL,
      revoked_at TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_user ON user_sessions(user_id);
    CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON user_sessions(token_hash);

    CREATE TABLE IF NOT EXISTS privacy_budgets (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL UNIQUE,
      total_epsilon REAL NOT NULL DEFAULT 5.0,
      used_epsilon REAL NOT NULL DEFAULT 0.0,
      max_query_epsilon REAL NOT NULL DEFAULT 1.0,
      updated_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_privacy_budgets_user ON privacy_budgets(user_id);

    CREATE TABLE IF NOT EXISTS queries (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      dataset_name TEXT NOT NULL,
      query_text TEXT NOT NULL,
      normalized_signature TEXT NOT NULL,
      operation_type TEXT NOT NULL,
      target_attribute TEXT NOT NULL,
      filter_predicate TEXT NOT NULL,
      cohort_size INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL,
      block_reason TEXT,
      similarity_score REAL NOT NULL DEFAULT 0.0,
      risk_score REAL NOT NULL DEFAULT 0.0,
      risk_level TEXT NOT NULL DEFAULT 'Low',
      epsilon_cost REAL NOT NULL DEFAULT 0.0,
      noisy_result_json TEXT,
      recommended_action TEXT,
      deleted_at TEXT,
      deleted_by INTEGER,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY (deleted_by) REFERENCES users(id) ON DELETE SET NULL
    );
    CREATE INDEX IF NOT EXISTS idx_queries_user_created ON queries(user_id, created_at);
    CREATE INDEX IF NOT EXISTS idx_queries_status ON queries(status);
    CREATE INDEX IF NOT EXISTS idx_queries_risk ON queries(risk_level);

    CREATE TABLE IF NOT EXISTS privacy_budget_transactions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      query_id INTEGER,
      epsilon_delta REAL NOT NULL,
      balance_before REAL NOT NULL,
      balance_after REAL NOT NULL,
      reason TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY (query_id) REFERENCES queries(id) ON DELETE SET NULL
    );
    CREATE INDEX IF NOT EXISTS idx_pbt_user_created ON privacy_budget_transactions(user_id, created_at);

    CREATE TABLE IF NOT EXISTS query_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      query_id INTEGER NOT NULL,
      user_id INTEGER NOT NULL,
      event_type TEXT NOT NULL,
      execution_ms INTEGER NOT NULL DEFAULT 0,
      details TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (query_id) REFERENCES queries(id) ON DELETE CASCADE,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_qh_user ON query_history(user_id, created_at);

    CREATE TABLE IF NOT EXISTS query_similarity (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      query_id INTEGER NOT NULL,
      compared_query_id INTEGER NOT NULL,
      lexical_similarity REAL NOT NULL,
      structural_similarity REAL NOT NULL,
      subset_overlap_score REAL NOT NULL,
      composite_similarity REAL NOT NULL,
      differencing_attack_flag INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (query_id) REFERENCES queries(id) ON DELETE CASCADE,
      FOREIGN KEY (compared_query_id) REFERENCES queries(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_qs_query_id ON query_similarity(query_id);

    CREATE TABLE IF NOT EXISTS leakage_alerts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      query_id INTEGER,
      alert_type TEXT NOT NULL,
      severity TEXT NOT NULL,
      description TEXT NOT NULL,
      recommended_action TEXT NOT NULL,
      is_read INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY (query_id) REFERENCES queries(id) ON DELETE SET NULL
    );
    CREATE INDEX IF NOT EXISTS idx_alerts_user_read ON leakage_alerts(user_id, is_read);

    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      query_id INTEGER,
      action TEXT NOT NULL,
      encrypted_payload TEXT NOT NULL,
      timestamp TEXT NOT NULL,
      previous_hash TEXT NOT NULL,
      current_hash TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
      FOREIGN KEY (query_id) REFERENCES queries(id) ON DELETE SET NULL
    );
    CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp);

    CREATE TABLE IF NOT EXISTS protected_employees (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      department TEXT NOT NULL,
      gender TEXT NOT NULL,
      role_level TEXT NOT NULL,
      age_bracket TEXT NOT NULL,
      tenure_years INTEGER NOT NULL,
      salary REAL NOT NULL,
      bonus REAL NOT NULL,
      performance_score REAL NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_emp_dept_gender ON protected_employees(department, gender);

    CREATE TABLE IF NOT EXISTS system_settings (
      setting_key TEXT PRIMARY KEY,
      setting_value TEXT NOT NULL,
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS branch_datasets (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      branch_id INTEGER NOT NULL,
      table_name TEXT NOT NULL,
      display_name TEXT NOT NULL,
      row_count INTEGER NOT NULL DEFAULT 0,
      columns_json TEXT NOT NULL DEFAULT '[]',
      uploaded_by INTEGER,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      UNIQUE(branch_id, table_name),
      FOREIGN KEY (branch_id) REFERENCES branches(id) ON DELETE CASCADE,
      FOREIGN KEY (uploaded_by) REFERENCES users(id) ON DELETE SET NULL
    );
    CREATE INDEX IF NOT EXISTS idx_branch_datasets_branch ON branch_datasets(branch_id);

    CREATE TABLE IF NOT EXISTS passcode_reset_requests (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      reason TEXT,
      status TEXT NOT NULL DEFAULT 'Pending',
      resolved_by INTEGER,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      resolved_at TEXT,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY (resolved_by) REFERENCES users(id) ON DELETE SET NULL
    );
    CREATE INDEX IF NOT EXISTS idx_passcode_req_status ON passcode_reset_requests(status, created_at);

    CREATE TABLE IF NOT EXISTS branch_backups (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      branch_id INTEGER NOT NULL,
      branch_name TEXT NOT NULL,
      branch_code TEXT NOT NULL,
      backup_path TEXT NOT NULL,
      checksum_sha256 TEXT NOT NULL,
      table_count INTEGER NOT NULL DEFAULT 0,
      row_count INTEGER NOT NULL DEFAULT 0,
      verified INTEGER NOT NULL DEFAULT 1,
      created_by INTEGER,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
    );
    CREATE INDEX IF NOT EXISTS idx_branch_backups_branch ON branch_backups(branch_id, created_at);
  `);

  const userCols = new Set(db.prepare(`PRAGMA table_info(users)`).all().map((c) => c.name));
  if (!userCols.has('username')) {
    db.exec(`ALTER TABLE users ADD COLUMN username TEXT`);
    db.exec(
      `UPDATE users SET username = LOWER(SUBSTR(email, 1, INSTR(email, '@') - 1)) || '_' || id WHERE username IS NULL`
    );
    db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users(username)`);
  }
  if (!userCols.has('branch_id')) {
    db.exec(`ALTER TABLE users ADD COLUMN branch_id INTEGER NOT NULL DEFAULT 1`);
  }
  if (!userCols.has('avatar_url')) {
    db.exec(`ALTER TABLE users ADD COLUMN avatar_url TEXT NOT NULL DEFAULT ''`);
  }
  if (!userCols.has('account_status')) {
    db.exec(`ALTER TABLE users ADD COLUMN account_status TEXT NOT NULL DEFAULT 'Active'`);
  }
  if (!userCols.has('suspended_until')) {
    db.exec(`ALTER TABLE users ADD COLUMN suspended_until TEXT`);
  }
  if (!userCols.has('status_reason')) {
    db.exec(`ALTER TABLE users ADD COLUMN status_reason TEXT`);
  }
  if (!userCols.has('deleted_at')) {
    db.exec(`ALTER TABLE users ADD COLUMN deleted_at TEXT`);
  }
  if (!userCols.has('deleted_by')) {
    db.exec(`ALTER TABLE users ADD COLUMN deleted_by INTEGER`);
  }
  if (!userCols.has('blocked_by_super_admin')) {
    db.exec(`ALTER TABLE users ADD COLUMN blocked_by_super_admin INTEGER NOT NULL DEFAULT 0`);
  }

  const sessionCols = new Set(db.prepare(`PRAGMA table_info(user_sessions)`).all().map((c) => c.name));
  if (!sessionCols.has('refresh_token_hash')) {
    db.exec(`ALTER TABLE user_sessions ADD COLUMN refresh_token_hash TEXT`);
  }

  const queryCols = new Set(db.prepare(`PRAGMA table_info(queries)`).all().map((c) => c.name));
  if (!queryCols.has('deleted_at')) {
    db.exec(`ALTER TABLE queries ADD COLUMN deleted_at TEXT`);
  }
  if (!queryCols.has('deleted_by')) {
    db.exec(`ALTER TABLE queries ADD COLUMN deleted_by INTEGER REFERENCES users(id) ON DELETE SET NULL`);
  }
  db.exec(`CREATE INDEX IF NOT EXISTS idx_queries_deleted_at ON queries(deleted_at)`);

  const branchCols = new Set(db.prepare(`PRAGMA table_info(branches)`).all().map((c) => c.name));
  if (!branchCols.has('deleted_at')) {
    db.exec(`ALTER TABLE branches ADD COLUMN deleted_at TEXT`);
  }
  if (!branchCols.has('deleted_by')) {
    db.exec(`ALTER TABLE branches ADD COLUMN deleted_by INTEGER REFERENCES users(id) ON DELETE SET NULL`);
  }
  if (!branchCols.has('is_active')) {
    db.exec(`ALTER TABLE branches ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1`);
  }
  if (!branchCols.has('status')) {
    db.exec(`ALTER TABLE branches ADD COLUMN status TEXT NOT NULL DEFAULT 'Active'`);
  }
  if (!branchCols.has('suspended_until')) {
    db.exec(`ALTER TABLE branches ADD COLUMN suspended_until TEXT`);
  }
  if (!branchCols.has('status_reason')) {
    db.exec(`ALTER TABLE branches ADD COLUMN status_reason TEXT`);
  }
  if (!branchCols.has('db_access_enabled')) {
    db.exec(`ALTER TABLE branches ADD COLUMN db_access_enabled INTEGER NOT NULL DEFAULT 1`);
  }
  if (!branchCols.has('api_credentials_revoked')) {
    db.exec(`ALTER TABLE branches ADD COLUMN api_credentials_revoked INTEGER NOT NULL DEFAULT 0`);
  }
  if (!branchCols.has('api_key_version')) {
    db.exec(`ALTER TABLE branches ADD COLUMN api_key_version INTEGER NOT NULL DEFAULT 1`);
  }
  if (!branchCols.has('leakage_threshold')) {
    db.exec(`ALTER TABLE branches ADD COLUMN leakage_threshold REAL NOT NULL DEFAULT 75.0`);
  }
  if (!branchCols.has('db_user')) {
    db.exec(`ALTER TABLE branches ADD COLUMN db_user TEXT`);
  }
  if (!branchCols.has('db_credentials_enc')) {
    db.exec(`ALTER TABLE branches ADD COLUMN db_credentials_enc TEXT`);
  }
  db.exec(`CREATE INDEX IF NOT EXISTS idx_branches_deleted_at ON branches(deleted_at)`);
}

function seedReferenceData(db) {
  db.prepare(
    `INSERT OR IGNORE INTO branches (id, name, code, db_connection_name, db_user, is_active, leakage_threshold)
     VALUES (1, 'Main Branch', 'main', 'leaklock_branch_1.db', 'll_branch_1_ro', 1, 75.0)`
  ).run();
  db.prepare(`INSERT OR IGNORE INTO roles (name, description) VALUES (?, ?)`).run(
    'Admin',
    'System administrator managing users, privacy policies, and tamper-evident audit logs.'
  );
  db.prepare(`INSERT OR IGNORE INTO roles (name, description) VALUES (?, ?)`).run(
    'User',
    'Authorized analyst executing privacy-preserving aggregate queries within an epsilon budget.'
  );
  db.prepare(`INSERT OR IGNORE INTO roles (name, description) VALUES (?, ?)`).run(
    'Super Admin',
    'Central administrator overseeing all branches, isolated databases, and global leakage telemetry.'
  );
  db.prepare(`INSERT OR IGNORE INTO roles (name, description) VALUES (?, ?)`).run(
    'Branch Admin',
    'Branch administrator managing local datasets, analyst budgets, and branch query monitoring.'
  );
  db.prepare(`INSERT OR IGNORE INTO roles (name, description) VALUES (?, ?)`).run(
    'Branch User',
    'Authorized branch analyst executing privacy-preserving queries within branch policies.'
  );

  const empCount = db.prepare(`SELECT COUNT(*) AS cnt FROM protected_employees`).get();
  if (empCount.cnt === 0) {
    const departments = ['Department A', 'Department B', 'Department C', 'Department D'];
    const ageBrackets = ['25-34', '35-44', '45-54', '55+'];
    const multipliers = {
      Associate: 0.85,
      Senior: 1.12,
      Manager: 1.38,
      Director: 1.95,
    };

    const insert = db.prepare(
      `INSERT INTO protected_employees
       (department, gender, role_level, age_bracket, tenure_years, salary, bonus, performance_score)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    );

    db.exec('BEGIN');
    try {
      for (let dIdx = 0; dIdx < departments.length; dIdx++) {
        const department = departments[dIdx];
        const baseSalary = 82000 + dIdx * 9500;
        for (let i = 0; i < 30; i++) {
          let gender = i % 2 === 0 ? 'Female' : 'Male';
          let roleLevel = i < 12 ? 'Associate' : i < 24 ? 'Senior' : i < 29 ? 'Manager' : 'Director';
          if (department === 'Department A' && i === 29) {
            gender = 'Female';
            roleLevel = 'Director';
          }
          const ageBracket = ageBrackets[(i + dIdx) % ageBrackets.length];
          const tenure = 1 + ((i * 3 + dIdx) % 14);
          const mult = multipliers[roleLevel];
          const salary = Math.round(baseSalary * mult + ((i * 1373) % 9000));
          const bonus = Math.round(salary * (0.06 + ((i + dIdx) % 5) * 0.02));
          const performance = Math.round((3.2 + ((i * 7 + dIdx * 3) % 18) / 10) * 100) / 100;
          insert.run(department, gender, roleLevel, ageBracket, tenure, salary, bonus, performance);
        }
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }
}

function openDatabase(dbPath) {
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  initSchema(db);
  seedReferenceData(db);
  return db;
}

export function getDb() {
  if (!activeDb) {
    activeDbPath = resolveDefaultDbPath();
    activeDb = openDatabase(activeDbPath);
  }
  return activeDb;
}

export function getActiveDbStatus() {
  const db = getDb();
  const started = performance.now();
  db.prepare('SELECT 1').get();
  const latencyMs = Math.max(1, Math.round(performance.now() - started));
  const bCount = db.prepare(`SELECT COUNT(*) AS cnt FROM branches WHERE deleted_at IS NULL`).get().cnt;
  const uCount = db.prepare(`SELECT COUNT(*) AS cnt FROM users`).get().cnt;
  const qCount = db.prepare(`SELECT COUNT(*) AS cnt FROM queries WHERE deleted_at IS NULL`).get().cnt;
  const sizeBytes = activeDbPath !== ':memory:' && fs.existsSync(activeDbPath) ? fs.statSync(activeDbPath).size : 0;

  return {
    engine: 'Node SQLite WAL',
    fileName: path.basename(activeDbPath),
    connected: true,
    latencyMs,
    sizeBytes,
    branchCount: bCount,
    userCount: uCount,
    queryCount: qCount,
  };
}

export function switchSqliteDbFile(rawName, currentUserId) {
  const cleaned = path.basename((rawName || '').trim());
  if (!/^[a-zA-Z0-9_-]{2,48}(\.(db|duckdb))?$/.test(cleaned)) {
    throw new Error('Database filename must be 2-48 alphanumeric/dash/underscore characters (optional .db/.duckdb).');
  }

  const prev = getDb();
  let baseDir = activeDbPath === ':memory:' ? path.resolve(process.cwd(), 'data') : path.dirname(activeDbPath);
  if (!baseDir || baseDir === '.') {
    baseDir = path.resolve(process.cwd(), 'data');
  }
  fs.mkdirSync(baseDir, { recursive: true });
  const nextPath = path.resolve(baseDir, cleaned);
  if (!nextPath.startsWith(path.resolve(baseDir) + path.sep)) {
    throw new Error('Invalid database target path.');
  }

  let carryUser;
  let carryBranch;
  let carryBudget;
  let carrySessions = [];

  if (currentUserId) {
    carryUser = prev
      .prepare(
        `SELECT id, username, full_name, email, password_hash, role_id, branch_id, auth_provider, is_active, email_verified, avatar_url
         FROM users WHERE id = ?`
      )
      .get(currentUserId);

    if (carryUser) {
      carryBranch = prev
        .prepare(
          `SELECT id, name, code, server_admin_passcode_hash, server_admin_passcode_fp
           FROM branches WHERE id = ?`
        )
        .get(carryUser.branch_id);

      carryBudget = prev
        .prepare(`SELECT total_epsilon, used_epsilon, max_query_epsilon FROM privacy_budgets WHERE user_id = ?`)
        .get(currentUserId);

      carrySessions = prev
        .prepare(
          `SELECT user_id, token_hash, remember_me, ip_address, user_agent, expires_at
           FROM user_sessions WHERE user_id = ? AND revoked_at IS NULL`
        )
        .all(currentUserId);
    }
  }

  if (activeDb) {
    activeDb.close();
  }
  activeDbPath = nextPath;
  process.env.LEAKLOCK_DB_PATH = nextPath;
  activeDb = openDatabase(nextPath);

  const userCount = activeDb.prepare(`SELECT COUNT(*) AS cnt FROM users`).get().cnt;
  if (userCount === 0 && carryUser && carryBranch) {
    activeDb
      .prepare(
        `INSERT OR IGNORE INTO branches (id, name, code, server_admin_passcode_hash, server_admin_passcode_fp, db_connection_name)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(
        carryBranch.id,
        carryBranch.name,
        carryBranch.code,
        carryBranch.server_admin_passcode_hash ?? null,
        carryBranch.server_admin_passcode_fp ?? null,
        cleaned
      );

    activeDb
      .prepare(
        `INSERT OR IGNORE INTO users
         (id, username, full_name, email, password_hash, role_id, branch_id, auth_provider, is_active, email_verified, avatar_url)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        carryUser.id,
        carryUser.username ?? null,
        carryUser.full_name,
        carryUser.email,
        carryUser.password_hash ?? null,
        carryUser.role_id,
        carryUser.branch_id,
        carryUser.auth_provider,
        carryUser.is_active,
        carryUser.email_verified,
        carryUser.avatar_url
      );

    if (carryBudget) {
      activeDb
        .prepare(
          `INSERT OR IGNORE INTO privacy_budgets (user_id, total_epsilon, used_epsilon, max_query_epsilon)
           VALUES (?, ?, ?, ?)`
        )
        .run(carryUser.id, carryBudget.total_epsilon, carryBudget.used_epsilon, carryBudget.max_query_epsilon);
    }

    for (const s of carrySessions) {
      activeDb
        .prepare(
          `INSERT OR IGNORE INTO user_sessions (user_id, token_hash, remember_me, ip_address, user_agent, expires_at)
           VALUES (?, ?, ?, ?, ?, ?)`
        )
        .run(s.user_id, s.token_hash, s.remember_me, s.ip_address ?? null, s.user_agent ?? null, s.expires_at);
    }
  }

  return getActiveDbStatus();
}

function seedBranchEmployees(branchDb) {
  branchDb.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS employees (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      department TEXT NOT NULL,
      gender TEXT NOT NULL,
      role_level TEXT NOT NULL,
      age_bracket TEXT NOT NULL,
      tenure_years INTEGER NOT NULL,
      salary REAL NOT NULL,
      bonus REAL NOT NULL,
      performance_score REAL NOT NULL
    );
  `);
  const cnt = branchDb.prepare(`SELECT COUNT(*) AS cnt FROM employees`).get().cnt;
  if (cnt === 0) {
    const masterDb = getDb();
    const rows = masterDb
      .prepare(
        `SELECT department, gender, role_level, age_bracket, tenure_years, salary, bonus, performance_score
         FROM protected_employees ORDER BY id ASC`
      )
      .all();
    const insert = branchDb.prepare(
      `INSERT INTO employees (department, gender, role_level, age_bracket, tenure_years, salary, bonus, performance_score)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    );
    branchDb.exec('BEGIN');
    try {
      for (const r of rows) {
        insert.run(r.department, r.gender, r.role_level, r.age_bracket, r.tenure_years, r.salary, r.bonus, r.performance_score);
      }
      branchDb.exec('COMMIT');
    } catch (err) {
      branchDb.exec('ROLLBACK');
      throw err;
    }
  }
}

export function getBranchDbPath(branchId) {
  if (activeDbPath === ':memory:') {
    return ':memory:';
  }
  const baseDir = path.resolve(path.dirname(activeDbPath), 'branches');
  fs.mkdirSync(baseDir, { recursive: true });
  const target = path.resolve(baseDir, `leaklock_branch_${Number(branchId)}.db`);
  if (!target.startsWith(baseDir + path.sep)) {
    throw new Error('Invalid branch database path.');
  }
  return target;
}

export function getBranchDataDb(branchId) {
  const numericId = Number(branchId);
  if (!Number.isInteger(numericId) || numericId <= 0) {
    throw new Error('Invalid branch identifier.');
  }
  if (branchDbPool.has(numericId)) {
    return branchDbPool.get(numericId);
  }
  const dbPath = getBranchDbPath(numericId);
  const bDb = new DatabaseSync(dbPath);
  seedBranchEmployees(bDb);
  branchDbPool.set(numericId, bDb);
  return bDb;
}

export function provisionBranchStorage(masterDb, branchId, _branchCode) {
  const dbName = `leaklock_branch_${Number(branchId)}.db`;
  const dbUser = `ll_branch_${Number(branchId)}_ro`;
  const encryptedCreds = encryptBranchCredential(
    JSON.stringify({ dbUser, dbPass: crypto.randomBytes(24).toString('hex'), database: dbName })
  );
  masterDb
    .prepare(
      `UPDATE branches SET db_connection_name = ?, db_user = ?, db_credentials_enc = ?, updated_at = datetime('now')
       WHERE id = ?`
    )
    .run(dbName, dbUser, encryptedCreds, branchId);
  getBranchDataDb(branchId);
  return { dbName, dbUser };
}

export function closeBranchDataDb(branchId) {
  const numericId = Number(branchId);
  const conn = branchDbPool.get(numericId);
  if (conn) {
    try {
      conn.close();
    } catch {
      // ignore close errors
    }
    branchDbPool.delete(numericId);
  }
}

export function backupAndDeleteBranchStorage(masterDb, branch, actorUserId) {
  const numericId = Number(branch.id);
  const dbPath = getBranchDbPath(numericId);
  const bDb = getBranchDataDb(numericId);

  const tables = bDb
    .prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC`)
    .all()
    .map((t) => t.name);

  let totalRows = 0;
  const exportedTables = {};
  for (const tbl of tables) {
    const safeIdent = String(tbl).replace(/"/g, '');
    const rows = bDb.prepare(`SELECT * FROM "${safeIdent}"`).all();
    exportedTables[safeIdent] = rows;
    totalRows += rows.length;
  }

  const backupPayload = {
    branchId: numericId,
    branchName: branch.name,
    branchCode: branch.code,
    exportedAt: new Date().toISOString(),
    tableCount: tables.length,
    rowCount: totalRows,
    tables: exportedTables,
  };
  const serialized = JSON.stringify(backupPayload, null, 2);
  const expectedChecksum = crypto.createHash('sha256').update(serialized, 'utf8').digest('hex');

  const backupsBase =
    activeDbPath === ':memory:'
      ? path.resolve(process.cwd(), 'data', 'backups')
      : path.resolve(path.dirname(activeDbPath), 'backups');
  fs.mkdirSync(backupsBase, { recursive: true });
  const fileName = `leaklock_branch_${numericId}_${Date.now()}.backup.json`;
  const resolvedBackupPath = path.resolve(backupsBase, fileName);
  if (!resolvedBackupPath.startsWith(backupsBase + path.sep)) {
    throw new Error('Invalid backup path.');
  }

  fs.writeFileSync(resolvedBackupPath, serialized, 'utf8');
  const readBack = fs.readFileSync(resolvedBackupPath, 'utf8');
  const actualChecksum = crypto.createHash('sha256').update(readBack, 'utf8').digest('hex');
  if (actualChecksum !== expectedChecksum) {
    throw new Error('Branch backup checksum verification failed; aborting database deletion.');
  }

  masterDb
    .prepare(
      `INSERT INTO branch_backups
       (branch_id, branch_name, branch_code, backup_path, checksum_sha256, table_count, row_count, verified, created_by)
       VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)`
    )
    .run(numericId, branch.name, branch.code, fileName, actualChecksum, tables.length, totalRows, actorUserId ?? null);

  closeBranchDataDb(numericId);

  if (dbPath !== ':memory:') {
    for (const suffix of ['', '-wal', '-shm']) {
      const targetFile = `${dbPath}${suffix}`;
      if (fs.existsSync(targetFile)) {
        fs.unlinkSync(targetFile);
      }
    }
  }

  return {
    backupFile: fileName,
    checksumSha256: actualChecksum,
    tableCount: tables.length,
    rowCount: totalRows,
    verified: true,
  };
}

