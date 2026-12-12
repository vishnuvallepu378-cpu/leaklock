import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';

let activeDb: DatabaseSync | null = null;
let initialized = false;

export function getDb(overridePath?: string): DatabaseSync {
  if (overridePath) {
    if (activeDb) {
      try {
        activeDb.close();
      } catch {
        // Ignore close errors during test override
      }
    }
    const dir = overridePath === ':memory:' ? null : path.dirname(overridePath);
    if (dir && !fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    activeDb = new DatabaseSync(overridePath);
    initialized = false;
    initSchema(activeDb);
    seedReferenceData(activeDb);
    initialized = true;
    return activeDb;
  }

  if (!activeDb) {
    const dbPath = process.env.LEAKLOCK_DB_PATH || path.resolve(process.cwd(), 'data', 'leaklock.db');
    const dir = path.dirname(dbPath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    activeDb = new DatabaseSync(dbPath);
  }

  if (!initialized) {
    initSchema(activeDb);
    seedReferenceData(activeDb);
    initialized = true;
  }

  return activeDb;
}

export function resetDbForTests(testDb: DatabaseSync): void {
  activeDb = testDb;
  initialized = false;
  initSchema(activeDb);
  seedReferenceData(activeDb);
  initialized = true;
}

function initSchema(db: DatabaseSync): void {
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS roles (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL UNIQUE,
      description TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      full_name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT,
      role_id INTEGER NOT NULL,
      auth_provider TEXT NOT NULL DEFAULT 'local',
      google_sub TEXT UNIQUE,
      is_active INTEGER NOT NULL DEFAULT 1,
      email_verified INTEGER NOT NULL DEFAULT 0,
      verification_token TEXT,
      avatar_url TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE RESTRICT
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

    CREATE TABLE IF NOT EXISTS password_resets (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      token_hash TEXT NOT NULL UNIQUE,
      expires_at TEXT NOT NULL,
      used_at TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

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
  `);

  const queryCols = db.prepare(`PRAGMA table_info(queries)`).all() as Array<{ name: string }>;
  const colNames = new Set(queryCols.map((c) => c.name));
  if (!colNames.has('deleted_at')) {
    db.exec(`ALTER TABLE queries ADD COLUMN deleted_at TEXT`);
  }
  if (!colNames.has('deleted_by')) {
    db.exec(`ALTER TABLE queries ADD COLUMN deleted_by INTEGER REFERENCES users(id) ON DELETE SET NULL`);
  }
  db.exec(`CREATE INDEX IF NOT EXISTS idx_queries_deleted_at ON queries(deleted_at)`);
}

function seedReferenceData(db: DatabaseSync): void {
  const upsertRole = db.prepare(`INSERT OR IGNORE INTO roles (name, description) VALUES (?, ?)`);
  upsertRole.run('Admin', 'System administrator managing users, privacy policies, and tamper-evident audit logs.');
  upsertRole.run('User', 'Authorized analyst executing privacy-preserving aggregate queries within an epsilon budget.');

  db.prepare(`UPDATE users SET avatar_url = '' WHERE avatar_url = ?`).run(
    '/src/assets/images/analyst_avatar_1797061080018.jpg'
  );

  const empCount = db.prepare(`SELECT COUNT(*) as cnt FROM protected_employees`).get() as { cnt: number };
  if (empCount.cnt === 0) {
    const insertEmp = db.prepare(`
      INSERT INTO protected_employees
      (department, gender, role_level, age_bracket, tenure_years, salary, bonus, performance_score)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const departments = ['Department A', 'Department B', 'Department C', 'Department D'];
    const ageBrackets = ['25-34', '35-44', '45-54', '55+'];

    db.exec('BEGIN');
    try {
      for (let dIdx = 0; dIdx < departments.length; dIdx++) {
        const dept = departments[dIdx];
        const baseSalary = 82000 + dIdx * 9500;
        for (let i = 0; i < 30; i++) {
          let gender = i % 2 === 0 ? 'Female' : 'Male';
          let roleLevel = i < 12 ? 'Associate' : i < 24 ? 'Senior' : i < 29 ? 'Manager' : 'Director';
          if (dept === 'Department A' && i === 29) {
            gender = 'Female';
            roleLevel = 'Director';
          }
          const ageBracket = ageBrackets[(i + dIdx) % ageBrackets.length];
          const tenureYears = 1 + ((i * 3 + dIdx) % 14);
          const roleMultiplier =
            roleLevel === 'Associate' ? 0.85 : roleLevel === 'Senior' ? 1.12 : roleLevel === 'Manager' ? 1.38 : 1.95;
          const salary = Math.round(baseSalary * roleMultiplier + ((i * 1373) % 9000));
          const bonus = Math.round(salary * (0.06 + ((i + dIdx) % 5) * 0.02));
          const perf = Number((3.2 + (((i * 7 + dIdx * 3) % 18) / 10)).toFixed(2));
          insertEmp.run(dept, gender, roleLevel, ageBracket, tenureYears, salary, bonus, perf);
        }
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }
}
