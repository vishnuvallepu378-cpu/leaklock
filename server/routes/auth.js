import { Router } from 'express';
import { getActiveDbStatus, getDb, provisionBranchStorage } from '../db.js';
import { isAdminRole, requireAuth } from '../middleware/auth.js';
import { appendAuditLog } from '../services/auditLogger.js';
import { generateRandomToken, hashPassword, sha256Hex, verifyPassword } from '../services/crypto.js';
import { branchPasscodeFingerprint, verifyServerAdminPasscode } from '../services/passcode.js';

const router = Router();

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const USERNAME_RE = /^[a-zA-Z0-9_.-]{3,32}$/;
const BRANCH_CODE_RE = /^[a-z0-9][a-z0-9_-]{1,30}$/;
const GOOGLE_CLIENT_ID_RE = /^\d+-[a-zA-Z0-9_-]+\.apps\.googleusercontent\.com$/;
const SAFE_IMAGE_RE = /^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$/;

function googleConfig() {
  const raw = (process.env.GOOGLE_CLIENT_ID || '').trim().replace(/^["']|["']$/g, '');
  if (!raw) return { clientId: null, invalid: false };
  if (!GOOGLE_CLIENT_ID_RE.test(raw)) return { clientId: null, invalid: true };
  return { clientId: raw, invalid: false };
}

function formatUser(db, userId) {
  const row = db
    .prepare(
      `SELECT u.id, u.username, u.full_name, u.email, r.name AS role_name,
              u.branch_id, b.name AS branch_name, b.code AS branch_code,
              u.auth_provider, u.is_active, u.email_verified, u.avatar_url, u.created_at
       FROM users u
       INNER JOIN roles r ON r.id = u.role_id
       INNER JOIN branches b ON b.id = u.branch_id
       WHERE u.id = ?`
    )
    .get(userId);

  if (!row) return null;
  return {
    id: row.id,
    username: row.username || row.email.split('@')[0],
    fullName: row.full_name,
    email: row.email,
    role: row.role_name,
    branchId: row.branch_id,
    branchName: row.branch_name,
    branchCode: row.branch_code,
    authProvider: row.auth_provider,
    isActive: Boolean(row.is_active),
    emailVerified: Boolean(row.email_verified),
    avatarUrl: row.avatar_url || '',
    createdAt: row.created_at,
  };
}

function createSession(db, userId, rememberMe, req) {
  const rawToken = generateRandomToken(32);
  const tokenHash = sha256Hex(rawToken);
  const rawRefresh = generateRandomToken(40);
  const refreshHash = sha256Hex(rawRefresh);
  const ttlMs = rememberMe ? 30 * 24 * 60 * 60 * 1000 : 12 * 60 * 60 * 1000;
  const expiresAt = new Date(Date.now() + ttlMs).toISOString();
  const ip = req.ip || 'unknown';
  const ua = String(req.headers['user-agent'] || '').slice(0, 200);

  db.prepare(
    `INSERT INTO user_sessions (user_id, token_hash, refresh_token_hash, remember_me, ip_address, user_agent, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(userId, tokenHash, refreshHash, rememberMe ? 1 : 0, ip, ua, expiresAt);

  return { token: rawToken, refreshToken: rawRefresh, expiresAt };
}

router.get('/config', (_req, res) => {
  const db = getDb();
  const adminCount = db
    .prepare(
      `SELECT COUNT(*) AS cnt FROM users u
       INNER JOIN roles r ON r.id = u.role_id
       WHERE r.name IN ('Admin', 'Super Admin', 'Branch Admin')`
    )
    .get().cnt;

  const globalPass = db
    .prepare(`SELECT setting_value FROM system_settings WHERE setting_key = 'admin_setup_passcode_hash'`)
    .get();

  const envConfigured = Boolean(globalPass?.setting_value || (process.env.LEAKLOCK_ADMIN_PASSCODE || '').trim());

  const branches = db
    .prepare(
      `SELECT b.id, b.name, b.code, COALESCE(b.is_active, 1) AS is_active, b.server_admin_passcode_hash,
              (SELECT COUNT(*) FROM users u INNER JOIN roles r ON r.id = u.role_id
               WHERE u.branch_id = b.id AND r.name IN ('Admin', 'Super Admin', 'Branch Admin')) AS admin_count
       FROM branches b
       WHERE b.deleted_at IS NULL AND COALESCE(b.is_active, 1) = 1
       ORDER BY b.id ASC`
    )
    .all();

  const { clientId, invalid } = googleConfig();
  const dbStatus = getActiveDbStatus();

  res.json({
    googleClientId: clientId,
    googleClientIdInvalid: invalid,
    hasAdminAccount: adminCount > 0,
    adminPasscodeConfigured: envConfigured || branches.some((b) => Boolean(b.server_admin_passcode_hash)),
    branches: branches.map((b) => ({
      id: b.id,
      name: b.name,
      code: b.code,
      isActive: Boolean(b.is_active),
      hasAdmin: b.admin_count > 0,
      passcodeConfigured: Boolean(b.server_admin_passcode_hash) || envConfigured,
    })),
    database: {
      engine: dbStatus.engine,
      fileName: dbStatus.fileName,
      connected: true,
      branchCount: dbStatus.branchCount,
    },
  });
});

router.post('/register', (req, res) => {
  const body = req.body ?? {};
  const rawUsername = typeof body.username === 'string' ? body.username.trim().toLowerCase() : '';
  const fullName = typeof body.fullName === 'string' ? body.fullName.trim() : '';
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  const password = body.password;
  const acceptTerms = body.acceptTerms !== undefined ? Boolean(body.acceptTerms) : true;
  const branchId = Number(body.branchId || 1);

  if (fullName.length < 2 || fullName.length > 100) {
    res.status(400).json({ error: 'Full name must be between 2 and 100 characters.' });
    return;
  }
  if (!EMAIL_RE.test(email)) {
    res.status(400).json({ error: 'Enter a valid email address.' });
    return;
  }
  if (rawUsername && !USERNAME_RE.test(rawUsername)) {
    res.status(400).json({ error: 'Username must be 3-32 characters (letters, numbers, _, ., -).' });
    return;
  }
  if (
    typeof password !== 'string' ||
    password.length < 8 ||
    !/[A-Z]/.test(password) ||
    !/[a-z]/.test(password) ||
    !/[0-9]/.test(password)
  ) {
    res.status(400).json({
      error: 'Password must be at least 8 characters with uppercase, lowercase, and numeric characters.',
    });
    return;
  }
  if (!acceptTerms) {
    res.status(400).json({ error: 'You must accept the Privacy Policy and Terms of Use.' });
    return;
  }

  const username = rawUsername || email.split('@')[0].replace(/[^a-z0-9_.-]+/g, '_').slice(0, 24) || 'analyst';
  const db = getDb();

  const branch = db
    .prepare(
      `SELECT id, code, COALESCE(is_active, 1) AS is_active, COALESCE(status, 'Active') AS status
       FROM branches WHERE id = ? AND deleted_at IS NULL`
    )
    .get(branchId);
  if (!branch) {
    res.status(400).json({ error: 'Selected branch was not found.' });
    return;
  }
  if (!branch.is_active || branch.status !== 'Active') {
    res.status(403).json({ error: `Selected branch is currently ${branch.status || 'blocked'} by an administrator.` });
    return;
  }
  if (db.prepare(`SELECT id FROM users WHERE LOWER(email) = ?`).get(email)) {
    res.status(409).json({ error: 'An account with this email already exists.' });
    return;
  }
  if (db.prepare(`SELECT id FROM users WHERE LOWER(username) = ?`).get(username)) {
    res.status(409).json({ error: 'An account with this username already exists.' });
    return;
  }

  const role = db.prepare(`SELECT id FROM roles WHERE name = 'User'`).get();
  const verificationToken = generateRandomToken(16);

  const info = db
    .prepare(
      `INSERT INTO users
       (username, full_name, email, password_hash, role_id, branch_id, auth_provider, is_active, email_verified, verification_token)
       VALUES (?, ?, ?, ?, ?, ?, 'local', 1, 0, ?)`
    )
    .run(username, fullName, email, hashPassword(password), role.id, branch.id, verificationToken);

  const userId = Number(info.lastInsertRowid);
  db.prepare(
    `INSERT INTO privacy_budgets (user_id, total_epsilon, used_epsilon, max_query_epsilon)
     VALUES (?, 5.0, 0.0, 1.0)`
  ).run(userId);

  appendAuditLog(db, {
    userId,
    action: 'USER_REGISTERED',
    details: { outcome: 'Created', email, branchCode: branch.code, ip: req.ip || 'unknown' },
  });

  const session = createSession(db, userId, false, req);
  res.status(201).json({
    message: 'Account registered. Please verify your email using the verification code.',
    token: session.token,
    expiresAt: session.expiresAt,
    verificationToken,
    user: formatUser(db, userId),
  });
});

router.post('/verify-email', (req, res) => {
  const { email, token } = req.body ?? {};
  if (typeof email !== 'string' || typeof token !== 'string' || !token.trim()) {
    res.status(400).json({ error: 'Email and verification token are required.' });
    return;
  }

  const db = getDb();
  const user = db
    .prepare(`SELECT id, verification_token, email_verified FROM users WHERE LOWER(email) = ?`)
    .get(email.trim().toLowerCase());

  if (!user) {
    res.status(404).json({ error: 'Account not found.' });
    return;
  }
  if (user.email_verified) {
    res.json({ message: 'Email address is already verified.', emailVerified: true });
    return;
  }
  if (!user.verification_token || user.verification_token !== token.trim()) {
    res.status(400).json({ error: 'Invalid email verification token.' });
    return;
  }

  db.prepare(
    `UPDATE users SET email_verified = 1, verification_token = NULL, updated_at = datetime('now') WHERE id = ?`
  ).run(user.id);

  appendAuditLog(db, {
    userId: user.id,
    action: 'EMAIL_VERIFIED',
    details: { outcome: 'Verified', ip: req.ip || 'unknown' },
  });

  res.json({ message: 'Email address verified successfully.', emailVerified: true });
});

router.post('/login', (req, res) => {
  const body = req.body ?? {};
  const identifier = String(body.identifier || body.email || '').trim().toLowerCase();
  const password = body.password;
  const rememberMe = Boolean(body.rememberMe);
  const branchId = body.branchId;
  const branchCode = body.branchCode;

  if (!identifier || typeof password !== 'string') {
    res.status(400).json({ error: 'Email or username and password are required.' });
    return;
  }

  const db = getDb();
  const user = db
    .prepare(
      `SELECT id, password_hash, is_active, COALESCE(account_status, 'Active') AS account_status,
              suspended_until, deleted_at, auth_provider, branch_id
       FROM users
       WHERE LOWER(email) = ? OR LOWER(username) = ?`
    )
    .get(identifier, identifier);

  if (user && (user.deleted_at || user.account_status === 'Deleted')) {
    res.status(403).json({ error: 'This account has been permanently removed by an administrator.' });
    return;
  }
  if (user && !user.password_hash && user.auth_provider === 'google') {
    res.status(401).json({ error: 'This account uses Google Sign-In.' });
    return;
  }
  if (!user || !verifyPassword(password, user.password_hash)) {
    res.status(401).json({
      error: 'Invalid credentials. Check your Email/Username and Account Passcode (or use Forgot password?).',
    });
    return;
  }
  if (branchId !== undefined && branchId !== null && branchId !== '' && Number(branchId) !== user.branch_id) {
    res.status(401).json({ error: 'Credentials do not match the selected branch.' });
    return;
  }
  if (typeof branchCode === 'string' && branchCode.trim()) {
    const br = db
      .prepare(`SELECT id FROM branches WHERE code = ? AND deleted_at IS NULL`)
      .get(branchCode.trim().toLowerCase());
    if (!br || br.id !== user.branch_id) {
      res.status(401).json({ error: 'Credentials do not match the selected branch.' });
      return;
    }
  }
  if (user.account_status === 'Suspended') {
    const untilMs = user.suspended_until ? Date.parse(user.suspended_until) : NaN;
    if (Number.isFinite(untilMs) && untilMs <= Date.now()) {
      db.prepare(
        `UPDATE users SET is_active = 1, account_status = 'Active', blocked_by_super_admin = 0, suspended_until = NULL, status_reason = NULL, updated_at = datetime('now') WHERE id = ?`
      ).run(user.id);
    } else {
      res.status(403).json({ error: 'Your account is temporarily suspended. Contact the Super Administrator.' });
      return;
    }
  } else if (user.account_status === 'Blocked' || !user.is_active) {
    res.status(403).json({ error: 'Your account has been blocked or deactivated. Contact an administrator.' });
    return;
  }
  const branchState = db
    .prepare(
      `SELECT deleted_at, COALESCE(is_active, 1) AS is_active,
              COALESCE(status, 'Active') AS status, suspended_until
       FROM branches WHERE id = ?`
    )
    .get(user.branch_id);
  if (!branchState || branchState.deleted_at) {
    res.status(403).json({ error: 'Your branch is archived or deleted. Contact the Super Administrator.' });
    return;
  }
  if (branchState.status === 'Suspended') {
    const untilMs = branchState.suspended_until ? Date.parse(branchState.suspended_until) : NaN;
    if (Number.isFinite(untilMs) && untilMs <= Date.now()) {
      db.prepare(
        `UPDATE branches SET is_active = 1, status = 'Active', db_access_enabled = 1, suspended_until = NULL, status_reason = NULL, updated_at = datetime('now') WHERE id = ?`
      ).run(user.branch_id);
    } else {
      res.status(403).json({ error: 'Your branch is temporarily suspended. Contact the Super Administrator.' });
      return;
    }
  } else if (branchState.status === 'Blocked' || !branchState.is_active) {
    res.status(403).json({ error: 'Your branch has been blocked by the Super Administrator.' });
    return;
  }

  const session = createSession(db, user.id, rememberMe, req);
  appendAuditLog(db, {
    userId: user.id,
    action: 'USER_LOGIN',
    details: { outcome: 'Success', provider: 'local', branchId: user.branch_id, ip: req.ip || 'unknown' },
  });

  res.json({
    token: session.token,
    refreshToken: session.refreshToken,
    expiresAt: session.expiresAt,
    user: formatUser(db, user.id),
  });
});

function handleAdminSignup(req, res) {
  const body = req.body ?? {};
  const fullName = typeof body.fullName === 'string' ? body.fullName.trim() : '';
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  const rawUsername = typeof body.username === 'string' ? body.username.trim().toLowerCase() : '';
  const username = rawUsername || (email ? email.split('@')[0].replace(/[^a-z0-9_.-]+/g, '_').slice(0, 24) : '');
  const password = body.password;
  const createBranch = Boolean(body.createBranch);

  if (fullName.length < 2 || !EMAIL_RE.test(email) || typeof password !== 'string' || password.length < 8) {
    res.status(400).json({ error: 'Valid full name, email, and >=8 character password are required.' });
    return;
  }
  if (!USERNAME_RE.test(username)) {
    res.status(400).json({ error: 'Username must be 3-32 valid characters.' });
    return;
  }

  const db = getDb();
  const dupUsername = db.prepare(`SELECT id, email FROM users WHERE LOWER(username) = ?`).get(username);
  if (dupUsername && dupUsername.email.toLowerCase() !== email) {
    res.status(409).json({ error: 'An account with this username already exists.' });
    return;
  }

  let branchId;
  if (createBranch) {
    const branchName = String(body.branchName || '').trim();
    const rawCode = String(body.branchCode || branchName)
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '-')
      .replace(/^[-_]+|[-_]+$/g, '')
      .slice(0, 30);
    const branchPasscode = String(body.branchAdminPasscode || body.passcode || '').trim();

    if (branchName.length < 2 || !BRANCH_CODE_RE.test(rawCode) || branchPasscode.length < 8) {
      res.status(400).json({
        error: 'Branch name, valid code, and unique >=8 char Server Admin Passcode are required.',
      });
      return;
    }
    if (db.prepare(`SELECT id FROM branches WHERE code = ?`).get(rawCode)) {
      res.status(409).json({ error: `Branch code "${rawCode}" already exists.` });
      return;
    }
    const fp = branchPasscodeFingerprint(db, branchPasscode);
    if (db.prepare(`SELECT id FROM branches WHERE server_admin_passcode_fp = ?`).get(fp)) {
      res.status(409).json({ error: 'That Server Admin Passcode is already assigned to another branch.' });
      return;
    }

    const insertedBranch = db
      .prepare(
        `INSERT INTO branches (name, code, server_admin_passcode_hash, server_admin_passcode_fp, is_active, leakage_threshold)
         VALUES (?, ?, ?, ?, 1, 75.0)`
      )
      .run(branchName, rawCode, hashPassword(branchPasscode), fp);
    branchId = Number(insertedBranch.lastInsertRowid);
    provisionBranchStorage(db, branchId, rawCode);
  } else {
    branchId = Number(body.branchId || 1);
    const branch = db
      .prepare(
        `SELECT id, COALESCE(is_active, 1) AS is_active, COALESCE(status, 'Active') AS status
         FROM branches WHERE id = ? AND deleted_at IS NULL`
      )
      .get(branchId);
    if (!branch) {
      res.status(400).json({ error: 'Selected branch was not found.' });
      return;
    }
    if (!branch.is_active || branch.status !== 'Active') {
      res.status(403).json({ error: `Selected branch is currently ${branch.status || 'blocked'} by an administrator.` });
      return;
    }
    const existingAdminCount = db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM users u
         INNER JOIN roles r ON r.id = u.role_id
         WHERE r.name IN ('Admin', 'Super Admin', 'Branch Admin') AND u.branch_id = ?`
      )
      .get(branchId).cnt;

    const passCheck = verifyServerAdminPasscode(db, body.passcode || '', branchId);
    if (passCheck.configured) {
      if (!passCheck.valid) {
        res.status(401).json({ error: passCheck.error || 'Invalid Server Admin Passcode.' });
        return;
      }
    } else if (existingAdminCount > 0) {
      res.status(409).json({ error: 'Administrator already claimed for this branch.' });
      return;
    }
  }

  const adminRole = db.prepare(`SELECT id FROM roles WHERE name = 'Admin'`).get();
  const existingUser = db
    .prepare(
      `SELECT u.id, u.is_active, COALESCE(u.account_status, 'Active') AS account_status,
              COALESCE(u.blocked_by_super_admin, 0) AS blocked_by_super_admin, u.deleted_at,
              u.branch_id, COALESCE(b.is_active, 1) AS branch_active,
              COALESCE(b.status, 'Active') AS branch_status, b.deleted_at AS branch_deleted_at
       FROM users u
       INNER JOIN branches b ON b.id = u.branch_id
       WHERE LOWER(u.email) = ? OR LOWER(u.username) = ?`
    )
    .get(email, username);

  if (existingUser) {
    if (
      existingUser.deleted_at ||
      existingUser.account_status !== 'Active' ||
      !existingUser.is_active ||
      existingUser.blocked_by_super_admin
    ) {
      res.status(403).json({
        error: 'This account is blocked, suspended, or removed by an administrator and cannot be reactivated.',
      });
      return;
    }
    if (existingUser.branch_deleted_at || !existingUser.branch_active || existingUser.branch_status !== 'Active') {
      res.status(403).json({
        error: 'The branch associated with this account is blocked, suspended, or deleted.',
      });
      return;
    }
  }

  let adminId;
  const pwHash = hashPassword(password);
  if (existingUser) {
    db.prepare(
      `UPDATE users
       SET full_name = ?, password_hash = ?, role_id = ?, branch_id = ?, email_verified = 1, is_active = 1, updated_at = datetime('now')
       WHERE id = ?`
    ).run(fullName, pwHash, adminRole.id, branchId, existingUser.id);
    adminId = existingUser.id;
  } else {
    const info = db
      .prepare(
        `INSERT INTO users
         (username, full_name, email, password_hash, role_id, branch_id, auth_provider, is_active, email_verified)
         VALUES (?, ?, ?, ?, ?, ?, 'local', 1, 1)`
      )
      .run(username, fullName, email, pwHash, adminRole.id, branchId);
    adminId = Number(info.lastInsertRowid);
    db.prepare(
      `INSERT OR IGNORE INTO privacy_budgets (user_id, total_epsilon, used_epsilon, max_query_epsilon)
       VALUES (?, 5.0, 0.0, 1.0)`
    ).run(adminId);
  }

  appendAuditLog(db, {
    userId: adminId,
    action: 'ADMIN_BOOTSTRAP_CLAIMED',
    details: { outcome: 'Success', email, branchId, ip: req.ip || 'unknown' },
  });

  const session = createSession(db, adminId, false, req);
  res.status(201).json({
    token: session.token,
    expiresAt: session.expiresAt,
    user: formatUser(db, adminId),
  });
}

router.post('/admin-signup', handleAdminSignup);
router.post('/claim-admin', handleAdminSignup);
router.post('/bootstrap', handleAdminSignup);

router.post('/google', async (req, res) => {
  const { clientId, invalid } = googleConfig();
  if (!clientId) {
    res.status(503).json({
      error: invalid
        ? 'Configured GOOGLE_CLIENT_ID is invalid.'
        : 'Google OAuth 2.0 is not configured on this server (missing GOOGLE_CLIENT_ID).',
    });
    return;
  }

  const idToken = req.body?.idToken;
  if (typeof idToken !== 'string' || !idToken.trim()) {
    res.status(400).json({ error: 'Missing Google ID token.' });
    return;
  }

  let payload;
  try {
    const response = await fetch(
      `https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(idToken.trim())}`
    );
    if (!response.ok) {
      res.status(401).json({ error: 'Google ID token verification failed.' });
      return;
    }
    payload = await response.json();
    if (
      payload.aud !== clientId ||
      !payload.sub ||
      !payload.email ||
      String(payload.email_verified).toLowerCase() !== 'true'
    ) {
      res.status(401).json({ error: 'Google token audience or email verification failed.' });
      return;
    }
  } catch {
    res.status(502).json({ error: 'Unable to verify Google token with identity provider.' });
    return;
  }

  const db = getDb();
  const email = payload.email.toLowerCase();
  const existing = db
    .prepare(
      `SELECT id, is_active, COALESCE(account_status, 'Active') AS account_status, deleted_at, branch_id
       FROM users WHERE google_sub = ? OR LOWER(email) = ?`
    )
    .get(payload.sub, email);

  let userId;
  if (existing) {
    if (existing.deleted_at || existing.account_status === 'Deleted') {
      res.status(403).json({ error: 'This account has been permanently removed by an administrator.' });
      return;
    }
    if (existing.account_status === 'Blocked' || existing.account_status === 'Suspended' || !existing.is_active) {
      res.status(403).json({ error: `Account is currently ${existing.account_status || 'deactivated'} by administrator.` });
      return;
    }
    const branchState = db
      .prepare(`SELECT deleted_at, COALESCE(is_active, 1) AS is_active, COALESCE(status, 'Active') AS status FROM branches WHERE id = ?`)
      .get(existing.branch_id);
    if (!branchState || branchState.deleted_at || !branchState.is_active || branchState.status !== 'Active') {
      res.status(403).json({ error: 'Your branch is currently blocked, suspended, or archived.' });
      return;
    }
    db.prepare(`UPDATE users SET google_sub = ?, email_verified = 1, updated_at = datetime('now') WHERE id = ?`).run(
      payload.sub,
      existing.id
    );
    userId = existing.id;
  } else {
    const role = db.prepare(`SELECT id FROM roles WHERE name = 'User'`).get();
    const username = email.split('@')[0].replace(/[^a-z0-9_.-]+/g, '_').slice(0, 24) || 'analyst';
    const info = db
      .prepare(
        `INSERT INTO users
         (username, full_name, email, password_hash, role_id, branch_id, auth_provider, google_sub, is_active, email_verified)
         VALUES (?, ?, ?, NULL, ?, 1, 'google', ?, 1, 1)`
      )
      .run(username, payload.name || email.split('@')[0], email, role.id, payload.sub);
    userId = Number(info.lastInsertRowid);
    db.prepare(
      `INSERT INTO privacy_budgets (user_id, total_epsilon, used_epsilon, max_query_epsilon)
       VALUES (?, 5.0, 0.0, 1.0)`
    ).run(userId);
  }

  appendAuditLog(db, {
    userId,
    action: 'GOOGLE_OAUTH_LOGIN',
    details: { outcome: 'Success', email, ip: req.ip || 'unknown' },
  });

  const session = createSession(db, userId, false, req);
  res.json({
    token: session.token,
    refreshToken: session.refreshToken,
    expiresAt: session.expiresAt,
    user: formatUser(db, userId),
  });
});

router.post('/refresh', (req, res) => {
  const refreshToken = String(req.body?.refreshToken || '').trim();
  if (!refreshToken) {
    res.status(400).json({ error: 'Refresh token is required.' });
    return;
  }
  const db = getDb();
  const refreshHash = sha256Hex(refreshToken);
  const row = db
    .prepare(
      `SELECT s.id AS session_id, s.remember_me, s.expires_at, s.revoked_at,
              u.id AS user_id, u.is_active, COALESCE(u.account_status, 'Active') AS account_status, u.deleted_at,
              u.branch_id, b.deleted_at AS branch_deleted_at, COALESCE(b.is_active, 1) AS branch_is_active,
              COALESCE(b.status, 'Active') AS branch_status
       FROM user_sessions s
       INNER JOIN users u ON u.id = s.user_id
       INNER JOIN branches b ON b.id = u.branch_id
       WHERE s.refresh_token_hash = ?`
    )
    .get(refreshHash);

  if (!row || row.revoked_at) {
    res.status(401).json({ error: 'Refresh token is invalid or has been revoked.' });
    return;
  }
  const expMs = Date.parse(row.expires_at);
  if (!Number.isFinite(expMs) || expMs <= Date.now()) {
    db.prepare(`UPDATE user_sessions SET revoked_at = datetime('now') WHERE id = ?`).run(row.session_id);
    res.status(401).json({ error: 'Refresh token expired. Sign in again.' });
    return;
  }
  if (row.deleted_at || row.account_status !== 'Active' || !row.is_active) {
    res.status(403).json({ error: 'Account access is blocked, suspended, or deleted.' });
    return;
  }
  if (row.branch_deleted_at || !row.branch_is_active || row.branch_status !== 'Active') {
    res.status(403).json({ error: 'Branch access is blocked, suspended, or deleted.' });
    return;
  }

  db.prepare(`UPDATE user_sessions SET revoked_at = datetime('now') WHERE id = ?`).run(row.session_id);
  const nextSession = createSession(db, row.user_id, Boolean(row.remember_me), req);
  res.json({
    token: nextSession.token,
    refreshToken: nextSession.refreshToken,
    expiresAt: nextSession.expiresAt,
    user: formatUser(db, row.user_id),
  });
});

router.post('/forgot-password', (_req, res) => {
  res.status(403).json({
    error: 'Self-service passcode resets are disabled. Only an Administrator can change or reset account passcodes.',
  });
});

router.post('/reset-password', (_req, res) => {
  res.status(403).json({
    error: 'Self-service passcode resets are disabled. Only an Administrator can change or reset account passcodes.',
  });
});

router.post('/request-passcode-reset', (req, res) => {
  const body = req.body ?? {};
  const identifier = String(body.identifier || body.email || '').trim().toLowerCase();
  if (identifier.length < 3) {
    res.status(400).json({ error: 'Enter your registered email address or username.' });
    return;
  }

  const db = getDb();
  const user = db
    .prepare(
      `SELECT u.id, u.email, u.is_active, COALESCE(u.account_status, 'Active') AS account_status, u.deleted_at,
              COALESCE(b.is_active, 1) AS branch_active, COALESCE(b.status, 'Active') AS branch_status, b.deleted_at AS branch_deleted_at
       FROM users u
       INNER JOIN branches b ON b.id = u.branch_id
       WHERE LOWER(u.email) = ? OR LOWER(u.username) = ?`
    )
    .get(identifier, identifier);

  if (
    user &&
    (user.deleted_at ||
      !user.is_active ||
      user.account_status !== 'Active' ||
      user.branch_deleted_at ||
      !user.branch_active ||
      user.branch_status !== 'Active')
  ) {
    res.status(403).json({
      error: 'Your account or branch access is currently blocked, suspended, or removed by an administrator.',
    });
    return;
  }

  if (user && user.is_active) {
    const recent = db
      .prepare(
        `SELECT id FROM passcode_reset_requests
         WHERE user_id = ? AND status = 'Pending' AND created_at >= datetime('now', '-10 minutes')`
      )
      .get(user.id);
    if (!recent) {
      const reason = typeof body.reason === 'string' ? body.reason.trim().slice(0, 200) : '';
      db.prepare(`INSERT INTO passcode_reset_requests (user_id, reason, status) VALUES (?, ?, 'Pending')`).run(
        user.id,
        reason || null
      );
      appendAuditLog(db, {
        userId: user.id,
        action: 'PASSCODE_RESET_REQUESTED',
        details: { outcome: 'PendingAdminReview', email: user.email, ip: req.ip || 'unknown' },
      });
    }
  }

  res.json({
    ok: true,
    message:
      'Passcode reset request submitted. If an active account matches, an Administrator can now update your passcode from the Admin Console.',
  });
});

router.post('/admin-recover-passcode', (req, res) => {
  const body = req.body ?? {};
  const identifier = String(body.identifier || body.email || '').trim().toLowerCase();
  const passcode = body.passcode;
  const newPassword = body.newPassword;

  if (identifier.length < 3) {
    res.status(400).json({ error: 'Enter a valid account email address or username.' });
    return;
  }
  if (
    typeof newPassword !== 'string' ||
    newPassword.length < 8 ||
    !/[A-Z]/.test(newPassword) ||
    !/[a-z]/.test(newPassword) ||
    !/[0-9]/.test(newPassword)
  ) {
    res.status(400).json({
      error: 'New passcode must be at least 8 characters with uppercase, lowercase, and numeric characters.',
    });
    return;
  }

  const db = getDb();
  const target = db
    .prepare(
      `SELECT u.id, u.email, u.is_active, COALESCE(u.account_status, 'Active') AS account_status, u.deleted_at,
              u.branch_id, r.name AS role,
              COALESCE(b.is_active, 1) AS branch_active, COALESCE(b.status, 'Active') AS branch_status, b.deleted_at AS branch_deleted_at
       FROM users u
       INNER JOIN roles r ON r.id = u.role_id
       INNER JOIN branches b ON b.id = u.branch_id
       WHERE LOWER(u.email) = ? OR LOWER(u.username) = ?`
    )
    .get(identifier, identifier);

  if (!target) {
    res.status(404).json({ error: 'No active account found for that email address or username.' });
    return;
  }
  if (
    target.deleted_at ||
    !target.is_active ||
    target.account_status !== 'Active' ||
    target.branch_deleted_at ||
    !target.branch_active ||
    target.branch_status !== 'Active'
  ) {
    res.status(403).json({
      error: 'Account or branch access is blocked, suspended, or removed by an administrator.',
    });
    return;
  }

  const check = verifyServerAdminPasscode(db, passcode, target.branch_id);
  if (!check.configured || !check.valid) {
    res.status(401).json({
      error: check.configured
        ? check.error || 'Invalid Server Admin Passcode.'
        : 'Server Admin Passcode is not configured on this server.',
    });
    return;
  }

  db.prepare(`UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?`).run(
    hashPassword(newPassword),
    target.id
  );
  db.prepare(`UPDATE user_sessions SET revoked_at = datetime('now') WHERE user_id = ? AND revoked_at IS NULL`).run(
    target.id
  );
  db.prepare(
    `UPDATE passcode_reset_requests
     SET status = 'Resolved', resolved_by = ?, resolved_at = datetime('now')
     WHERE user_id = ? AND status = 'Pending'`
  ).run(target.id, target.id);

  appendAuditLog(db, {
    userId: target.id,
    action: target.role === 'Admin' ? 'ADMIN_PASSCODE_RECOVERED' : 'USER_PASSCODE_RESET_WITH_ADMIN_PASSCODE',
    details: { outcome: 'Success', email: target.email, role: target.role, ip: req.ip || 'unknown' },
  });

  res.json({
    ok: true,
    role: target.role,
    message: `${target.role === 'Admin' ? 'Administrator' : 'User'} passcode updated. Sign in with your new passcode.`,
  });
});

router.get('/me', requireAuth, (req, res) => {
  const db = getDb();
  const sessions = db
    .prepare(
      `SELECT id, remember_me, ip_address, user_agent, expires_at, created_at
       FROM user_sessions
       WHERE user_id = ? AND revoked_at IS NULL
       ORDER BY id DESC LIMIT 10`
    )
    .all(req.auth.id);

  res.json({
    user: formatUser(db, req.auth.id),
    activeSessions: sessions,
  });
});

router.post('/change-password', requireAuth, (req, res) => {
  const db = getDb();
  if (!isAdminRole(req.auth.role)) {
    appendAuditLog(db, {
      userId: req.auth.id,
      action: 'UNAUTHORIZED_PASSCODE_CHANGE_ATTEMPT',
      details: { outcome: 'Blocked', ip: req.ip || 'unknown' },
    });
    res.status(403).json({ error: 'Only an Administrator can change account passcodes.' });
    return;
  }

  const { currentPassword, newPassword } = req.body ?? {};
  if (
    typeof newPassword !== 'string' ||
    newPassword.length < 8 ||
    !/[A-Z]/.test(newPassword) ||
    !/[a-z]/.test(newPassword) ||
    !/[0-9]/.test(newPassword)
  ) {
    res.status(400).json({
      error: 'New passcode must be at least 8 characters with uppercase, lowercase, and numeric characters.',
    });
    return;
  }

  const user = db.prepare(`SELECT password_hash FROM users WHERE id = ?`).get(req.auth.id);

  if (user.password_hash && !verifyPassword(String(currentPassword || ''), user.password_hash)) {
    res.status(401).json({ error: 'Current passcode is incorrect.' });
    return;
  }

  db.prepare(`UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?`).run(
    hashPassword(newPassword),
    req.auth.id
  );
  appendAuditLog(db, {
    userId: req.auth.id,
    action: 'ADMIN_PASSCODE_CHANGED',
    details: { outcome: 'Success', ip: req.ip || 'unknown' },
  });

  res.json({ message: 'Administrator passcode updated successfully.' });
});

router.patch('/profile', requireAuth, (req, res) => {
  const body = req.body ?? {};
  const db = getDb();
  const current = db.prepare(`SELECT full_name, avatar_url FROM users WHERE id = ?`).get(req.auth.id);

  let nextName = current.full_name;
  if ('fullName' in body) {
    if (typeof body.fullName !== 'string' || body.fullName.trim().length < 2 || body.fullName.trim().length > 100) {
      res.status(400).json({ error: 'Full name must be between 2 and 100 characters.' });
      return;
    }
    nextName = body.fullName.trim();
  }

  let nextAvatar = current.avatar_url;
  if ('avatarUrl' in body) {
    const av = body.avatarUrl;
    if (av === null || av === '') {
      nextAvatar = '';
    } else if (typeof av === 'string') {
      const trimmed = av.trim();
      if (trimmed === '') {
        nextAvatar = '';
      } else if (SAFE_IMAGE_RE.test(trimmed) && trimmed.length <= 600_000) {
        nextAvatar = trimmed;
      } else {
        res.status(400).json({ error: 'Profile photo must be a PNG, JPEG, or WebP image under 450 KB.' });
        return;
      }
    } else {
      res.status(400).json({ error: 'Invalid avatar format.' });
      return;
    }
  }

  db.prepare(`UPDATE users SET full_name = ?, avatar_url = ?, updated_at = datetime('now') WHERE id = ?`).run(
    nextName,
    nextAvatar,
    req.auth.id
  );
  appendAuditLog(db, {
    userId: req.auth.id,
    action: 'PROFILE_UPDATED',
    details: { outcome: 'Updated', avatarChanged: 'avatarUrl' in body, ip: req.ip || 'unknown' },
  });

  res.json({ user: formatUser(db, req.auth.id) });
});

router.post('/logout', requireAuth, (req, res) => {
  const db = getDb();
  db.prepare(`UPDATE user_sessions SET revoked_at = datetime('now') WHERE id = ?`).run(req.auth.sessionId);
  appendAuditLog(db, {
    userId: req.auth.id,
    action: 'USER_LOGOUT',
    details: { outcome: 'Success', ip: req.ip || 'unknown' },
  });
  res.json({ message: 'Signed out cleanly.' });
});

export default router;
