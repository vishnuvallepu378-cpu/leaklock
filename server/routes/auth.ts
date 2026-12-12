import { Router } from 'express';
import crypto from 'node:crypto';
import { getDb } from '../db.ts';
import { generateRandomToken, hashPassword, sha256Hex, verifyPassword } from '../services/crypto.ts';
import { appendAuditLog } from '../services/auditLogger.ts';
import { requireAuth, type AuthRequest } from '../middleware/auth.ts';

const router = Router();

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const GOOGLE_CLIENT_ID_RE = /^\d+-[a-zA-Z0-9_-]+\.apps\.googleusercontent\.com$/;

function getGoogleOAuthConfig() {
  const raw = process.env.GOOGLE_CLIENT_ID?.trim().replace(/^["']+|["']+$/g, '') || '';
  if (!raw) {
    return { clientId: null as string | null, configuredButInvalid: false };
  }
  if (!GOOGLE_CLIENT_ID_RE.test(raw)) {
    return { clientId: null as string | null, configuredButInvalid: true };
  }
  return { clientId: raw, configuredButInvalid: false };
}

function createSession(db: ReturnType<typeof getDb>, userId: number, rememberMe: boolean, ip: string, userAgent: string) {
  const rawToken = generateRandomToken(32);
  const tokenHash = sha256Hex(rawToken);
  const ttlMs = rememberMe ? 30 * 24 * 60 * 60 * 1000 : 12 * 60 * 60 * 1000;
  const expiresAt = new Date(Date.now() + ttlMs).toISOString();

  db.prepare(
    `INSERT INTO user_sessions (user_id, token_hash, remember_me, ip_address, user_agent, expires_at)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).run(userId, tokenHash, rememberMe ? 1 : 0, ip, userAgent.slice(0, 200), expiresAt);

  return { token: rawToken, expiresAt };
}

function formatUserResponse(db: ReturnType<typeof getDb>, userId: number) {
  const row = db
    .prepare(
      `SELECT u.id, u.full_name, u.email, u.auth_provider, u.is_active, u.email_verified, u.avatar_url, u.created_at,
              r.name as role_name
       FROM users u
       INNER JOIN roles r ON r.id = u.role_id
       WHERE u.id = ?`
    )
    .get(userId) as
    | {
        id: number;
        full_name: string;
        email: string;
        auth_provider: string;
        is_active: number;
        email_verified: number;
        avatar_url: string;
        created_at: string;
        role_name: 'Admin' | 'User';
      }
    | undefined;
  if (!row) return null;
  return {
    id: row.id,
    fullName: row.full_name,
    email: row.email,
    role: row.role_name,
    authProvider: row.auth_provider,
    isActive: Boolean(row.is_active),
    emailVerified: Boolean(row.email_verified),
    avatarUrl: row.avatar_url,
    createdAt: row.created_at,
  };
}

function verifyServerAdminPasscode(
  db: ReturnType<typeof getDb>,
  passcode: unknown
): { configured: boolean; valid: boolean; error?: string } {
  const configuredPasscode = process.env.LEAKLOCK_ADMIN_PASSCODE?.trim();
  const dbPasscodeRow = db
    .prepare(`SELECT setting_value FROM system_settings WHERE setting_key = 'admin_setup_passcode_hash'`)
    .get() as { setting_value: string } | undefined;

  if (dbPasscodeRow?.setting_value) {
    if (typeof passcode !== 'string' || !verifyPassword(passcode.trim(), dbPasscodeRow.setting_value)) {
      return { configured: true, valid: false, error: 'Invalid Server Admin Passcode.' };
    }
    return { configured: true, valid: true };
  }

  if (configuredPasscode) {
    if (typeof passcode !== 'string') {
      return { configured: true, valid: false, error: 'Server Admin Passcode is required.' };
    }
    const a = Buffer.from(passcode.trim(), 'utf8');
    const b = Buffer.from(configuredPasscode, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return { configured: true, valid: false, error: 'Invalid Server Admin Passcode.' };
    }
    return { configured: true, valid: true };
  }

  return { configured: false, valid: false };
}

router.get('/config', (_req, res) => {
  const db = getDb();
  const adminRow = db
    .prepare(
      `SELECT COUNT(*) as cnt FROM users u
       INNER JOIN roles r ON r.id = u.role_id
       WHERE r.name = 'Admin'`
    )
    .get() as { cnt: number };

  const googleOAuth = getGoogleOAuthConfig();
  const dbPasscodeRow = db
    .prepare(`SELECT setting_value FROM system_settings WHERE setting_key = 'admin_setup_passcode_hash'`)
    .get() as { setting_value: string } | undefined;

  res.json({
    googleClientId: googleOAuth.clientId,
    googleClientIdInvalid: googleOAuth.configuredButInvalid,
    hasAdminAccount: adminRow.cnt > 0,
    adminPasscodeConfigured: Boolean(dbPasscodeRow?.setting_value || process.env.LEAKLOCK_ADMIN_PASSCODE?.trim()),
  });
});

router.post('/register', (req, res) => {
  const { fullName, email, password, acceptTerms } = req.body ?? {};

  if (typeof fullName !== 'string' || fullName.trim().length < 2 || fullName.trim().length > 100) {
    res.status(400).json({ error: 'Full name must be between 2 and 100 characters.' });
    return;
  }
  if (typeof email !== 'string' || !EMAIL_RE.test(email.trim().toLowerCase())) {
    res.status(400).json({ error: 'Enter a valid email address.' });
    return;
  }
  if (typeof password !== 'string' || password.length < 8) {
    res.status(400).json({ error: 'Password must be at least 8 characters long.' });
    return;
  }
  if (!/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/[0-9]/.test(password)) {
    res.status(400).json({ error: 'Password must contain uppercase, lowercase, and numeric characters.' });
    return;
  }
  if (!acceptTerms) {
    res.status(400).json({ error: 'You must accept the Privacy Policy and Terms of Use.' });
    return;
  }

  const normalizedEmail = email.trim().toLowerCase();
  const db = getDb();

  const existing = db.prepare(`SELECT id FROM users WHERE email = ?`).get(normalizedEmail);
  if (existing) {
    res.status(409).json({ error: 'An account with this email already exists.' });
    return;
  }

  const userRole = db.prepare(`SELECT id FROM roles WHERE name = 'User'`).get() as { id: number };
  const passwordHash = hashPassword(password);
  const verificationToken = generateRandomToken(16);

  const info = db
    .prepare(
      `INSERT INTO users (full_name, email, password_hash, role_id, auth_provider, is_active, email_verified, verification_token)
       VALUES (?, ?, ?, ?, 'local', 1, 0, ?)`
    )
    .run(fullName.trim(), normalizedEmail, passwordHash, userRole.id, verificationToken);

  const newUserId = Number(info.lastInsertRowid);

  db.prepare(
    `INSERT INTO privacy_budgets (user_id, total_epsilon, used_epsilon, max_query_epsilon)
     VALUES (?, 5.0, 0.0, 1.0)`
  ).run(newUserId);

  appendAuditLog(db, {
    userId: newUserId,
    action: 'USER_REGISTERED',
    details: { outcome: 'Created', email: normalizedEmail, role: 'User', ip: req.ip || 'unknown' },
  });

  const session = createSession(db, newUserId, false, req.ip || 'unknown', req.headers['user-agent'] || '');

  res.status(201).json({
    message: 'Account registered. Please verify your email using the verification code.',
    token: session.token,
    expiresAt: session.expiresAt,
    verificationToken,
    user: formatUserResponse(db, newUserId),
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
    .prepare(`SELECT id, verification_token, email_verified FROM users WHERE email = ?`)
    .get(email.trim().toLowerCase()) as
    | { id: number; verification_token: string | null; email_verified: number }
    | undefined;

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

  db.prepare(`UPDATE users SET email_verified = 1, verification_token = NULL, updated_at = datetime('now') WHERE id = ?`).run(
    user.id
  );
  appendAuditLog(db, {
    userId: user.id,
    action: 'EMAIL_VERIFIED',
    details: { outcome: 'Verified', ip: req.ip || 'unknown' },
  });

  res.json({ message: 'Email address verified successfully.', emailVerified: true });
});

router.post('/login', (req, res) => {
  const { email, password, rememberMe } = req.body ?? {};
  if (typeof email !== 'string' || typeof password !== 'string') {
    res.status(400).json({ error: 'Email and password are required.' });
    return;
  }

  const normalizedEmail = email.trim().toLowerCase();
  const db = getDb();
  const user = db
    .prepare(
      `SELECT u.id, u.password_hash, u.is_active, u.auth_provider
       FROM users u
       WHERE u.email = ?`
    )
    .get(normalizedEmail) as
    | { id: number; password_hash: string | null; is_active: number; auth_provider: string }
    | undefined;

  if (!user || !verifyPassword(password, user.password_hash)) {
    res.status(401).json({ error: 'Invalid email address or password.' });
    return;
  }

  if (!user.is_active) {
    res.status(403).json({ error: 'Your account has been deactivated. Contact an administrator.' });
    return;
  }

  const session = createSession(
    db,
    user.id,
    Boolean(rememberMe),
    req.ip || 'unknown',
    req.headers['user-agent'] || ''
  );

  appendAuditLog(db, {
    userId: user.id,
    action: 'USER_LOGIN',
    details: { outcome: 'Success', provider: 'local', ip: req.ip || 'unknown' },
  });

  res.json({
    token: session.token,
    expiresAt: session.expiresAt,
    user: formatUserResponse(db, user.id),
  });
});

function handleClaimAdmin(req: import('express').Request, res: import('express').Response) {
  const { fullName, email, password, passcode } = req.body ?? {};
  const db = getDb();

  const existingAdmin = db
    .prepare(
      `SELECT COUNT(*) as cnt FROM users u
       INNER JOIN roles r ON r.id = u.role_id
       WHERE r.name = 'Admin'`
    )
    .get() as { cnt: number };

  const passcodeCheck = verifyServerAdminPasscode(db, passcode);
  if (passcodeCheck.configured) {
    if (!passcodeCheck.valid) {
      res.status(401).json({ error: passcodeCheck.error || 'Invalid Server Admin Passcode.' });
      return;
    }
  } else if (existingAdmin.cnt > 0) {
    res.status(409).json({
      error: 'An Administrator account is already claimed. Ask an existing Admin to assign your role or configure LEAKLOCK_ADMIN_PASSCODE.',
    });
    return;
  }

  if (typeof fullName !== 'string' || fullName.trim().length < 2) {
    res.status(400).json({ error: 'Administrator full name is required.' });
    return;
  }
  if (typeof email !== 'string' || !EMAIL_RE.test(email.trim().toLowerCase())) {
    res.status(400).json({ error: 'Valid email address is required.' });
    return;
  }
  if (typeof password !== 'string' || password.length < 8) {
    res.status(400).json({ error: 'Password must be at least 8 characters.' });
    return;
  }

  const normalizedEmail = email.trim().toLowerCase();
  const adminRole = db.prepare(`SELECT id FROM roles WHERE name = 'Admin'`).get() as { id: number };
  const passwordHash = hashPassword(password);

  const existingUser = db.prepare(`SELECT id FROM users WHERE email = ?`).get(normalizedEmail) as
    | { id: number }
    | undefined;

  let adminUserId: number;
  if (existingUser) {
    db.prepare(
      `UPDATE users SET full_name = ?, password_hash = ?, role_id = ?, email_verified = 1, is_active = 1, updated_at = datetime('now') WHERE id = ?`
    ).run(fullName.trim(), passwordHash, adminRole.id, existingUser.id);
    adminUserId = existingUser.id;
  } else {
    const info = db
      .prepare(
        `INSERT INTO users (full_name, email, password_hash, role_id, auth_provider, is_active, email_verified)
         VALUES (?, ?, ?, ?, 'local', 1, 1)`
      )
      .run(fullName.trim(), normalizedEmail, passwordHash, adminRole.id);
    adminUserId = Number(info.lastInsertRowid);
    db.prepare(
      `INSERT OR IGNORE INTO privacy_budgets (user_id, total_epsilon, used_epsilon, max_query_epsilon)
       VALUES (?, 5.0, 0.0, 1.0)`
    ).run(adminUserId);
  }

  appendAuditLog(db, {
    userId: adminUserId,
    action: 'ADMIN_BOOTSTRAP_CLAIMED',
    details: { outcome: 'Success', email: normalizedEmail, ip: req.ip || 'unknown' },
  });

  const session = createSession(db, adminUserId, false, req.ip || 'unknown', req.headers['user-agent'] || '');
  res.status(201).json({
    token: session.token,
    expiresAt: session.expiresAt,
    user: formatUserResponse(db, adminUserId),
  });
}

router.post('/claim-admin', handleClaimAdmin);
router.post('/bootstrap', handleClaimAdmin);

router.post('/google', async (req, res) => {
  const { idToken } = req.body ?? {};
  const { clientId, configuredButInvalid } = getGoogleOAuthConfig();
  if (!clientId) {
    res.status(503).json({
      error: configuredButInvalid
        ? 'Configured GOOGLE_CLIENT_ID is invalid. Set GOOGLE_CLIENT_ID to a Web OAuth 2.0 Client ID ending in .apps.googleusercontent.com.'
        : 'Google OAuth 2.0 is not configured on this server (missing GOOGLE_CLIENT_ID).',
    });
    return;
  }
  if (typeof idToken !== 'string' || !idToken.trim()) {
    res.status(400).json({ error: 'Missing Google ID token.' });
    return;
  }

  try {
    const verifyRes = await fetch(
      `https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(idToken.trim())}`
    );
    if (!verifyRes.ok) {
      res.status(401).json({ error: 'Google ID token verification failed.' });
      return;
    }
    const payload = (await verifyRes.json()) as {
      aud?: string;
      sub?: string;
      email?: string;
      email_verified?: string | boolean;
      name?: string;
    };

    if (
      payload.aud !== clientId ||
      !payload.sub ||
      !payload.email ||
      String(payload.email_verified) !== 'true'
    ) {
      res.status(401).json({ error: 'Google token audience or email verification failed.' });
      return;
    }

    const db = getDb();
    const normalizedEmail = payload.email.toLowerCase();
    const existing = db
      .prepare(`SELECT id, is_active FROM users WHERE google_sub = ? OR email = ?`)
      .get(payload.sub, normalizedEmail) as { id: number; is_active: number } | undefined;

    let userId: number;
    if (existing) {
      if (!existing.is_active) {
        res.status(403).json({ error: 'Account deactivated by administrator.' });
        return;
      }
      db.prepare(
        `UPDATE users SET google_sub = ?, email_verified = 1, updated_at = datetime('now') WHERE id = ?`
      ).run(payload.sub, existing.id);
      userId = existing.id;
    } else {
      const userRole = db.prepare(`SELECT id FROM roles WHERE name = 'User'`).get() as { id: number };
      const info = db
        .prepare(
          `INSERT INTO users (full_name, email, password_hash, role_id, auth_provider, google_sub, is_active, email_verified)
           VALUES (?, ?, NULL, ?, 'google', ?, 1, 1)`
        )
        .run(payload.name || normalizedEmail.split('@')[0], normalizedEmail, userRole.id, payload.sub);
      userId = Number(info.lastInsertRowid);
      db.prepare(
        `INSERT INTO privacy_budgets (user_id, total_epsilon, used_epsilon, max_query_epsilon)
         VALUES (?, 5.0, 0.0, 1.0)`
      ).run(userId);
    }

    appendAuditLog(db, {
      userId,
      action: 'GOOGLE_OAUTH_LOGIN',
      details: { outcome: 'Success', email: normalizedEmail, ip: req.ip || 'unknown' },
    });

    const session = createSession(db, userId, false, req.ip || 'unknown', req.headers['user-agent'] || '');
    res.json({
      token: session.token,
      expiresAt: session.expiresAt,
      user: formatUserResponse(db, userId),
    });
  } catch (err) {
    console.error('Google OAuth error:', err);
    res.status(502).json({ error: 'Unable to verify Google token with identity provider.' });
  }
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
  const { email, reason } = req.body ?? {};
  if (typeof email !== 'string' || !EMAIL_RE.test(email.trim().toLowerCase())) {
    res.status(400).json({ error: 'Enter a valid account email address.' });
    return;
  }

  const normalizedEmail = email.trim().toLowerCase();
  const cleanReason = typeof reason === 'string' ? reason.trim().slice(0, 200) : '';
  const db = getDb();

  const user = db
    .prepare(`SELECT id, is_active FROM users WHERE email = ?`)
    .get(normalizedEmail) as { id: number; is_active: number } | undefined;

  if (user && user.is_active) {
    const existingPending = db
      .prepare(
        `SELECT id FROM passcode_reset_requests
         WHERE user_id = ? AND status = 'Pending' AND created_at >= datetime('now', '-10 minutes')`
      )
      .get(user.id) as { id: number } | undefined;

    if (!existingPending) {
      db.prepare(
        `INSERT INTO passcode_reset_requests (user_id, reason, status)
         VALUES (?, ?, 'Pending')`
      ).run(user.id, cleanReason || null);

      appendAuditLog(db, {
        userId: user.id,
        action: 'PASSCODE_RESET_REQUESTED',
        details: { outcome: 'PendingAdminReview', email: normalizedEmail, ip: req.ip || 'unknown' },
      });
    }
  }

  res.json({
    ok: true,
    message:
      'Passcode reset request submitted. If an active account matches that email, an Administrator can now update your passcode from the Admin Console.',
  });
});

router.post('/admin-recover-passcode', (req, res) => {
  const { email, passcode, newPassword } = req.body ?? {};
  if (typeof email !== 'string' || !EMAIL_RE.test(email.trim().toLowerCase())) {
    res.status(400).json({ error: 'Enter a valid account email address.' });
    return;
  }
  if (typeof newPassword !== 'string' || newPassword.length < 8) {
    res.status(400).json({ error: 'New passcode must be at least 8 characters long.' });
    return;
  }
  if (!/[A-Z]/.test(newPassword) || !/[a-z]/.test(newPassword) || !/[0-9]/.test(newPassword)) {
    res.status(400).json({ error: 'New passcode must contain uppercase, lowercase, and numeric characters.' });
    return;
  }

  const db = getDb();
  const passcodeCheck = verifyServerAdminPasscode(db, passcode);
  if (!passcodeCheck.configured || !passcodeCheck.valid) {
    res.status(401).json({
      error: passcodeCheck.configured
        ? passcodeCheck.error || 'Invalid Server Admin Passcode.'
        : 'Server Admin Passcode is not configured on this server.',
    });
    return;
  }

  const normalizedEmail = email.trim().toLowerCase();
  const targetUser = db
    .prepare(
      `SELECT u.id, u.is_active, r.name as role
       FROM users u
       INNER JOIN roles r ON r.id = u.role_id
       WHERE u.email = ?`
    )
    .get(normalizedEmail) as { id: number; is_active: number; role: 'Admin' | 'User' } | undefined;

  if (!targetUser || !targetUser.is_active) {
    res.status(404).json({ error: 'No active account found for that email address.' });
    return;
  }

  const nextHash = hashPassword(newPassword);
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(`UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?`).run(
      nextHash,
      targetUser.id
    );
    db.prepare(`UPDATE user_sessions SET revoked_at = datetime('now') WHERE user_id = ? AND revoked_at IS NULL`).run(
      targetUser.id
    );
    db.prepare(
      `UPDATE passcode_reset_requests SET status = 'Resolved', resolved_by = ?, resolved_at = datetime('now')
       WHERE user_id = ? AND status = 'Pending'`
    ).run(targetUser.id, targetUser.id);
    appendAuditLog(db, {
      userId: targetUser.id,
      action:
        targetUser.role === 'Admin'
          ? 'ADMIN_PASSCODE_RECOVERED'
          : 'USER_PASSCODE_RESET_WITH_ADMIN_PASSCODE',
      details: {
        outcome: 'Success',
        email: normalizedEmail,
        role: targetUser.role,
        ip: req.ip || 'unknown',
      },
    });
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  res.json({
    ok: true,
    role: targetUser.role,
    message: `${targetUser.role === 'Admin' ? 'Administrator' : 'User'} passcode updated. Sign in with your new passcode.`,
  });
});

router.get('/me', requireAuth, (req: AuthRequest, res) => {
  const db = getDb();
  const user = formatUserResponse(db, req.auth!.id);
  const sessions = db
    .prepare(
      `SELECT id, remember_me, ip_address, user_agent, expires_at, created_at
       FROM user_sessions
       WHERE user_id = ? AND revoked_at IS NULL
       ORDER BY id DESC LIMIT 10`
    )
    .all(req.auth!.id);

  res.json({ user, activeSessions: sessions });
});

router.post('/change-password', requireAuth, (req: AuthRequest, res) => {
  const db = getDb();
  if (req.auth!.role !== 'Admin') {
    appendAuditLog(db, {
      userId: req.auth!.id,
      action: 'UNAUTHORIZED_PASSCODE_CHANGE_ATTEMPT',
      details: { outcome: 'Blocked', ip: req.ip || 'unknown' },
    });
    res.status(403).json({
      error: 'Only an Administrator can change account passcodes.',
    });
    return;
  }

  const { currentPassword, newPassword } = req.body ?? {};
  if (typeof newPassword !== 'string' || newPassword.length < 8) {
    res.status(400).json({ error: 'New passcode must be at least 8 characters long.' });
    return;
  }
  if (!/[A-Z]/.test(newPassword) || !/[a-z]/.test(newPassword) || !/[0-9]/.test(newPassword)) {
    res.status(400).json({ error: 'New passcode must contain uppercase, lowercase, and numeric characters.' });
    return;
  }

  const user = db
    .prepare(`SELECT id, password_hash FROM users WHERE id = ?`)
    .get(req.auth!.id) as { id: number; password_hash: string | null };

  if (user.password_hash && !verifyPassword(String(currentPassword || ''), user.password_hash)) {
    res.status(401).json({ error: 'Current passcode is incorrect.' });
    return;
  }

  const newHash = hashPassword(newPassword);
  db.prepare(`UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?`).run(newHash, req.auth!.id);

  appendAuditLog(db, {
    userId: req.auth!.id,
    action: 'ADMIN_PASSCODE_CHANGED',
    details: { outcome: 'Success', ip: req.ip || 'unknown' },
  });

  res.json({ message: 'Administrator passcode updated successfully.' });
});

const SAFE_DATA_IMAGE_RE = /^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$/;

router.patch('/profile', requireAuth, (req: AuthRequest, res) => {
  const { fullName, avatarUrl } = req.body ?? {};
  const db = getDb();

  const current = db
    .prepare(`SELECT full_name, avatar_url FROM users WHERE id = ?`)
    .get(req.auth!.id) as { full_name: string; avatar_url: string };

  let nextName = current.full_name;
  if (fullName !== undefined) {
    if (typeof fullName !== 'string' || fullName.trim().length < 2 || fullName.trim().length > 100) {
      res.status(400).json({ error: 'Full name must be between 2 and 100 characters.' });
      return;
    }
    nextName = fullName.trim();
  }

  let nextAvatar = current.avatar_url;
  if (avatarUrl !== undefined) {
    if (avatarUrl === null || avatarUrl === '') {
      nextAvatar = '';
    } else if (typeof avatarUrl === 'string') {
      const trimmed = avatarUrl.trim();
      if (trimmed === '') {
        nextAvatar = '';
      } else if (SAFE_DATA_IMAGE_RE.test(trimmed) && trimmed.length <= 600_000) {
        nextAvatar = trimmed;
      } else {
        res.status(400).json({
          error: 'Profile photo must be a PNG, JPEG, or WebP image under 450 KB.',
        });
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
    req.auth!.id
  );

  appendAuditLog(db, {
    userId: req.auth!.id,
    action: 'PROFILE_UPDATED',
    details: {
      outcome: 'Updated',
      avatarChanged: avatarUrl !== undefined,
      ip: req.ip || 'unknown',
    },
  });

  res.json({ user: formatUserResponse(db, req.auth!.id) });
});

router.post('/logout', requireAuth, (req: AuthRequest, res) => {
  const db = getDb();
  db.prepare(`UPDATE user_sessions SET revoked_at = datetime('now') WHERE id = ?`).run(req.auth!.sessionId);
  appendAuditLog(db, {
    userId: req.auth!.id,
    action: 'USER_LOGOUT',
    details: { outcome: 'Success', ip: req.ip || 'unknown' },
  });
  res.json({ message: 'Signed out cleanly.' });
});

export default router;
