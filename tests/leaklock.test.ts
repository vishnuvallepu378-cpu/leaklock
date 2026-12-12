import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { resetDbForTests, getDb } from '../server/db.ts';
import { verifyAuditHashChain } from '../server/services/auditLogger.ts';

process.env.NODE_ENV = 'production';
process.env.LEAKLOCK_DB_PATH = ':memory:';
process.env.LEAKLOCK_ADMIN_PASSCODE = 'InitialServerPass#99';

const { createServer } = await import('../server.ts');

let server: http.Server;
let baseUrl: string;
let db: DatabaseSync;

async function reqJson<T = Record<string, unknown>>(
  path: string,
  options: { method?: string; token?: string; body?: unknown } = {}
): Promise<{ status: number; data: T }> {
  const headers: Record<string, string> = {};
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (options.token) {
    headers['Authorization'] = `Bearer ${options.token}`;
  }
  const res = await fetch(`${baseUrl}${path}`, {
    method: options.method || 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const text = await res.text();
  const data = (text ? JSON.parse(text) : {}) as T;
  return { status: res.status, data };
}

function encodeB64(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}

let userToken = '';
let userEmail = 'analyst.test@leaklock.dev';
let verificationToken = '';
let adminToken = '';
let adminEmail = 'admin.test@leaklock.dev';
let allowedQueryId = 0;

test.before(async () => {
  db = new DatabaseSync(':memory:');
  resetDbForTests(db);
  const app = await createServer();
  resetDbForTests(db);
  await new Promise<void>((resolve) => {
    server = app.listen(0, '127.0.0.1', () => {
      const addr = server.address() as { port: number };
      baseUrl = `http://127.0.0.1:${addr.port}`;
      resolve();
    });
  });
});

test.after(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

test('1. Registration hashes passcode with scrypt and enforces email verification', async () => {
  const reg = await reqJson<{
    token: string;
    verificationToken: string;
    user: { id: number; email: string; role: string; emailVerified: boolean; avatarUrl: string };
  }>('/api/auth/register', {
    method: 'POST',
    body: {
      fullName: 'Test Analyst',
      email: userEmail,
      password: 'UserPass#2026',
      acceptTerms: true,
    },
  });
  assert.equal(reg.status, 201);
  assert.equal(reg.data.user.role, 'User');
  assert.equal(reg.data.user.emailVerified, false);
  userToken = reg.data.token;
  verificationToken = reg.data.verificationToken;

  const row = getDb()
    .prepare(`SELECT password_hash FROM users WHERE email = ?`)
    .get(userEmail) as { password_hash: string };
  assert.ok(row.password_hash.startsWith('scrypt$'));

  const ver = await reqJson<{ emailVerified: boolean }>('/api/auth/verify-email', {
    method: 'POST',
    body: { email: userEmail, token: verificationToken },
  });
  assert.equal(ver.status, 200);
  assert.equal(ver.data.emailVerified, true);
});

test('2. Login verifies passcode and rejects wrong credentials', async () => {
  const bad = await reqJson('/api/auth/login', {
    method: 'POST',
    body: { email: userEmail, password: 'WrongPassword1' },
  });
  assert.equal(bad.status, 401);

  const ok = await reqJson<{ token: string; user: { email: string } }>('/api/auth/login', {
    method: 'POST',
    body: { email: userEmail, password: 'UserPass#2026' },
  });
  assert.equal(ok.status, 200);
  assert.equal(ok.data.user.email, userEmail);
  userToken = ok.data.token;
});

test('3. Standard user cannot access Admin routes (RBAC 403)', async () => {
  const res = await reqJson('/api/admin/overview', { token: userToken });
  assert.equal(res.status, 403);
});

test('4. SQL firewall blocks SQL injection and wildcard SELECT * while supporting encodedQuery', async () => {
  const sqli = await reqJson<{ status: string; blockReason: string }>('/api/queries/submit', {
    method: 'POST',
    token: userToken,
    body: {
      encodedQuery: Buffer.from("SELECT * FROM employees; DROP TABLE users;", 'utf8').toString('base64'),
      epsilonCost: 0.5,
    },
  });
  assert.equal(sqli.status, 400);
  assert.equal(sqli.data.status, 'Blocked');

  const wildcard = await reqJson<{ status: string }>('/api/queries/submit', {
    method: 'POST',
    token: userToken,
    body: {
      queryText: 'SELECT * FROM employees',
      epsilonCost: 0.5,
    },
  });
  assert.equal(wildcard.status, 400);
  assert.equal(wildcard.data.status, 'Blocked');
});

test('5. Differentially private query executes and deducts budget atomically', async () => {
  const res = await reqJson<{
    queryId: number;
    status: string;
    epsilonCost: number;
    dpResult: { noisyValue: number; unit: string };
    budget: { remainingEpsilon: number };
  }>('/api/queries/submit', {
    method: 'POST',
    token: userToken,
    body: {
      encodedQuery: Buffer.from(
        "SELECT AVG(salary) FROM employees WHERE department = 'Department A'",
        'utf8'
      ).toString('base64'),
      epsilonCost: 0.5,
    },
  });
  assert.equal(res.status, 200);
  assert.equal(res.data.status, 'Allowed');
  assert.equal(res.data.dpResult.unit, 'INR');
  assert.equal(res.data.epsilonCost, 0.5);
  assert.equal(res.data.budget.remainingEpsilon, 4.5);
  allowedQueryId = res.data.queryId;
});

test('6. Cumulative complementary partition differencing attack is detected and blocked', async () => {
  const q1 = await reqJson<{ status: string }>('/api/queries/submit', {
    method: 'POST',
    token: userToken,
    body: {
      queryText: "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND gender = 'Female'",
      epsilonCost: 0.5,
    },
  });
  assert.equal(q1.status, 200);
  assert.equal(q1.data.status, 'Allowed');

  const q2 = await reqJson<{ status: string; blockReason: string; riskLevel: string }>(
    '/api/queries/submit',
    {
      method: 'POST',
      token: userToken,
      body: {
        queryText: "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND gender = 'Male'",
        epsilonCost: 0.5,
      },
    }
  );
  assert.equal(q2.status, 200);
  assert.equal(q2.data.status, 'Blocked');
  assert.equal(q2.data.riskLevel, 'Critical');
});

test('7. Small-cohort k < 5 probe and repeated identical query are blocked', async () => {
  const small = await reqJson<{ status: string; blockReason: string }>('/api/queries/submit', {
    method: 'POST',
    token: userToken,
    body: {
      queryText: "SELECT AVG(salary) FROM employees WHERE department = 'Department A' AND role_level = 'Director'",
      epsilonCost: 0.4,
    },
  });
  assert.equal(small.status, 200);
  assert.equal(small.data.status, 'Blocked');
  assert.match(small.data.blockReason, /k-anonymity/i);

  const repeat = await reqJson<{ status: string; blockReason: string }>('/api/queries/submit', {
    method: 'POST',
    token: userToken,
    body: {
      queryText: "SELECT AVG(salary) FROM employees WHERE department = 'Department A'",
      epsilonCost: 0.5,
    },
  });
  assert.equal(repeat.status, 200);
  assert.equal(repeat.data.status, 'Blocked');
  assert.match(repeat.data.blockReason, /Repeated identical/i);
});

test('8. Privacy budget exhaustion blocks further execution', async () => {
  const q = await reqJson<{ status: string }>('/api/queries/submit', {
    method: 'POST',
    token: userToken,
    body: {
      queryText: 'SELECT COUNT(*) FROM employees',
      epsilonCost: 2.0,
    },
  });
  assert.equal(q.data.status, 'Allowed');

  const q2 = await reqJson<{ status: string }>('/api/queries/submit', {
    method: 'POST',
    token: userToken,
    body: {
      queryText: "SELECT AVG(bonus) FROM employees WHERE department = 'Department B'",
      epsilonCost: 2.0,
    },
  });
  assert.equal(q2.data.status, 'Allowed');

  const exhausted = await reqJson<{ status: string; blockReason: string }>('/api/queries/submit', {
    method: 'POST',
    token: userToken,
    body: {
      queryText: "SELECT AVG(bonus) FROM employees WHERE department = 'Department C'",
      epsilonCost: 0.5,
    },
  });
  assert.equal(exhausted.status, 200);
  assert.equal(exhausted.data.status, 'Blocked');
  assert.match(exhausted.data.blockReason, /budget/i);
});

test('9. Admin bootstrap, invalid GOOGLE_CLIENT_ID sanitization, and SHA-256 tamper detection', async () => {
  process.env.GOOGLE_CLIENT_ID = 'not-a-valid-client-id';
  const cfg = await reqJson<{ googleClientId: string | null; googleClientIdInvalid: boolean }>(
    '/api/auth/config'
  );
  assert.equal(cfg.data.googleClientId, null);
  assert.equal(cfg.data.googleClientIdInvalid, true);

  const boot = await reqJson<{ token: string; user: { role: string } }>('/api/auth/bootstrap', {
    method: 'POST',
    body: {
      encodedPayload: encodeB64({
        fullName: 'Lead Admin',
        email: adminEmail,
        password: 'AdminPass#2026',
        passcode: 'InitialServerPass#99',
      }),
    },
  });
  assert.equal(boot.status, 201);
  assert.equal(boot.data.user.role, 'Admin');
  adminToken = boot.data.token;

  const cleanCheck = verifyAuditHashChain(getDb());
  assert.equal(cleanCheck.valid, true);

  getDb().prepare(`UPDATE audit_logs SET action = 'TAMPERED_EVENT' WHERE id = 1`).run();
  const tamperCheck = verifyAuditHashChain(getDb());
  assert.equal(tamperCheck.valid, false);
  assert.equal(tamperCheck.brokenLogId, 1);

  // Restore clean audit log record state for remaining tests
  resetDbForTests(new DatabaseSync(':memory:'));
  // Re-register analyst and admin cleanly on fresh chain
  const uReg = await reqJson<{ token: string }>('/api/auth/register', {
    method: 'POST',
    body: {
      fullName: 'Test Analyst',
      email: userEmail,
      password: 'UserPass#2026',
      acceptTerms: true,
    },
  });
  userToken = uReg.data.token;

  const aReg = await reqJson<{ token: string }>('/api/auth/bootstrap', {
    method: 'POST',
    body: {
      encodedPayload: encodeB64({
        fullName: 'Lead Admin',
        email: adminEmail,
        password: 'AdminPass#2026',
        passcode: 'InitialServerPass#99',
      }),
    },
  });
  adminToken = aReg.data.token;

  const qAllowed = await reqJson<{ queryId: number }>('/api/queries/submit', {
    method: 'POST',
    token: userToken,
    body: {
      queryText: "SELECT AVG(salary) FROM employees WHERE department = 'Department A'",
      epsilonCost: 0.5,
    },
  });
  allowedQueryId = qAllowed.data.queryId;
});

test('10. Profile has empty default avatar, accepts PNG/JPEG, rejects SVG, and supports removal', async () => {
  const me = await reqJson<{ user: { avatarUrl: string } }>('/api/auth/me', { token: userToken });
  assert.equal(me.data.user.avatarUrl, '');

  const svgReject = await reqJson('/api/auth/profile', {
    method: 'PATCH',
    token: userToken,
    body: { avatarUrl: 'data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=' },
  });
  assert.equal(svgReject.status, 400);

  const validJpeg = 'data:image/jpeg;base64,/9j/4AAQSkZJRgABAQEASABIAAD/';
  const upload = await reqJson<{ user: { avatarUrl: string } }>('/api/auth/profile', {
    method: 'PATCH',
    token: userToken,
    body: { avatarUrl: validJpeg },
  });
  assert.equal(upload.status, 200);
  assert.equal(upload.data.user.avatarUrl, validJpeg);

  const remove = await reqJson<{ user: { avatarUrl: string } }>('/api/auth/profile', {
    method: 'PATCH',
    token: userToken,
    body: { avatarUrl: '' },
  });
  assert.equal(remove.status, 200);
  assert.equal(remove.data.user.avatarUrl, '');
});

test('11. Admin global query history redacts other users DP results while supporting encodedSearch', async () => {
  const hist = await reqJson<{
    items: Array<{ id: number; dpResult: unknown; sensitiveResultRedacted: boolean }>;
  }>(
    `/api/admin/queries/history?encodedSearch=${encodeURIComponent(
      Buffer.from('salary', 'utf8').toString('base64')
    )}`,
    { token: adminToken }
  );
  assert.equal(hist.status, 200);
  const found = hist.data.items.find((i) => i.id === allowedQueryId);
  assert.ok(found);
  assert.equal(found.dpResult, null);
  assert.equal(found.sensitiveResultRedacted, true);
});

test('12. Admin single and batch delete removes history while preserving epsilon and audit chain', async () => {
  const qExtra = await reqJson<{ queryId: number }>('/api/queries/submit', {
    method: 'POST',
    token: userToken,
    body: {
      queryText: "SELECT AVG(bonus) FROM employees WHERE department = 'Department B'",
      epsilonCost: 0.5,
    },
  });
  const secondId = qExtra.data.queryId;

  const delOne = await reqJson<{ ok: boolean; deletedId: number }>(
    `/api/admin/queries/${allowedQueryId}/delete`,
    { method: 'POST', token: adminToken, body: {} }
  );
  assert.equal(delOne.status, 200);
  assert.equal(delOne.data.deletedId, allowedQueryId);

  const delBatch = await reqJson<{ ok: boolean; deletedCount: number }>(
    '/api/admin/queries/delete-batch',
    { method: 'POST', token: adminToken, body: { ids: [secondId] } }
  );
  assert.equal(delBatch.status, 200);
  assert.equal(delBatch.data.deletedCount, 1);

  const budget = await reqJson<{ budget: { usedEpsilon: number } }>('/api/privacy/budget', {
    token: userToken,
  });
  assert.equal(budget.data.budget.usedEpsilon, 1.0);
  assert.equal(verifyAuditHashChain(getDb()).valid, true);
});

test('13. Only Admin can change passcodes and Server Admin Passcode rotation overrides env fallback', async () => {
  const userAttempt = await reqJson('/api/auth/change-password', {
    method: 'POST',
    token: userToken,
    body: { currentPassword: 'UserPass#2026', newPassword: 'NewUserPass#2026' },
  });
  assert.equal(userAttempt.status, 403);

  const rotate = await reqJson<{ dbPasscodeSet: boolean }>('/api/admin/settings/admin-passcode', {
    method: 'POST',
    token: adminToken,
    body: { encodedPayload: encodeB64({ newPasscode: 'RotatedServerPass#77' }) },
  });
  assert.equal(rotate.status, 200);
  assert.equal(rotate.data.dbPasscodeSet, true);

  const oldPasscodeAttempt = await reqJson('/api/auth/bootstrap', {
    method: 'POST',
    body: {
      encodedPayload: encodeB64({
        fullName: 'Second Admin',
        email: 'admin2@leaklock.dev',
        password: 'Admin2Pass#2026',
        passcode: 'InitialServerPass#99',
      }),
    },
  });
  assert.equal(oldPasscodeAttempt.status, 401);

  const newPasscodeAttempt = await reqJson<{ user: { role: string } }>('/api/auth/bootstrap', {
    method: 'POST',
    body: {
      encodedPayload: encodeB64({
        fullName: 'Second Admin',
        email: 'admin2@leaklock.dev',
        password: 'Admin2Pass#2026',
        passcode: 'RotatedServerPass#77',
      }),
    },
  });
  assert.equal(newPasscodeAttempt.status, 201);
  assert.equal(newPasscodeAttempt.data.user.role, 'Admin');
});

test('14. Analyst Forgot Password submits request to Admin queue and Admin recovers with Server Passcode', async () => {
  const reqReset = await reqJson<{ ok: boolean }>('/api/auth/request-passcode-reset', {
    method: 'POST',
    body: { email: userEmail, reason: 'Locked out during audit' },
  });
  assert.equal(reqReset.status, 200);
  assert.equal(reqReset.data.ok, true);

  const overview = await reqJson<{
    passcodeRequests: Array<{ id: number; userId: number; userEmail: string }>;
  }>('/api/admin/overview', { token: adminToken });
  const pending = overview.data.passcodeRequests.find((r) => r.userEmail === userEmail);
  assert.ok(pending);

  const setByAdmin = await reqJson<{ ok: boolean }>(
    `/api/admin/users/${pending.userId}/passcode`,
    {
      method: 'POST',
      token: adminToken,
      body: { newPasscode: 'AdminSetUser#2026' },
    }
  );
  assert.equal(setByAdmin.status, 200);

  const loginUpdated = await reqJson<{ token: string }>('/api/auth/login', {
    method: 'POST',
    body: { email: userEmail, password: 'AdminSetUser#2026' },
  });
  assert.equal(loginUpdated.status, 200);

  const recoverAdmin = await reqJson<{ ok: boolean }>('/api/auth/admin-recover-passcode', {
    method: 'POST',
    body: {
      encodedPayload: encodeB64({
        email: adminEmail,
        passcode: 'RotatedServerPass#77',
        newPassword: 'AdminRecovered#2026',
      }),
    },
  });
  assert.equal(recoverAdmin.status, 200);
  assert.equal(recoverAdmin.data.ok, true);

  const adminLogin = await reqJson<{ token: string }>('/api/auth/login', {
    method: 'POST',
    body: { email: adminEmail, password: 'AdminRecovered#2026' },
  });
  assert.equal(adminLogin.status, 200);

  const badUserReset = await reqJson('/api/auth/admin-recover-passcode', {
    method: 'POST',
    body: {
      encodedPayload: encodeB64({
        email: userEmail,
        passcode: 'WrongServerPasscode',
        newPassword: 'UserForgotReset#2026',
      }),
    },
  });
  assert.equal(badUserReset.status, 401);

  const userForgotReset = await reqJson<{ ok: boolean; role: string }>(
    '/api/auth/admin-recover-passcode',
    {
      method: 'POST',
      body: {
        encodedPayload: encodeB64({
          email: userEmail,
          passcode: 'RotatedServerPass#77',
          newPassword: 'UserForgotReset#2026',
        }),
      },
    }
  );
  assert.equal(userForgotReset.status, 200);
  assert.equal(userForgotReset.data.ok, true);
  assert.equal(userForgotReset.data.role, 'User');

  const userLoginAfterReset = await reqJson<{ token: string }>('/api/auth/login', {
    method: 'POST',
    body: { email: userEmail, password: 'UserForgotReset#2026' },
  });
  assert.equal(userLoginAfterReset.status, 200);
});
