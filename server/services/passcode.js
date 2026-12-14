import crypto from 'node:crypto';
import { generateRandomToken, hmacSha256Hex, verifyPassword } from './crypto.js';

export function branchPasscodeFingerprint(db, passcode) {
  let row = db
    .prepare(`SELECT setting_value FROM system_settings WHERE setting_key = 'branch_passcode_salt'`)
    .get();

  if (!row?.setting_value) {
    const salt = generateRandomToken(32);
    db.prepare(`INSERT OR IGNORE INTO system_settings (setting_key, setting_value) VALUES ('branch_passcode_salt', ?)`).run(
      salt
    );
    row = db
      .prepare(`SELECT setting_value FROM system_settings WHERE setting_key = 'branch_passcode_salt'`)
      .get();
  }

  return hmacSha256Hex(row.setting_value, passcode.trim());
}

export function verifyServerAdminPasscode(db, passcode, branchId) {
  if (branchId != null) {
    const branchRow = db
      .prepare(`SELECT server_admin_passcode_hash FROM branches WHERE id = ?`)
      .get(branchId);

    if (branchRow?.server_admin_passcode_hash) {
      if (typeof passcode !== 'string' || !verifyPassword(passcode.trim(), branchRow.server_admin_passcode_hash)) {
        return { configured: true, valid: false, error: 'Invalid Branch Server Admin Passcode.' };
      }
      return { configured: true, valid: true };
    }
  }

  const globalRow = db
    .prepare(`SELECT setting_value FROM system_settings WHERE setting_key = 'admin_setup_passcode_hash'`)
    .get();

  if (globalRow?.setting_value) {
    if (typeof passcode !== 'string' || !verifyPassword(passcode.trim(), globalRow.setting_value)) {
      return { configured: true, valid: false, error: 'Invalid Server Admin Passcode.' };
    }
    return { configured: true, valid: true };
  }

  const envPasscode = (process.env.LEAKLOCK_ADMIN_PASSCODE || '').trim();
  if (envPasscode) {
    if (typeof passcode !== 'string') {
      return { configured: true, valid: false, error: 'Server Admin Passcode is required.' };
    }
    const candidate = Buffer.from(passcode.trim(), 'utf8');
    const expected = Buffer.from(envPasscode, 'utf8');
    if (candidate.length !== expected.length || !crypto.timingSafeEqual(candidate, expected)) {
      return { configured: true, valid: false, error: 'Invalid Server Admin Passcode.' };
    }
    return { configured: true, valid: true };
  }

  return { configured: false, valid: false };
}
