import crypto from 'node:crypto';

let ephemeralAuditKey = null;

function getAuditKey() {
  const configured = (process.env.AUDIT_ENCRYPTION_KEY || '').trim();
  if (configured) {
    return crypto.createHash('sha256').update(configured, 'utf8').digest();
  }
  if (!ephemeralAuditKey) {
    ephemeralAuditKey = crypto.randomBytes(32);
  }
  return ephemeralAuditKey;
}

export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  return `scrypt$${salt}$${derived.toString('hex')}`;
}

export function verifyPassword(password, storedHash) {
  if (!storedHash || typeof password !== 'string') return false;
  if (!storedHash.startsWith('scrypt$')) return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3) return false;
  const [, salt, hexDigest] = parts;
  try {
    const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
    const stored = Buffer.from(hexDigest, 'hex');
    if (derived.length !== stored.length) return false;
    return crypto.timingSafeEqual(derived, stored);
  } catch {
    return false;
  }
}

export function sha256Hex(value) {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

export function hmacSha256Hex(secretSalt, value) {
  return crypto.createHmac('sha256', secretSalt).update(value, 'utf8').digest('hex');
}

export function generateRandomToken(byteLength = 32) {
  return crypto.randomBytes(byteLength).toString('hex');
}

export function encryptAuditPayload(payload) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', getAuditKey(), iv);
  const plaintext = JSON.stringify(payload ?? {});
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `aes256gcm$${iv.toString('hex')}$${tag.toString('hex')}$${encrypted.toString('hex')}`;
}

export function decryptAuditPayload(envelope) {
  if (!envelope) return null;
  const parts = envelope.split('$');
  if (parts[0] === 'aes256gcm' && parts.length === 4) {
    try {
      const iv = Buffer.from(parts[1], 'hex');
      const tag = Buffer.from(parts[2], 'hex');
      const ciphertext = Buffer.from(parts[3], 'hex');
      const decipher = crypto.createDecipheriv('aes-256-gcm', getAuditKey(), iv);
      decipher.setAuthTag(tag);
      const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
      const parsed = JSON.parse(plaintext);
      return parsed && typeof parsed === 'object' ? parsed : null;
    } catch {
      return null;
    }
  }
  if (parts[0] === 'hmacsha256' && parts.length === 3) {
    try {
      const macHex = parts[1];
      const raw = Buffer.from(parts[2], 'hex');
      const expected = crypto.createHmac('sha256', getAuditKey()).update(raw).digest('hex');
      const macBuf = Buffer.from(macHex, 'hex');
      const expBuf = Buffer.from(expected, 'hex');
      if (macBuf.length !== expBuf.length || !crypto.timingSafeEqual(macBuf, expBuf)) {
        return null;
      }
      const parsed = JSON.parse(raw.toString('utf8'));
      return parsed && typeof parsed === 'object' ? parsed : null;
    } catch {
      return null;
    }
  }
  return null;
}

let ephemeralCredentialKey = null;

function getCredentialKey() {
  const configured = (process.env.FERNET_KEY || process.env.DB_CREDENTIAL_KEY || process.env.AUDIT_ENCRYPTION_KEY || '').trim();
  if (configured) {
    return crypto.createHash('sha256').update(configured, 'utf8').digest();
  }
  if (!ephemeralCredentialKey) {
    ephemeralCredentialKey = crypto.randomBytes(32);
  }
  return ephemeralCredentialKey;
}

export function encryptBranchCredential(secretText) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', getCredentialKey(), iv);
  const encrypted = Buffer.concat([cipher.update(String(secretText || ''), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `fernetgcm$${iv.toString('hex')}$${tag.toString('hex')}$${encrypted.toString('hex')}`;
}

export function decryptBranchCredential(envelope) {
  if (!envelope || typeof envelope !== 'string') return null;
  const parts = envelope.split('$');
  if (parts[0] !== 'fernetgcm' || parts.length !== 4) return null;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', getCredentialKey(), Buffer.from(parts[1], 'hex'));
    decipher.setAuthTag(Buffer.from(parts[2], 'hex'));
    return Buffer.concat([decipher.update(Buffer.from(parts[3], 'hex')), decipher.final()]).toString('utf8');
  } catch {
    return null;
  }
}
