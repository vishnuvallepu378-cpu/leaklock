import type { NextFunction, Request, Response } from 'express';
import { getDb } from '../db.ts';
import { sha256Hex } from '../services/crypto.ts';

export interface AuthenticatedUser {
  id: number;
  email: string;
  fullName: string;
  role: 'Admin' | 'User';
  sessionId: number;
}

export interface AuthRequest extends Request {
  auth?: AuthenticatedUser;
}

export function requireAuth(req: AuthRequest, res: Response, next: NextFunction): void {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required. Sign in to continue.' });
    return;
  }

  const rawToken = header.slice('Bearer '.length).trim();
  if (!rawToken) {
    res.status(401).json({ error: 'Invalid authorization token.' });
    return;
  }

  const tokenHash = sha256Hex(rawToken);
  const db = getDb();

  const row = db
    .prepare(
      `SELECT s.id as session_id, s.expires_at, s.revoked_at,
              u.id as user_id, u.email, u.full_name, u.is_active,
              r.name as role_name
       FROM user_sessions s
       INNER JOIN users u ON u.id = s.user_id
       INNER JOIN roles r ON r.id = u.role_id
       WHERE s.token_hash = ?`
    )
    .get(tokenHash) as
    | {
        session_id: number;
        expires_at: string;
        revoked_at: string | null;
        user_id: number;
        email: string;
        full_name: string;
        is_active: number;
        role_name: 'Admin' | 'User';
      }
    | undefined;

  if (!row) {
    res.status(401).json({ error: 'Session not recognized. Please sign in again.' });
    return;
  }

  if (row.revoked_at) {
    res.status(401).json({ error: 'Session has been revoked. Please sign in again.' });
    return;
  }

  if (new Date(row.expires_at).getTime() <= Date.now()) {
    db.prepare(`UPDATE user_sessions SET revoked_at = datetime('now') WHERE id = ?`).run(row.session_id);
    res.status(401).json({ error: 'Session expired. Please sign in again.' });
    return;
  }

  if (!row.is_active) {
    res.status(403).json({ error: 'Account has been deactivated by an administrator.' });
    return;
  }

  req.auth = {
    id: row.user_id,
    email: row.email,
    fullName: row.full_name,
    role: row.role_name,
    sessionId: row.session_id,
  };

  next();
}

export function requireAdmin(req: AuthRequest, res: Response, next: NextFunction): void {
  if (!req.auth || req.auth.role !== 'Admin') {
    res.status(403).json({ error: 'Administrator privileges required for this action.' });
    return;
  }
  next();
}
