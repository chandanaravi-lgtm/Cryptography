import crypto from 'crypto';
import dotenv from 'dotenv';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import fs from 'fs';
import net from 'net';
import path from 'path';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';
import {
  addBlockedIp,
  checkRateLimitDb,
  clearAuthLogsDb,
  clearFailedAttemptsDb,
  clearKeysDb,
  clearVaultFilesDb,
  createKeyDb,
  createKgcVaultDb,
  createSessionDb,
  createUserDb,
  createVaultFileDb,
  deleteKeyDb,
  deleteKgcVaultDb,
  deleteOwnedFileDb,
  deleteSessionByIdDb,
  deleteSessionByTokenDb,
  deleteUserDb,
  exportBackupSnapshotDb,
  findAuthorizedUsersByEmailsDb,
  findKeyByIdDb,
  findUserByEmailDb,
  findUserByIdDb,
  getAdminReportsDb,
  getAuthorizedFilePayloadDb,
  getCleanupStatsDb,
  getPortalConfig,
  getSecurityCenterDb,
  getSessionByTokenDb,
  isIpBlocked,
  linkUserFirebaseUidDb,
  listActiveSessionsDb,
  listAllAccessibleFilesDb,
  listAllAuthLogsDb,
  listAllKeysDb,
  listAuthLogsForUserDb,
  listAuthorizedRecipientsDb,
  listBlockedIps,
  listFileDownloadLogsDb,
  listFilesSharedByMeDb,
  listFilesSharedWithMeDb,
  listKeyAccessLogsDb,
  listKeysForOwnerDb,
  listKgcVaultsDb,
  listUsersDb,
  reconstructKgcVaultDb,
  recordAuthLogDb,
  recordFailedAttemptDb,
  recordKeyAccessLogDb,
  removeBlockedIp,
  revokeFileRecipientDb,
  revokeKeyStatusDb,
  revokeUserSessionsDb,
  rotateKeyDb,
  saveClaimedAdmin,
  setAdminApprovalPolicy,
  setKpaOnlineStatusDb,
  updateSessionNameDb,
  updateUserPasswordApprovalDb,
  updateUserPasswordDb,
  updateUserProfileDb,
  updateUserStatusDb,
  verifyAuthLogsChainDb,
  type DbSession,
  type DbUser,
  type FileAccessPermission,
  type UserStatus,
} from './src/db/store.ts';
import { adminAuth } from './src/lib/firebase-admin.ts';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PORT = Number(process.env.PORT || 3000);
const SESSION_TTL_MS = 1000 * 60 * 60 * 24;
const RATE_WINDOW_MS = 1000 * 60 * 15;
const MAX_FAILED_ATTEMPTS = 5;

function uid(): string {
  return Date.now().toString(36) + crypto.randomBytes(4).toString('hex');
}

function nowStr(): string {
  return new Date().toISOString();
}

function getEnvAdmin(): { username: string; password: string } | null {
  const password = process.env.ADMIN_PASSWORD;
  if (!password || !password.trim()) {
    return null;
  }
  const username = (process.env.ADMIN_USERNAME || 'admin').trim();
  return { username, password };
}

function sha256Digest(value: string): Buffer {
  return crypto.createHash('sha256').update(value, 'utf8').digest();
}

function safeEqualStrings(a: string, b: string): boolean {
  return crypto.timingSafeEqual(sha256Digest(a), sha256Digest(b));
}

function hashPassword(password: string, saltHex: string): string {
  return crypto.scryptSync(password, saltHex, 64).toString('hex');
}

function verifyPasswordHash(password: string, saltHex: string, expectedHex: string): boolean {
  const derived = crypto.scryptSync(password, saltHex, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) {
    return false;
  }
  return crypto.timingSafeEqual(derived, expected);
}

function getClientIp(req: Request): string {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim()) {
    return forwarded.split(',')[0].trim();
  }
  return req.socket.remoteAddress || 'unknown';
}

function extractBearerToken(req: Request): string | null {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return null;
  }
  const token = header.slice(7).trim();
  return token.length > 0 ? token : null;
}

async function createSession(
  role: 'admin' | 'user',
  who: string,
  name: string,
  ip: string,
  userId?: string,
): Promise<DbSession> {
  const token = crypto.randomBytes(32).toString('hex');
  const session: DbSession = {
    id: crypto.createHash('sha256').update(token).digest('hex').slice(0, 12),
    token,
    role,
    userId: userId ?? null,
    who,
    name,
    ip,
    since: nowStr(),
    expiresAt: Date.now() + SESSION_TTL_MS,
  };
  await createSessionDb(session);
  return session;
}

async function getAuthenticatedSession(req: Request, requiredRole?: 'admin' | 'user'): Promise<DbSession | null> {
  const token = extractBearerToken(req);
  if (!token) {
    return null;
  }
  const session = await getSessionByTokenDb(token);
  if (!session) {
    return null;
  }
  if (requiredRole && session.role !== requiredRole) {
    return null;
  }
  if (session.role === 'user') {
    if (!session.userId) {
      await deleteSessionByTokenDb(token);
      return null;
    }
    const account = await findUserByIdDb(session.userId);
    if (!account || account.status !== 'authorized') {
      await deleteSessionByTokenDb(token);
      return null;
    }
  }
  return session;
}

function isValidUsername(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length >= 3 && value.trim().length <= 64;
}

function isValidPassword(value: unknown): value is string {
  return typeof value === 'string' && value.length >= 8 && value.length <= 128;
}

function isValidEmail(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim().toLowerCase();
  return trimmed.length >= 5 && trimmed.length <= 120 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed);
}

function isValidName(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length >= 2 && value.trim().length <= 80;
}

function isValidMobile(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9+\-\s()]{7,20}$/.test(value.trim());
}

function sanitizeUser(u: DbUser) {
  return {
    id: u.id,
    name: u.name,
    mobile: u.mobile,
    email: u.email,
    status: u.status,
    passwordChangeStatus: u.passwordChangeStatus,
    passwordChangeRequestedAt: u.passwordChangeRequestedAt,
    createdAt: u.createdAt,
  };
}

function sendServerError(res: Response, error: unknown, context: string): void {
  console.error(`Route error (${context}):`, error);
  const message = error instanceof Error ? error.message : 'Internal server error. Please try again.';
  res.status(500).json({ error: message });
}

async function startServer(): Promise<void> {
  const app = express();
  app.disable('x-powered-by');
  const defaultJsonParser = express.json({ limit: '100kb' });
  app.use((req: Request, res: Response, next: NextFunction) => {
    if (req.path === '/api/user/files' && req.method === 'POST') {
      next();
      return;
    }
    defaultJsonParser(req, res, next);
  });

  // =========================================================================
  // ADMIN AUTH & CONSOLE ENDPOINTS (PostgreSQL Backed)
  // =========================================================================
  app.get('/api/admin/status', async (_req: Request, res: Response) => {
    try {
      const envAdmin = getEnvAdmin();
      if (envAdmin) {
        res.json({ needsSetup: false, source: 'env' });
        return;
      }
      const config = await getPortalConfig();
      if (config.claimedAdminUsername && config.claimedAdminPasswordHash) {
        res.json({ needsSetup: false, source: 'claimed' });
        return;
      }
      res.json({ needsSetup: true, source: 'none' });
    } catch (error) {
      sendServerError(res, error, 'GET /api/admin/status');
    }
  });

  app.post('/api/admin/setup', async (req: Request, res: Response) => {
    try {
      const config = await getPortalConfig();
      if (getEnvAdmin() || (config.claimedAdminUsername && config.claimedAdminPasswordHash)) {
        res.status(409).json({ error: 'Admin account is already configured.' });
        return;
      }

      const clientIp = getClientIp(req);
      if (await isIpBlocked(clientIp)) {
        await recordAuthLogDb(uid(), 'admin-setup', 'admin', 'Blocked IP setup attempt', clientIp, nowStr());
        res.status(403).json({ error: 'Access restricted: Your IP address has been blocked.' });
        return;
      }

      const { username, password } = req.body ?? {};
      if (!isValidUsername(username)) {
        res.status(400).json({ error: 'Admin username must be between 3 and 64 characters.' });
        return;
      }
      if (!isValidPassword(password)) {
        res.status(400).json({ error: 'Admin password must be at least 8 characters long.' });
        return;
      }

      const cleanUsername = username.trim();
      const salt = crypto.randomBytes(16).toString('hex');
      const passwordHash = hashPassword(password, salt);

      await saveClaimedAdmin(cleanUsername, salt, passwordHash, new Date().toISOString());

      const session = await createSession('admin', cleanUsername, cleanUsername, clientIp);
      await recordAuthLogDb(uid(), cleanUsername, 'admin', 'Admin configured & login success', clientIp, nowStr());
      res.status(201).json({
        token: session.token,
        username: session.who,
        since: session.since,
      });
    } catch (error) {
      sendServerError(res, error, 'POST /api/admin/setup');
    }
  });

  app.post('/api/admin/login', async (req: Request, res: Response) => {
    try {
      const clientIp = getClientIp(req);
      const rawUsername = req.body?.username;
      const rawPassword = req.body?.password;
      const submittedUsername = typeof rawUsername === 'string' ? rawUsername.trim() : '';

      if (await isIpBlocked(clientIp)) {
        await recordAuthLogDb(
          uid(),
          submittedUsername || 'unknown',
          'admin',
          'Unauthorized login blocked (IP blocked)',
          clientIp,
          nowStr(),
        );
        res.status(403).json({ error: 'Access restricted: Your IP address has been blocked.' });
        return;
      }

      const rateKey = `admin:${clientIp}`;
      const limit = await checkRateLimitDb(rateKey, MAX_FAILED_ATTEMPTS);
      if (!limit.allowed) {
        await recordAuthLogDb(
          uid(),
          submittedUsername || 'unknown',
          'admin',
          'Unauthorized login blocked (rate limit)',
          clientIp,
          nowStr(),
        );
        res.status(429).json({
          error: `Too many unauthorized attempts. Please wait ${Math.ceil(limit.retryAfterSec / 60)} minute(s) and try again.`,
        });
        return;
      }

      const envAdmin = getEnvAdmin();
      const config = await getPortalConfig();
      const hasClaimed = Boolean(
        config.claimedAdminUsername && config.claimedAdminSalt && config.claimedAdminPasswordHash,
      );

      if (!envAdmin && !hasClaimed) {
        res.status(409).json({
          error: 'Admin access has not been configured yet. Complete first-run setup.',
          needsSetup: true,
        });
        return;
      }

      if (typeof rawUsername !== 'string' || typeof rawPassword !== 'string' || !submittedUsername || !rawPassword) {
        res.status(400).json({ error: 'Username and password are required.' });
        return;
      }

      let ok = false;
      let resolvedUsername = '';

      if (envAdmin) {
        const userOk = safeEqualStrings(submittedUsername, envAdmin.username);
        const passOk = safeEqualStrings(rawPassword, envAdmin.password);
        ok = userOk && passOk;
        resolvedUsername = envAdmin.username;
      } else if (
        config.claimedAdminUsername &&
        config.claimedAdminSalt &&
        config.claimedAdminPasswordHash
      ) {
        const userOk = safeEqualStrings(submittedUsername, config.claimedAdminUsername);
        const passOk = verifyPasswordHash(rawPassword, config.claimedAdminSalt, config.claimedAdminPasswordHash);
        ok = userOk && passOk;
        resolvedUsername = config.claimedAdminUsername;
      }

      if (!ok) {
        const attempts = await recordFailedAttemptDb(rateKey, RATE_WINDOW_MS);
        await recordAuthLogDb(uid(), submittedUsername, 'admin', 'Login failed (unauthorized entry)', clientIp, nowStr());
        const remaining = Math.max(0, MAX_FAILED_ATTEMPTS - attempts);
        res.status(401).json({
          error:
            remaining > 0
              ? `Access denied: Invalid credentials (${remaining} attempt${remaining === 1 ? '' : 's'} remaining).`
              : 'Access restricted: Too many failed attempts. Please wait 15 minutes.',
        });
        return;
      }

      await clearFailedAttemptsDb(rateKey);
      const session = await createSession('admin', resolvedUsername, resolvedUsername, clientIp);
      await recordAuthLogDb(uid(), resolvedUsername, 'admin', 'Login success', clientIp, nowStr());
      res.json({
        token: session.token,
        username: session.who,
        since: session.since,
      });
    } catch (error) {
      sendServerError(res, error, 'POST /api/admin/login');
    }
  });

  app.get('/api/admin/me', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'admin');
      if (!session) {
        res.status(401).json({ error: 'Admin authentication required.' });
        return;
      }
      res.json({
        role: 'admin',
        username: session.who,
        since: session.since,
      });
    } catch (error) {
      sendServerError(res, error, 'GET /api/admin/me');
    }
  });

  app.post('/api/admin/logout', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'admin');
      if (session) {
        await deleteSessionByTokenDb(session.token);
        await recordAuthLogDb(uid(), session.who, 'admin', 'Logout', getClientIp(req), nowStr());
      }
      res.json({ ok: true });
    } catch (error) {
      sendServerError(res, error, 'POST /api/admin/logout');
    }
  });

  app.get('/api/admin/users', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'admin');
      if (!session) {
        res.status(401).json({ error: 'Admin authentication required.' });
        return;
      }
      const [config, allUsers] = await Promise.all([getPortalConfig(), listUsersDb()]);
      res.json({
        requireAdminApproval: config.requireAdminApproval,
        users: allUsers.map(sanitizeUser),
      });
    } catch (error) {
      sendServerError(res, error, 'GET /api/admin/users');
    }
  });

  app.patch('/api/admin/policy', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'admin');
      if (!session) {
        res.status(401).json({ error: 'Admin authentication required.' });
        return;
      }
      if (typeof req.body?.requireAdminApproval !== 'boolean') {
        res.status(400).json({ error: 'Invalid policy setting.' });
        return;
      }
      await setAdminApprovalPolicy(req.body.requireAdminApproval);
      await recordAuthLogDb(
        uid(),
        session.who,
        'admin',
        req.body.requireAdminApproval ? 'Enabled strict user authorization' : 'Disabled manual approval gate',
        getClientIp(req),
        nowStr(),
      );
      res.json({ requireAdminApproval: req.body.requireAdminApproval });
    } catch (error) {
      sendServerError(res, error, 'PATCH /api/admin/policy');
    }
  });

  app.patch('/api/admin/users/:id/status', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'admin');
      if (!session) {
        res.status(401).json({ error: 'Admin authentication required.' });
        return;
      }
      const targetId = String(req.params.id);
      const nextStatus = req.body?.status;
      if (nextStatus !== 'authorized' && nextStatus !== 'blocked' && nextStatus !== 'pending') {
        res.status(400).json({ error: 'Invalid user status.' });
        return;
      }
      const target = await updateUserStatusDb(targetId, nextStatus);
      if (!target) {
        res.status(404).json({ error: 'User not found.' });
        return;
      }
      if (nextStatus !== 'authorized') {
        await revokeUserSessionsDb(target.id);
      }
      await recordAuthLogDb(
        uid(),
        session.who,
        'admin',
        `Set user ${target.email} status to ${nextStatus}`,
        getClientIp(req),
        nowStr(),
      );
      res.json({ user: sanitizeUser(target) });
    } catch (error) {
      sendServerError(res, error, 'PATCH /api/admin/users/:id/status');
    }
  });

  app.patch('/api/admin/users/:id/password-approval', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'admin');
      if (!session) {
        res.status(401).json({ error: 'Admin authentication required.' });
        return;
      }
      const targetId = String(req.params.id);
      const nextStatus = req.body?.status;
      if (nextStatus !== 'approved' && nextStatus !== 'none') {
        res.status(400).json({ error: 'Invalid password approval status.' });
        return;
      }
      const existing = await findUserByIdDb(targetId);
      if (!existing) {
        res.status(404).json({ error: 'User not found.' });
        return;
      }
      const updated = await updateUserPasswordApprovalDb(
        targetId,
        nextStatus,
        nextStatus === 'approved' ? existing.passwordChangeRequestedAt : null,
      );
      if (!updated) {
        res.status(404).json({ error: 'User not found.' });
        return;
      }
      await recordAuthLogDb(
        uid(),
        session.who,
        'admin',
        nextStatus === 'approved'
          ? `Approved password change for ${updated.email}`
          : `Denied password change for ${updated.email}`,
        getClientIp(req),
        nowStr(),
      );
      res.json({ user: sanitizeUser(updated) });
    } catch (error) {
      sendServerError(res, error, 'PATCH /api/admin/users/:id/password-approval');
    }
  });

  app.delete('/api/admin/users/:id', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'admin');
      if (!session) {
        res.status(401).json({ error: 'Admin authentication required.' });
        return;
      }
      const targetId = String(req.params.id);
      const removed = await deleteUserDb(targetId);
      if (!removed) {
        res.status(404).json({ error: 'User not found.' });
        return;
      }
      await revokeUserSessionsDb(removed.id);
      await recordAuthLogDb(uid(), session.who, 'admin', `Removed user ${removed.email}`, getClientIp(req), nowStr());
      res.json({ ok: true });
    } catch (error) {
      sendServerError(res, error, 'DELETE /api/admin/users/:id');
    }
  });

  app.get('/api/admin/logs', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'admin');
      if (!session) {
        res.status(401).json({ error: 'Admin authentication required.' });
        return;
      }
      const logs = await listAllAuthLogsDb();
      res.json({ logs });
    } catch (error) {
      sendServerError(res, error, 'GET /api/admin/logs');
    }
  });

  app.get('/api/admin/logs/verify', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'admin');
      if (!session) {
        res.status(401).json({ error: 'Admin authentication required.' });
        return;
      }
      const result = await verifyAuthLogsChainDb();
      res.json(result);
    } catch (error) {
      sendServerError(res, error, 'GET /api/admin/logs/verify');
    }
  });

  app.get('/api/admin/keys', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'admin');
      if (!session) {
        res.status(401).json({ error: 'Admin authentication required.' });
        return;
      }
      const allKeys = await listAllKeysDb();
      res.json({ keys: allKeys });
    } catch (error) {
      sendServerError(res, error, 'GET /api/admin/keys');
    }
  });

  app.patch('/api/admin/keys/:id/revoke', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'admin');
      if (!session) {
        res.status(401).json({ error: 'Admin authentication required.' });
        return;
      }
      const updated = await revokeKeyStatusDb(String(req.params.id), session.who, null, nowStr());
      if (!updated) {
        res.status(404).json({ error: 'Key not found.' });
        return;
      }
      await recordAuthLogDb(
        uid(),
        session.who,
        'admin',
        `Revoked key ${updated.id} (${updated.owner})`,
        getClientIp(req),
        nowStr(),
      );
      res.json({ key: updated });
    } catch (error) {
      sendServerError(res, error, 'PATCH /api/admin/keys/:id/revoke');
    }
  });

  app.delete('/api/admin/keys/:id', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'admin');
      if (!session) {
        res.status(401).json({ error: 'Admin authentication required.' });
        return;
      }
      const removed = await deleteKeyDb(String(req.params.id));
      if (!removed) {
        res.status(404).json({ error: 'Key not found.' });
        return;
      }
      res.json({ ok: true });
    } catch (error) {
      sendServerError(res, error, 'DELETE /api/admin/keys/:id');
    }
  });

  app.get('/api/admin/reports', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'admin');
      if (!session) {
        res.status(401).json({ error: 'Admin authentication required.' });
        return;
      }
      const report = await getAdminReportsDb();
      res.json(report);
    } catch (error) {
      sendServerError(res, error, 'GET /api/admin/reports');
    }
  });

  app.get('/api/admin/security-center', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'admin');
      if (!session) {
        res.status(401).json({ error: 'Admin authentication required.' });
        return;
      }
      const overview = await getSecurityCenterDb();
      res.json(overview);
    } catch (error) {
      sendServerError(res, error, 'GET /api/admin/security-center');
    }
  });

  app.get('/api/admin/backup', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'admin');
      if (!session) {
        res.status(401).json({ error: 'Admin authentication required.' });
        return;
      }
      const snapshot = await exportBackupSnapshotDb();
      res.json(snapshot);
    } catch (error) {
      sendServerError(res, error, 'GET /api/admin/backup');
    }
  });

  app.get('/api/admin/sessions', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'admin');
      if (!session) {
        res.status(401).json({ error: 'Admin authentication required.' });
        return;
      }
      const list = await listActiveSessionsDb();
      res.json({
        sessions: list.map((entry) => ({
          id: entry.id,
          username: entry.name || entry.who,
          who: entry.who,
          role: entry.role,
          since: entry.since,
          current: entry.token === session.token,
        })),
      });
    } catch (error) {
      sendServerError(res, error, 'GET /api/admin/sessions');
    }
  });

  app.delete('/api/admin/sessions/:id', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'admin');
      if (!session) {
        res.status(401).json({ error: 'Admin authentication required.' });
        return;
      }
      const { deletedToken } = await deleteSessionByIdDb(String(req.params.id));
      if (!deletedToken) {
        res.status(404).json({ error: 'Session not found.' });
        return;
      }
      res.json({ ok: true, removedCurrent: deletedToken === session.token });
    } catch (error) {
      sendServerError(res, error, 'DELETE /api/admin/sessions/:id');
    }
  });

  app.get('/api/admin/blocked-ips', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'admin');
      if (!session) {
        res.status(401).json({ error: 'Admin authentication required.' });
        return;
      }
      const list = await listBlockedIps();
      res.json({
        clientIp: getClientIp(req),
        blockedIps: list,
      });
    } catch (error) {
      sendServerError(res, error, 'GET /api/admin/blocked-ips');
    }
  });

  app.post('/api/admin/blocked-ips', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'admin');
      if (!session) {
        res.status(401).json({ error: 'Admin authentication required.' });
        return;
      }
      const rawIp = typeof req.body?.ip === 'string' ? req.body.ip.trim() : '';
      if (!rawIp || rawIp.length > 64 || net.isIP(rawIp) === 0) {
        res.status(400).json({ error: 'Enter a valid IPv4 or IPv6 address.' });
        return;
      }
      const timestamp = nowStr();
      const added = await addBlockedIp(rawIp, timestamp);
      if (!added) {
        res.status(409).json({ error: 'That IP is already blocked.' });
        return;
      }
      await recordAuthLogDb(uid(), session.who, 'admin', `Blocked IP ${rawIp}`, getClientIp(req), nowStr());
      res.status(201).json({ blockedIp: { ip: rawIp, time: timestamp } });
    } catch (error) {
      sendServerError(res, error, 'POST /api/admin/blocked-ips');
    }
  });

  app.delete('/api/admin/blocked-ips/:ip', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'admin');
      if (!session) {
        res.status(401).json({ error: 'Admin authentication required.' });
        return;
      }
      const targetIp = decodeURIComponent(String(req.params.ip));
      const removed = await removeBlockedIp(targetIp);
      if (!removed) {
        res.status(404).json({ error: 'IP not found in blocklist.' });
        return;
      }
      await recordAuthLogDb(uid(), session.who, 'admin', `Unblocked IP ${targetIp}`, getClientIp(req), nowStr());
      res.json({ ok: true });
    } catch (error) {
      sendServerError(res, error, 'DELETE /api/admin/blocked-ips/:ip');
    }
  });

  app.get('/api/admin/cleanup/stats', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'admin');
      if (!session) {
        res.status(401).json({ error: 'Admin authentication required.' });
        return;
      }
      const stats = await getCleanupStatsDb();
      res.json(stats);
    } catch (error) {
      sendServerError(res, error, 'GET /api/admin/cleanup/stats');
    }
  });

  app.post('/api/admin/cleanup', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'admin');
      if (!session) {
        res.status(401).json({ error: 'Admin authentication required.' });
        return;
      }
      const target = req.body?.target;
      if (target === 'authLogs') {
        await clearAuthLogsDb();
      } else if (target === 'keys') {
        await clearKeysDb();
      } else if (target === 'files') {
        await clearVaultFilesDb();
      } else {
        res.status(400).json({ error: 'Invalid cleanup target.' });
        return;
      }
      const stats = await getCleanupStatsDb();
      res.json({ ok: true, ...stats });
    } catch (error) {
      sendServerError(res, error, 'POST /api/admin/cleanup');
    }
  });

  // =========================================================================
  // USER AUTH & PORTAL ENDPOINTS (Strict Server-Side Verification + PostgreSQL)
  // =========================================================================
  app.get('/api/user/policy', async (_req: Request, res: Response) => {
    try {
      const config = await getPortalConfig();
      res.json({ requireAdminApproval: config.requireAdminApproval });
    } catch (error) {
      sendServerError(res, error, 'GET /api/user/policy');
    }
  });

  app.post('/api/user/register', async (req: Request, res: Response) => {
    try {
      const clientIp = getClientIp(req);
      if (await isIpBlocked(clientIp)) {
        await recordAuthLogDb(uid(), 'registration', 'user', 'Blocked IP registration attempt', clientIp, nowStr());
        res.status(403).json({ error: 'Access restricted: Your IP address has been blocked.' });
        return;
      }

      const rateKey = `register:${clientIp}`;
      const limit = await checkRateLimitDb(rateKey, MAX_FAILED_ATTEMPTS);
      if (!limit.allowed) {
        res.status(429).json({
          error: `Too many requests. Please wait ${Math.ceil(limit.retryAfterSec / 60)} minute(s) and try again.`,
        });
        return;
      }

      const { name, mobile, email, password } = req.body ?? {};
      if (!isValidName(name)) {
        res.status(400).json({ error: 'Full name must be at least 2 characters.' });
        return;
      }
      if (!isValidMobile(mobile)) {
        res.status(400).json({ error: 'Enter a valid mobile number (7-20 digits).' });
        return;
      }
      if (!isValidEmail(email)) {
        res.status(400).json({ error: 'Enter a valid email address.' });
        return;
      }
      if (!isValidPassword(password)) {
        res.status(400).json({ error: 'Password must be at least 8 characters long.' });
        return;
      }

      const cleanEmail = email.trim().toLowerCase();
      if (await findUserByEmailDb(cleanEmail)) {
        await recordFailedAttemptDb(rateKey, RATE_WINDOW_MS);
        res.status(409).json({ error: 'An account with that email already exists.' });
        return;
      }

      const config = await getPortalConfig();
      const salt = crypto.randomBytes(16).toString('hex');
      const passwordHash = hashPassword(password, salt);
      const initialStatus: UserStatus = config.requireAdminApproval ? 'pending' : 'authorized';

      await createUserDb({
        id: uid(),
        name: name.trim(),
        mobile: mobile.trim(),
        email: cleanEmail,
        salt,
        passwordHash,
        status: initialStatus,
        createdAt: nowStr(),
      });

      await recordAuthLogDb(
        uid(),
        cleanEmail,
        'user',
        initialStatus === 'pending' ? 'Registered (awaiting admin approval)' : 'Registered (authorized)',
        clientIp,
        nowStr(),
      );

      res.status(201).json({
        requiresApproval: initialStatus === 'pending',
        message:
          initialStatus === 'pending'
            ? 'Registration submitted! An administrator must authorize your account before you can log in.'
            : 'Registration successful! You can now log in.',
      });
    } catch (error) {
      sendServerError(res, error, 'POST /api/user/register');
    }
  });

  app.post('/api/user/login', async (req: Request, res: Response) => {
    try {
      const clientIp = getClientIp(req);
      const rawEmail = req.body?.email;
      const rawPassword = req.body?.password;
      const cleanEmail = typeof rawEmail === 'string' ? rawEmail.trim().toLowerCase() : '';

      if (await isIpBlocked(clientIp)) {
        await recordAuthLogDb(
          uid(),
          cleanEmail || 'unknown',
          'user',
          'Unauthorized login blocked (IP blocked)',
          clientIp,
          nowStr(),
        );
        res.status(403).json({ error: 'Access restricted: Your IP address has been blocked.' });
        return;
      }

      const rateKey = `user:${clientIp}:${cleanEmail || 'anon'}`;
      const limit = await checkRateLimitDb(rateKey, MAX_FAILED_ATTEMPTS);
      if (!limit.allowed) {
        await recordAuthLogDb(
          uid(),
          cleanEmail || 'unknown',
          'user',
          'Unauthorized login blocked (rate limit)',
          clientIp,
          nowStr(),
        );
        res.status(429).json({
          error: `Too many unauthorized attempts. Please wait ${Math.ceil(limit.retryAfterSec / 60)} minute(s) and try again.`,
        });
        return;
      }

      if (!isValidEmail(rawEmail) || typeof rawPassword !== 'string' || !rawPassword) {
        res.status(400).json({ error: 'Valid email and password are required.' });
        return;
      }

      const candidate = await findUserByEmailDb(cleanEmail);
      if (!candidate) {
        const attempts = await recordFailedAttemptDb(rateKey, RATE_WINDOW_MS);
        await recordAuthLogDb(uid(), cleanEmail, 'user', 'Login failed (unregistered account)', clientIp, nowStr());
        const remaining = Math.max(0, MAX_FAILED_ATTEMPTS - attempts);
        res.status(401).json({
          error:
            remaining > 0
              ? `Access denied: Unauthorized email or password (${remaining} attempt${remaining === 1 ? '' : 's'} remaining).`
              : 'Access restricted: Too many failed attempts. Please wait 15 minutes.',
        });
        return;
      }

      const passwordOk = verifyPasswordHash(rawPassword, candidate.salt, candidate.passwordHash);
      if (!passwordOk) {
        const attempts = await recordFailedAttemptDb(rateKey, RATE_WINDOW_MS);
        await recordAuthLogDb(uid(), cleanEmail, 'user', 'Login failed (invalid password)', clientIp, nowStr());
        const remaining = Math.max(0, MAX_FAILED_ATTEMPTS - attempts);
        res.status(401).json({
          error:
            remaining > 0
              ? `Access denied: Unauthorized email or password (${remaining} attempt${remaining === 1 ? '' : 's'} remaining).`
              : 'Access restricted: Too many failed attempts. Please wait 15 minutes.',
        });
        return;
      }

      if (candidate.status === 'pending') {
        await recordAuthLogDb(uid(), cleanEmail, 'user', 'Unauthorized login blocked (pending approval)', clientIp, nowStr());
        res.status(403).json({
          error: 'Access restricted: Your account is awaiting administrator authorization.',
        });
        return;
      }

      if (candidate.status === 'blocked') {
        await recordAuthLogDb(uid(), cleanEmail, 'user', 'Unauthorized login blocked (account suspended)', clientIp, nowStr());
        res.status(403).json({
          error: 'Access restricted: Your account has been suspended by an administrator.',
        });
        return;
      }

      await clearFailedAttemptsDb(rateKey);
      const session = await createSession('user', candidate.email, candidate.name, clientIp, candidate.id);
      await recordAuthLogDb(uid(), candidate.email, 'user', 'Login success', clientIp, nowStr());

      res.json({
        token: session.token,
        id: candidate.id,
        email: candidate.email,
        name: candidate.name,
        mobile: candidate.mobile,
        passwordChangeStatus: candidate.passwordChangeStatus,
      });
    } catch (error) {
      sendServerError(res, error, 'POST /api/user/login');
    }
  });

  app.post('/api/user/firebase-login', async (req: Request, res: Response) => {
    try {
      const clientIp = getClientIp(req);
      if (await isIpBlocked(clientIp)) {
        res.status(403).json({ error: 'Access restricted: Your IP address has been blocked.' });
        return;
      }
      const idToken = typeof req.body?.idToken === 'string' ? req.body.idToken.trim() : '';
      if (!idToken) {
        res.status(400).json({ error: 'Firebase ID token is required.' });
        return;
      }
      const decoded = await adminAuth.verifyIdToken(idToken);
      const cleanEmail = (decoded.email || '').trim().toLowerCase();
      if (!cleanEmail) {
        res.status(400).json({ error: 'Verified account email missing.' });
        return;
      }
      const account = await findUserByEmailDb(cleanEmail);
      if (!account) {
        res.status(403).json({ error: 'Account is not registered in this portal.' });
        return;
      }
      if (!account.uid) {
        await linkUserFirebaseUidDb(account.id, decoded.uid);
      }
      if (account.status !== 'authorized') {
        res.status(403).json({ error: 'Access restricted: Account requires administrator authorization.' });
        return;
      }
      const session = await createSession('user', account.email, account.name, clientIp, account.id);
      await recordAuthLogDb(uid(), account.email, 'user', 'Login success', clientIp, nowStr());
      res.json({
        token: session.token,
        id: account.id,
        email: account.email,
        name: account.name,
        mobile: account.mobile,
        passwordChangeStatus: account.passwordChangeStatus,
      });
    } catch (error) {
      sendServerError(res, error, 'POST /api/user/firebase-login');
    }
  });

  // Forgot-password check / approval request (requires admin approval before changing password)
  app.post('/api/user/forgot-password/status', async (req: Request, res: Response) => {
    try {
      const clientIp = getClientIp(req);
      const cleanEmail = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
      const mobile = req.body?.mobile;

      if (await isIpBlocked(clientIp)) {
        res.status(403).json({ error: 'Access restricted: Your IP address has been blocked.' });
        return;
      }

      const rateKey = `reset:${clientIp}`;
      const limit = await checkRateLimitDb(rateKey, MAX_FAILED_ATTEMPTS);
      if (!limit.allowed) {
        res.status(429).json({
          error: `Too many reset attempts. Please wait ${Math.ceil(limit.retryAfterSec / 60)} minute(s).`,
        });
        return;
      }

      if (!isValidEmail(cleanEmail) || !isValidMobile(mobile)) {
        res.status(400).json({ error: 'Enter your registered email and registered mobile number.' });
        return;
      }

      const user = await findUserByEmailDb(cleanEmail);
      if (!user || !safeEqualStrings(mobile.trim(), user.mobile)) {
        await recordFailedAttemptDb(rateKey, RATE_WINDOW_MS);
        res.status(403).json({ error: 'Access denied: Email and registered mobile number do not match.' });
        return;
      }

      if (user.status === 'blocked') {
        res.status(403).json({ error: 'Access restricted: This account has been suspended by an administrator.' });
        return;
      }

      await clearFailedAttemptsDb(rateKey);
      res.json({ passwordChangeStatus: user.passwordChangeStatus });
    } catch (error) {
      sendServerError(res, error, 'POST /api/user/forgot-password/status');
    }
  });

  app.post('/api/user/forgot-password/request', async (req: Request, res: Response) => {
    try {
      const clientIp = getClientIp(req);
      const cleanEmail = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
      const mobile = req.body?.mobile;

      if (await isIpBlocked(clientIp)) {
        res.status(403).json({ error: 'Access restricted: Your IP address has been blocked.' });
        return;
      }

      const rateKey = `reset:${clientIp}`;
      const limit = await checkRateLimitDb(rateKey, MAX_FAILED_ATTEMPTS);
      if (!limit.allowed) {
        res.status(429).json({
          error: `Too many reset attempts. Please wait ${Math.ceil(limit.retryAfterSec / 60)} minute(s).`,
        });
        return;
      }

      if (!isValidEmail(cleanEmail) || !isValidMobile(mobile)) {
        res.status(400).json({ error: 'Provide your registered email and registered mobile number.' });
        return;
      }

      const user = await findUserByEmailDb(cleanEmail);
      if (!user || !safeEqualStrings(mobile.trim(), user.mobile)) {
        await recordFailedAttemptDb(rateKey, RATE_WINDOW_MS);
        await recordAuthLogDb(uid(), cleanEmail || 'unknown', 'user', 'Password reset denied (verification failed)', clientIp, nowStr());
        res.status(403).json({ error: 'Access denied: Email and registered mobile number do not match.' });
        return;
      }

      if (user.status === 'blocked') {
        res.status(403).json({ error: 'Access restricted: This account has been suspended by an administrator.' });
        return;
      }

      await clearFailedAttemptsDb(rateKey);
      if (user.passwordChangeStatus !== 'approved') {
        await updateUserPasswordApprovalDb(user.id, 'pending', nowStr());
        await recordAuthLogDb(uid(), user.email, 'user', 'Password change approval requested', clientIp, nowStr());
        res.json({
          passwordChangeStatus: 'pending',
          message: 'Password change request submitted! Wait for admin approval before setting a new password.',
        });
        return;
      }

      res.json({
        passwordChangeStatus: 'approved',
        message: 'Admin already approved your request. Enter your new password below.',
      });
    } catch (error) {
      sendServerError(res, error, 'POST /api/user/forgot-password/request');
    }
  });

  app.post('/api/user/forgot-password', async (req: Request, res: Response) => {
    try {
      const clientIp = getClientIp(req);
      const cleanEmail = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';

      if (await isIpBlocked(clientIp)) {
        await recordAuthLogDb(uid(), cleanEmail || 'unknown', 'user', 'Blocked IP password reset attempt', clientIp, nowStr());
        res.status(403).json({ error: 'Access restricted: Your IP address has been blocked.' });
        return;
      }

      const rateKey = `reset:${clientIp}`;
      const limit = await checkRateLimitDb(rateKey, MAX_FAILED_ATTEMPTS);
      if (!limit.allowed) {
        res.status(429).json({
          error: `Too many reset attempts. Please wait ${Math.ceil(limit.retryAfterSec / 60)} minute(s).`,
        });
        return;
      }

      const { mobile, password } = req.body ?? {};
      if (!isValidEmail(cleanEmail) || !isValidMobile(mobile) || !isValidPassword(password)) {
        res.status(400).json({
          error: 'Provide your registered email, registered mobile number, and a new password (min 8 characters).',
        });
        return;
      }

      const user = await findUserByEmailDb(cleanEmail);
      if (!user || !safeEqualStrings(mobile.trim(), user.mobile)) {
        await recordFailedAttemptDb(rateKey, RATE_WINDOW_MS);
        await recordAuthLogDb(uid(), cleanEmail || 'unknown', 'user', 'Password reset denied (verification failed)', clientIp, nowStr());
        res.status(403).json({ error: 'Access denied: Email and registered mobile number do not match.' });
        return;
      }

      if (user.status === 'blocked') {
        res.status(403).json({ error: 'Access restricted: This account has been suspended by an administrator.' });
        return;
      }

      if (user.passwordChangeStatus !== 'approved') {
        res.status(403).json({
          error: 'Admin approval is required before changing your password.',
          passwordChangeStatus: user.passwordChangeStatus,
        });
        return;
      }

      await clearFailedAttemptsDb(rateKey);
      const salt = crypto.randomBytes(16).toString('hex');
      const passwordHash = hashPassword(password, salt);
      await updateUserPasswordDb(user.id, salt, passwordHash);
      await revokeUserSessionsDb(user.id);
      await recordAuthLogDb(uid(), user.email, 'user', 'Password changed (admin-approved)', clientIp, nowStr());

      res.json({ ok: true, message: 'Password updated! You can now log in with your new password.' });
    } catch (error) {
      sendServerError(res, error, 'POST /api/user/forgot-password');
    }
  });

  app.get('/api/user/me', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session || !session.userId) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const account = await findUserByIdDb(session.userId);
      if (!account) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      res.json({
        role: 'user',
        id: account.id,
        email: account.email,
        name: account.name,
        mobile: account.mobile,
        passwordChangeStatus: account.passwordChangeStatus,
        passwordChangeRequestedAt: account.passwordChangeRequestedAt,
      });
    } catch (error) {
      sendServerError(res, error, 'GET /api/user/me');
    }
  });

  app.post('/api/user/password-change/request', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session || !session.userId) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const account = await findUserByIdDb(session.userId);
      if (!account) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      if (account.passwordChangeStatus === 'approved') {
        res.json({
          passwordChangeStatus: 'approved',
          message: 'Your password change is already approved by the administrator.',
        });
        return;
      }
      await updateUserPasswordApprovalDb(account.id, 'pending', nowStr());
      await recordAuthLogDb(uid(), account.email, 'user', 'Password change approval requested', getClientIp(req), nowStr());
      res.json({
        passwordChangeStatus: 'pending',
        message: 'Password change request submitted! Wait for administrator approval.',
      });
    } catch (error) {
      sendServerError(res, error, 'POST /api/user/password-change/request');
    }
  });

  app.post('/api/user/password-change/complete', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session || !session.userId) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const account = await findUserByIdDb(session.userId);
      if (!account) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      if (account.passwordChangeStatus !== 'approved') {
        res.status(403).json({
          error: 'Administrator approval is required before changing your password.',
        });
        return;
      }
      const { currentPassword, newPassword } = req.body ?? {};
      if (typeof currentPassword !== 'string' || !currentPassword || !isValidPassword(newPassword)) {
        res.status(400).json({ error: 'Enter your current password and a new password (min 8 characters).' });
        return;
      }
      if (!verifyPasswordHash(currentPassword, account.salt, account.passwordHash)) {
        res.status(401).json({ error: 'Current password is incorrect.' });
        return;
      }
      const salt = crypto.randomBytes(16).toString('hex');
      const passwordHash = hashPassword(newPassword, salt);
      await updateUserPasswordDb(account.id, salt, passwordHash);
      await revokeUserSessionsDb(account.id);
      await recordAuthLogDb(uid(), account.email, 'user', 'Password changed (admin-approved)', getClientIp(req), nowStr());
      res.json({
        ok: true,
        message: 'Password updated! Please log in with your new password.',
      });
    } catch (error) {
      sendServerError(res, error, 'POST /api/user/password-change/complete');
    }
  });

  app.patch('/api/user/profile', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session || !session.userId) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const account = await findUserByIdDb(session.userId);
      if (!account) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const { name, mobile } = req.body ?? {};
      if (!isValidName(name) || !isValidMobile(mobile)) {
        res.status(400).json({ error: 'Valid full name and mobile number are required.' });
        return;
      }
      const cleanName = name.trim();
      const cleanMobile = mobile.trim();
      await updateUserProfileDb(account.id, cleanName, cleanMobile);
      await updateSessionNameDb(account.id, cleanName);
      res.json({ name: cleanName, mobile: cleanMobile });
    } catch (error) {
      sendServerError(res, error, 'PATCH /api/user/profile');
    }
  });

  app.post('/api/user/logout', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (session) {
        await deleteSessionByTokenDb(session.token);
        await recordAuthLogDb(uid(), session.who, 'user', 'Logout', getClientIp(req), nowStr());
      }
      res.json({ ok: true });
    } catch (error) {
      sendServerError(res, error, 'POST /api/user/logout');
    }
  });

  app.get('/api/user/keys', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const mine = await listKeysForOwnerDb(session.who);
      res.json({ keys: mine });
    } catch (error) {
      sendServerError(res, error, 'GET /api/user/keys');
    }
  });

  app.post('/api/user/keys', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const keyHex = typeof req.body?.key === 'string' ? req.body.key.trim() : '';
      const algo = typeof req.body?.algo === 'string' ? req.body.algo.trim() : 'AES-256-GCM';
      if (!/^[a-fA-F0-9]{32,128}$/.test(keyHex)) {
        res.status(400).json({ error: 'Invalid key payload.' });
        return;
      }
      const rawDays = req.body?.expiresInDays;
      let expiresAt: string | null = null;
      if (typeof rawDays === 'number' && Number.isFinite(rawDays) && rawDays > 0 && rawDays <= 3650) {
        expiresAt = new Date(Date.now() + rawDays * 24 * 60 * 60 * 1000).toISOString();
      }
      const record = await createKeyDb({
        id: uid(),
        owner: session.who,
        key: keyHex,
        algo: algo.slice(0, 32),
        expiresAt,
        time: nowStr(),
      });
      res.status(201).json({ key: record });
    } catch (error) {
      sendServerError(res, error, 'POST /api/user/keys');
    }
  });

  app.post('/api/user/keys/:id/rotate', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const suppliedKey = typeof req.body?.key === 'string' ? req.body.key.trim() : '';
      const newKeyHex = suppliedKey
        ? suppliedKey
        : crypto.randomBytes(32).toString('hex');
      if (!/^[a-fA-F0-9]{32,128}$/.test(newKeyHex)) {
        res.status(400).json({ error: 'Invalid replacement key payload.' });
        return;
      }
      const rawDays = req.body?.expiresInDays;
      let expiresAt: string | null = null;
      if (typeof rawDays === 'number' && Number.isFinite(rawDays) && rawDays > 0 && rawDays <= 3650) {
        expiresAt = new Date(Date.now() + rawDays * 24 * 60 * 60 * 1000).toISOString();
      }
      const rotated = await rotateKeyDb(String(req.params.id), session.who, newKeyHex, expiresAt, nowStr());
      if (!rotated) {
        res.status(404).json({ error: 'Active key not found or cannot be rotated.' });
        return;
      }
      res.status(201).json({ key: rotated });
    } catch (error) {
      sendServerError(res, error, 'POST /api/user/keys/:id/rotate');
    }
  });

  app.patch('/api/user/keys/:id/revoke', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const revoked = await revokeKeyStatusDb(String(req.params.id), session.who, session.who, nowStr());
      if (!revoked) {
        res.status(404).json({ error: 'Key not found or you do not own it.' });
        return;
      }
      res.json({ key: revoked });
    } catch (error) {
      sendServerError(res, error, 'PATCH /api/user/keys/:id/revoke');
    }
  });

  app.get('/api/user/keys/:id/validate', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const record = await findKeyByIdDb(String(req.params.id));
      if (!record || record.owner !== session.who) {
        res.status(404).json({ error: 'Key not found.' });
        return;
      }
      const expired = Boolean(record.expiresAt && !Number.isNaN(new Date(record.expiresAt).getTime()) && Date.now() > new Date(record.expiresAt).getTime());
      const valid = record.status === 'active' && !expired;
      const reason =
        record.status === 'revoked'
          ? 'Key has been revoked.'
          : record.status === 'rotated'
            ? 'Key was superseded via rotation.'
            : expired
              ? 'Key has expired.'
              : 'Key is active, unrevoked, and within validity window.';
      await recordKeyAccessLogDb(record.id, record.owner, session.who, 'validated', reason, nowStr());
      res.json({ valid, status: record.status, expired, reason, key: record });
    } catch (error) {
      sendServerError(res, error, 'GET /api/user/keys/:id/validate');
    }
  });

  app.get('/api/user/key-logs', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const logs = await listKeyAccessLogsDb(session.who);
      res.json({ logs });
    } catch (error) {
      sendServerError(res, error, 'GET /api/user/key-logs');
    }
  });

  // =========================================================================
  // KGC, KPA & SHAMIR SECRET SHARING VAULT ROUTES
  // =========================================================================
  app.get('/api/user/kgc/vaults', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const vaults = await listKgcVaultsDb(session.who);
      res.json({ vaults });
    } catch (error) {
      sendServerError(res, error, 'GET /api/user/kgc/vaults');
    }
  });

  app.post('/api/user/kgc/vaults', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const label = typeof req.body?.label === 'string' ? req.body.label.trim() : '';
      const threshold = Number(req.body?.threshold ?? 3);
      const totalShares = Number(req.body?.totalShares ?? 6);
      const rawSecret = typeof req.body?.secretHex === 'string' ? req.body.secretHex.trim().toLowerCase() : '';
      const secretHex = rawSecret || crypto.randomBytes(32).toString('hex');

      if (!label || label.length > 80) {
        res.status(400).json({ error: 'Enter a KGC key label (1-80 characters).' });
        return;
      }
      if (!Number.isInteger(totalShares) || totalShares < 2 || totalShares > 6) {
        res.status(400).json({ error: 'Total KPA authorities must be between 2 and 6.' });
        return;
      }
      if (!Number.isInteger(threshold) || threshold < 2 || threshold > totalShares) {
        res.status(400).json({ error: `Threshold t must be between 2 and ${totalShares}.` });
        return;
      }
      if (!/^[a-f0-9]{16,128}$/.test(secretHex) || secretHex.length % 2 !== 0) {
        res.status(400).json({ error: 'Secret key must be even-length hex (16-128 hex characters).' });
        return;
      }

      const vault = await createKgcVaultDb({
        owner: session.who,
        label,
        secretHex,
        threshold,
        totalShares,
        time: nowStr(),
      });
      await recordAuthLogDb(
        uid(),
        session.who,
        'user',
        `KGC split secret "${label}" (${threshold}-of-${totalShares} KPAs)`,
        getClientIp(req),
        nowStr(),
      );
      res.status(201).json({ vault, originalSecretHex: secretHex });
    } catch (error) {
      sendServerError(res, error, 'POST /api/user/kgc/vaults');
    }
  });

  app.patch('/api/user/kgc/vaults/:id/kpa/:index', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const shareIndex = Number(req.params.index);
      const online = req.body?.online;
      if (!Number.isInteger(shareIndex) || typeof online !== 'boolean') {
        res.status(400).json({ error: 'Valid KPA index and online boolean required.' });
        return;
      }
      const vault = await setKpaOnlineStatusDb(String(req.params.id), session.who, shareIndex, online);
      if (!vault) {
        res.status(404).json({ error: 'KGC vault not found.' });
        return;
      }
      res.json({ vault });
    } catch (error) {
      sendServerError(res, error, 'PATCH /api/user/kgc/vaults/:id/kpa/:index');
    }
  });

  app.post('/api/user/kgc/vaults/:id/reconstruct', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const rawShares: unknown[] | undefined = Array.isArray(req.body?.shares)
        ? (req.body.shares as unknown[])
        : undefined;
      const overrideShares = rawShares
        ? rawShares
            .filter(
              (s: unknown): s is { shareIndex: number; shareHex: string } =>
                Boolean(
                  s &&
                    typeof s === 'object' &&
                    typeof (s as { shareIndex?: unknown }).shareIndex === 'number' &&
                    typeof (s as { shareHex?: unknown }).shareHex === 'string',
                ),
            )
            .map((s: { shareIndex: number; shareHex: string }) => ({
              shareIndex: s.shareIndex,
              shareHex: s.shareHex,
            }))
        : undefined;

      const result = await reconstructKgcVaultDb(String(req.params.id), session.who, overrideShares, nowStr());
      if (!result) {
        res.status(404).json({ error: 'KGC vault not found.' });
        return;
      }
      if (!result.ok) {
        await recordAuthLogDb(
          uid(),
          session.who,
          'user',
          `KGC reconstruction denied: ${result.error}`,
          getClientIp(req),
          nowStr(),
        );
        res.status(409).json(result);
        return;
      }
      await recordAuthLogDb(
        uid(),
        session.who,
        'user',
        `KGC reconstructed secret (${result.usedAuthorities.join(', ')})`,
        getClientIp(req),
        nowStr(),
      );
      res.json(result);
    } catch (error) {
      sendServerError(res, error, 'POST /api/user/kgc/vaults/:id/reconstruct');
    }
  });

  app.delete('/api/user/kgc/vaults/:id', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const deleted = await deleteKgcVaultDb(String(req.params.id), session.who);
      if (!deleted) {
        res.status(404).json({ error: 'KGC vault not found.' });
        return;
      }
      res.json({ ok: true });
    } catch (error) {
      sendServerError(res, error, 'DELETE /api/user/kgc/vaults/:id');
    }
  });

  app.get('/api/user/logs', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const mine = await listAuthLogsForUserDb(session.who);
      res.json({ logs: mine });
    } catch (error) {
      sendServerError(res, error, 'GET /api/user/logs');
    }
  });

  app.post('/api/user/verify-recipient', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const rawEmail = req.body?.email;
      if (!isValidEmail(rawEmail)) {
        res.status(400).json({
          authorized: false,
          message: 'Enter a valid email address.',
        });
        return;
      }
      const cleanEmail = rawEmail.trim().toLowerCase();
      if (cleanEmail === session.who) {
        res.json({
          authorized: false,
          email: cleanEmail,
          message: 'Enter another user email (cannot share with your own account here).',
        });
        return;
      }
      const target = await findUserByEmailDb(cleanEmail);
      if (!target) {
        res.json({
          authorized: false,
          email: cleanEmail,
          message: 'Not an authorized email: no registered user found.',
        });
        return;
      }
      if (target.status === 'pending') {
        res.json({
          authorized: false,
          email: cleanEmail,
          message: 'Not authorized: this account is still pending admin authorization.',
        });
        return;
      }
      if (target.status === 'blocked') {
        res.json({
          authorized: false,
          email: cleanEmail,
          message: 'Not authorized: this account is restricted by an administrator.',
        });
        return;
      }
      res.json({
        authorized: true,
        email: target.email,
        name: target.name,
        message: `Authorized user verified (${target.name})`,
      });
    } catch (error) {
      sendServerError(res, error, 'POST /api/user/verify-recipient');
    }
  });

  app.get('/api/user/authorized-recipients', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const recipients = await listAuthorizedRecipientsDb(session.who);
      res.json({ recipients });
    } catch (error) {
      sendServerError(res, error, 'GET /api/user/authorized-recipients');
    }
  });

  app.get('/api/user/files/shared-with-me', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const files = await listFilesSharedWithMeDb(session.who);
      res.json({ files });
    } catch (error) {
      sendServerError(res, error, 'GET /api/user/files/shared-with-me');
    }
  });

  app.get('/api/user/files/shared-by-me', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const files = await listFilesSharedByMeDb(session.who);
      res.json({ files });
    } catch (error) {
      sendServerError(res, error, 'GET /api/user/files/shared-by-me');
    }
  });

  app.get('/api/user/files', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const files = await listAllAccessibleFilesDb(session.who);
      res.json({ files });
    } catch (error) {
      sendServerError(res, error, 'GET /api/user/files');
    }
  });

  app.get('/api/user/files/:id', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const isDownload = req.query.mode === 'download';
      const result = await getAuthorizedFilePayloadDb(
        String(req.params.id),
        session.who,
        isDownload,
        nowStr(),
        getClientIp(req),
      );
      if (!result) {
        res.status(404).json({ error: 'File not found or access denied.' });
        return;
      }
      if (result.deniedReason === 'expired') {
        res.status(410).json({ error: 'This shared file link has expired.' });
        return;
      }
      if (result.deniedReason === 'view_only') {
        res.status(403).json({ error: 'Access restricted: This file is shared as View Only (downloading is disabled).' });
        return;
      }
      res.json({ file: result.file });
    } catch (error) {
      sendServerError(res, error, 'GET /api/user/files/:id');
    }
  });

  app.get('/api/user/files/:id/downloads', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const logs = await listFileDownloadLogsDb(String(req.params.id), session.who);
      if (logs === null) {
        res.status(404).json({ error: 'File not found or you do not own it.' });
        return;
      }
      res.json({ logs });
    } catch (error) {
      sendServerError(res, error, 'GET /api/user/files/:id/downloads');
    }
  });

  app.post('/api/user/files', express.json({ limit: '30mb' }), async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }

      const {
        recipients,
        sharedWith,
        filename,
        mimeType,
        size,
        ivHex,
        keyHex,
        zeroKnowledge,
        wrappedKeyHex,
        keyWrapSaltHex,
        keyWrapIvHex,
        accessPermission,
        expiresAt,
        cipherLen,
        cipherBase64,
        sha256Hex,
      } = req.body ?? {};

      const rawRecipients: unknown[] = Array.isArray(recipients)
        ? recipients
        : typeof sharedWith === 'string' && sharedWith.trim()
          ? [sharedWith]
          : [];

      if (rawRecipients.length < 1 || rawRecipients.length > 5) {
        res.status(400).json({ error: 'Select between 1 and 5 authorized recipient emails.' });
        return;
      }

      const cleanedEmails: string[] = [];
      for (const item of rawRecipients) {
        if (!isValidEmail(item)) {
          res.status(400).json({ error: 'All recipients must have valid email addresses.' });
          return;
        }
        const email = item.trim().toLowerCase();
        if (email === session.who) {
          res.status(400).json({ error: 'Please enter other authorized user emails (not your own email).' });
          return;
        }
        if (!cleanedEmails.includes(email)) {
          cleanedEmails.push(email);
        }
      }

      if (cleanedEmails.length !== rawRecipients.length) {
        res.status(400).json({ error: 'Duplicate recipient emails are not allowed.' });
        return;
      }

      const authorizedMatches = await findAuthorizedUsersByEmailsDb(cleanedEmails);
      const authorizedEmailSet = new Set(authorizedMatches.map((u) => u.email));
      const unauthorizedEmail = cleanedEmails.find((email) => !authorizedEmailSet.has(email));
      if (unauthorizedEmail) {
        res.status(400).json({
          error: `Only administrator-authorized users can receive files. "${unauthorizedEmail}" is not authorized.`,
        });
        return;
      }

      const maxBytes = 20 * 1024 * 1024;
      if (typeof size !== 'number' || size < 0 || size > maxBytes) {
        res.status(400).json({ error: 'File exceeds the maximum 20 MB encrypted upload limit.' });
        return;
      }

      const isZeroKnowledge = Boolean(zeroKnowledge);
      if (
        typeof filename !== 'string' ||
        !filename.trim() ||
        typeof cipherLen !== 'number' ||
        cipherLen <= 0 ||
        typeof ivHex !== 'string' ||
        !/^[a-fA-F0-9]{24}$/.test(ivHex) ||
        typeof cipherBase64 !== 'string' ||
        !cipherBase64.length ||
        cipherBase64.length > 28 * 1024 * 1024
      ) {
        res.status(400).json({ error: 'Invalid encrypted file payload (max 20 MB).' });
        return;
      }

      if (isZeroKnowledge) {
        if (
          typeof wrappedKeyHex !== 'string' ||
          !/^[a-fA-F0-9]{64,256}$/.test(wrappedKeyHex) ||
          typeof keyWrapSaltHex !== 'string' ||
          !/^[a-fA-F0-9]{32}$/.test(keyWrapSaltHex) ||
          typeof keyWrapIvHex !== 'string' ||
          !/^[a-fA-F0-9]{24}$/.test(keyWrapIvHex)
        ) {
          res.status(400).json({ error: 'Invalid Zero-Knowledge wrapped key payload.' });
          return;
        }
      } else if (typeof keyHex !== 'string' || !/^[a-fA-F0-9]{64}$/.test(keyHex)) {
        res.status(400).json({ error: 'Invalid encryption key payload.' });
        return;
      }

      const cleanPermission: FileAccessPermission = accessPermission === 'view_only' ? 'view_only' : 'download';
      let validExpiresAt: string | null = null;
      if (typeof expiresAt === 'string' && expiresAt.trim()) {
        const parsed = new Date(expiresAt.trim());
        if (Number.isNaN(parsed.getTime()) || parsed.getTime() <= Date.now()) {
          res.status(400).json({ error: 'Share expiration time must be a valid future timestamp.' });
          return;
        }
        validExpiresAt = parsed.toISOString();
      }

      const validSha256 =
        typeof sha256Hex === 'string' && /^[a-fA-F0-9]{64}$/.test(sha256Hex) ? sha256Hex.toLowerCase() : null;

      const cleanMime =
        typeof mimeType === 'string' && mimeType.trim() ? mimeType.trim().slice(0, 120) : 'application/octet-stream';

      const created = await createVaultFileDb({
        id: uid(),
        owner: session.who,
        filename: path.basename(filename.trim()).slice(0, 180) || 'encrypted-file',
        mimeType: cleanMime,
        size,
        ivHex,
        keyHex: isZeroKnowledge ? '0'.repeat(64) : String(keyHex),
        zeroKnowledge: isZeroKnowledge,
        wrappedKeyHex: isZeroKnowledge ? String(wrappedKeyHex) : null,
        keyWrapSaltHex: isZeroKnowledge ? String(keyWrapSaltHex) : null,
        keyWrapIvHex: isZeroKnowledge ? String(keyWrapIvHex) : null,
        accessPermission: cleanPermission,
        expiresAt: validExpiresAt,
        cipherLen,
        cipherBase64,
        sha256Hex: validSha256,
        time: nowStr(),
        recipients: cleanedEmails,
      });

      res.status(201).json({ file: created });
    } catch (error) {
      sendServerError(res, error, 'POST /api/user/files');
    }
  });

  app.delete('/api/user/files/:id/recipients/:email', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const targetEmail = decodeURIComponent(String(req.params.email)).trim().toLowerCase();
      const result = await revokeFileRecipientDb(String(req.params.id), session.who, targetEmail);
      if (!result.found) {
        res.status(404).json({ error: 'Recipient access not found or you do not own this file.' });
        return;
      }
      res.json({ ok: true, remainingRecipients: result.remainingRecipients });
    } catch (error) {
      sendServerError(res, error, 'DELETE /api/user/files/:id/recipients/:email');
    }
  });

  app.delete('/api/user/files/:id', async (req: Request, res: Response) => {
    try {
      const session = await getAuthenticatedSession(req, 'user');
      if (!session) {
        res.status(401).json({ error: 'User authentication required.' });
        return;
      }
      const deleted = await deleteOwnedFileDb(String(req.params.id), session.who);
      if (!deleted) {
        res.status(404).json({ error: 'File not found or you do not own it.' });
        return;
      }
      res.json({ ok: true });
    } catch (error) {
      sendServerError(res, error, 'DELETE /api/user/files/:id');
    }
  });

  app.use((err: unknown, _req: Request, res: Response, next: NextFunction) => {
    if (err && typeof err === 'object' && 'type' in err) {
      const typed = err as { type?: string; status?: number };
      if (typed.type === 'entity.too.large') {
        res.status(413).json({ error: 'Encrypted payload exceeds the maximum 20 MB upload limit.' });
        return;
      }
      if (typed.type === 'entity.parse.failed') {
        res.status(400).json({ error: 'Invalid JSON request payload.' });
        return;
      }
    }
    next(err);
  });

  // =========================================================================
  // VITE / STATIC SPA SERVING
  // =========================================================================
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req: Request, res: Response) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`CRYPTO Portal server running on port ${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
