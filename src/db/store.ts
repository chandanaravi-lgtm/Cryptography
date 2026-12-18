import crypto from 'crypto';
import { and, asc, desc, eq, inArray, lt, ne, or, sql } from 'drizzle-orm';
import { computeShareDigest, reconstructSecretShamir, splitSecretShamir } from '../lib/shamir.ts';
import { db } from './index.ts';
import {
  authLogs,
  blockedIps,
  cryptoKeys,
  fileDownloadLogs,
  keyAccessLogs,
  kgcVaults,
  kpaShares,
  portalSettings,
  rateLimits,
  sessions,
  users,
  vaultFileRecipients,
  vaultFiles,
} from './schema.ts';
import { sqliteStore } from './sqlite-store.ts';

export type UserStatus = 'pending' | 'authorized' | 'blocked';
export type PasswordChangeStatus = 'none' | 'pending' | 'approved';
export type KeyStatus = 'active' | 'rotated' | 'revoked';
export type FileAccessPermission = 'download' | 'view_only';

export interface DbUser {
  id: string;
  uid: string | null;
  name: string;
  mobile: string;
  email: string;
  salt: string;
  passwordHash: string;
  status: UserStatus;
  passwordChangeStatus: PasswordChangeStatus;
  passwordChangeRequestedAt: string | null;
  createdAt: string;
}

export interface DbSession {
  token: string;
  id: string;
  role: 'admin' | 'user';
  userId: string | null;
  who: string;
  name: string;
  ip: string;
  since: string;
  expiresAt: number;
}

export interface KeySummary {
  id: string;
  owner: string;
  key: string;
  algo: string;
  status: KeyStatus;
  version: number;
  parentKeyId: string | null;
  expiresAt: string | null;
  revokedAt: string | null;
  time: string;
}

export interface KeyAccessLogSummary {
  id: string;
  keyId: string;
  owner: string;
  actor: string;
  action: string;
  detail: string;
  time: string;
}

export interface KpaShareSummary {
  id: string;
  vaultId: string;
  authorityName: string;
  shareIndex: number;
  shareHex: string;
  shareDigest: string;
  authorityOnline: boolean;
}

export interface KgcVaultSummary {
  id: string;
  owner: string;
  label: string;
  algorithm: string;
  threshold: number;
  totalShares: number;
  secretFingerprint: string;
  status: string;
  lastReconstructedAt: string | null;
  time: string;
  shares: KpaShareSummary[];
}

export interface VaultFileSummary {
  id: string;
  owner: string;
  sharedWith: string;
  sharedWithList: string[];
  filename: string;
  mimeType: string;
  size: number;
  ivHex: string;
  keyHex: string;
  zeroKnowledge: boolean;
  wrappedKeyHex: string | null;
  keyWrapSaltHex: string | null;
  keyWrapIvHex: string | null;
  accessPermission: FileAccessPermission;
  expiresAt: string | null;
  cipherLen: number;
  sha256Hex: string | null;
  downloadCount: number;
  lastDownloadedAt: string | null;
  time: string;
}

export interface VaultFileFull extends VaultFileSummary {
  cipherBase64: string;
}

function useSqliteFallback(): boolean {
  return !process.env['SQL_HOST'] || !process.env['SQL_HOST'].trim();
}

function wrapDbError(context: string, error: unknown): never {
  console.error(`Database error (${context}):`, error);
  throw new Error('Database operation failed. Please try again later.', { cause: error });
}

function uid(): string {
  return Date.now().toString(36) + crypto.randomBytes(4).toString('hex');
}

function computeAuthHash(
  prevHash: string,
  id: string,
  who: string,
  role: string,
  action: string,
  ip: string,
  time: string,
): string {
  return crypto
    .createHash('sha256')
    .update(`${prevHash}|${id}|${who}|${role}|${action}|${ip}|${time}`, 'utf8')
    .digest('hex');
}

const KPA_NAMES = ['KPA-Alpha', 'KPA-Beta', 'KPA-Gamma', 'KPA-Delta', 'KPA-Epsilon', 'KPA-Zeta'];

export async function getPortalConfig() {
  if (useSqliteFallback()) return sqliteStore().getPortalConfig();
  try {
    await db
      .insert(portalSettings)
      .values({ key: 'config', requireAdminApproval: true })
      .onConflictDoNothing({ target: portalSettings.key });

    const [row] = await db
      .select()
      .from(portalSettings)
      .where(eq(portalSettings.key, 'config'))
      .limit(1);

    return (
      row ?? {
        id: 1,
        key: 'config',
        requireAdminApproval: true,
        claimedAdminUsername: null,
        claimedAdminSalt: null,
        claimedAdminPasswordHash: null,
        claimedAt: null,
      }
    );
  } catch (error) {
    wrapDbError('getPortalConfig', error);
  }
}

export async function saveClaimedAdmin(username: string, salt: string, passwordHash: string, claimedAt: string) {
  if (useSqliteFallback()) return sqliteStore().saveClaimedAdmin(username, salt, passwordHash, claimedAt);
  try {
    await getPortalConfig();
    const updated = await db
      .update(portalSettings)
      .set({
        claimedAdminUsername: username,
        claimedAdminSalt: salt,
        claimedAdminPasswordHash: passwordHash,
        claimedAt,
      })
      .where(eq(portalSettings.key, 'config'))
      .returning();
    return updated[0];
  } catch (error) {
    wrapDbError('saveClaimedAdmin', error);
  }
}

export async function setAdminApprovalPolicy(requireAdminApproval: boolean) {
  if (useSqliteFallback()) return sqliteStore().setAdminApprovalPolicy(requireAdminApproval);
  try {
    await getPortalConfig();
    await db
      .update(portalSettings)
      .set({ requireAdminApproval })
      .where(eq(portalSettings.key, 'config'));
  } catch (error) {
    wrapDbError('setAdminApprovalPolicy', error);
  }
}

export async function isIpBlocked(ip: string): Promise<boolean> {
  if (useSqliteFallback()) return sqliteStore().isIpBlocked(ip);
  try {
    const [row] = await db.select({ ip: blockedIps.ip }).from(blockedIps).where(eq(blockedIps.ip, ip)).limit(1);
    return Boolean(row);
  } catch (error) {
    wrapDbError('isIpBlocked', error);
  }
}

export async function listBlockedIps() {
  if (useSqliteFallback()) return sqliteStore().listBlockedIps();
  try {
    return await db.select().from(blockedIps);
  } catch (error) {
    wrapDbError('listBlockedIps', error);
  }
}

export async function addBlockedIp(ip: string, time: string): Promise<boolean> {
  if (useSqliteFallback()) return sqliteStore().addBlockedIp(ip, time);
  try {
    const inserted = await db
      .insert(blockedIps)
      .values({ ip, time })
      .onConflictDoNothing({ target: blockedIps.ip })
      .returning();
    if (inserted.length === 0) return false;
    await db.delete(sessions).where(and(eq(sessions.role, 'user'), eq(sessions.ip, ip)));
    return true;
  } catch (error) {
    wrapDbError('addBlockedIp', error);
  }
}

export async function removeBlockedIp(ip: string): Promise<boolean> {
  if (useSqliteFallback()) return sqliteStore().removeBlockedIp(ip);
  try {
    const deleted = await db.delete(blockedIps).where(eq(blockedIps.ip, ip)).returning();
    return deleted.length > 0;
  } catch (error) {
    wrapDbError('removeBlockedIp', error);
  }
}

export async function checkRateLimitDb(
  bucketKey: string,
  maxAttempts: number,
): Promise<{ allowed: boolean; retryAfterSec: number }> {
  if (useSqliteFallback()) return sqliteStore().checkRateLimitDb(bucketKey, maxAttempts);
  try {
    const now = Date.now();
    const [entry] = await db.select().from(rateLimits).where(eq(rateLimits.bucketKey, bucketKey)).limit(1);
    if (!entry) return { allowed: true, retryAfterSec: 0 };
    if (now >= entry.resetAt) {
      await db.delete(rateLimits).where(eq(rateLimits.bucketKey, bucketKey));
      return { allowed: true, retryAfterSec: 0 };
    }
    if (entry.count >= maxAttempts) {
      return { allowed: false, retryAfterSec: Math.ceil((entry.resetAt - now) / 1000) };
    }
    return { allowed: true, retryAfterSec: 0 };
  } catch (error) {
    wrapDbError('checkRateLimitDb', error);
  }
}

export async function recordFailedAttemptDb(bucketKey: string, windowMs: number): Promise<number> {
  if (useSqliteFallback()) return sqliteStore().recordFailedAttemptDb(bucketKey, windowMs);
  try {
    const now = Date.now();
    const [existing] = await db.select().from(rateLimits).where(eq(rateLimits.bucketKey, bucketKey)).limit(1);
    if (!existing || now >= existing.resetAt) {
      const resetAt = now + windowMs;
      await db
        .insert(rateLimits)
        .values({ bucketKey, count: 1, resetAt })
        .onConflictDoUpdate({
          target: rateLimits.bucketKey,
          set: { count: 1, resetAt },
        });
      return 1;
    }
    const nextCount = existing.count + 1;
    await db.update(rateLimits).set({ count: nextCount }).where(eq(rateLimits.bucketKey, bucketKey));
    return nextCount;
  } catch (error) {
    wrapDbError('recordFailedAttemptDb', error);
  }
}

export async function clearFailedAttemptsDb(bucketKey: string): Promise<void> {
  if (useSqliteFallback()) return sqliteStore().clearFailedAttemptsDb(bucketKey);
  try {
    await db.delete(rateLimits).where(eq(rateLimits.bucketKey, bucketKey));
  } catch (error) {
    wrapDbError('clearFailedAttemptsDb', error);
  }
}

export async function recordAuthLogDb(
  id: string,
  who: string,
  role: 'user' | 'admin',
  action: string,
  ip: string,
  time: string,
): Promise<void> {
  if (useSqliteFallback()) return sqliteStore().recordAuthLogDb(id, who, role, action, ip, time);
  try {
    await db.transaction(async (tx) => {
      const [latest] = await tx
        .select({ entryHash: authLogs.entryHash })
        .from(authLogs)
        .orderBy(desc(authLogs.createdAt))
        .limit(1);
      const prevHash = latest?.entryHash || 'GENESIS';
      const entryHash = computeAuthHash(prevHash, id, who, role, action, ip, time);
      await tx.insert(authLogs).values({ id, who, role, action, ip, time, prevHash, entryHash });
    });
  } catch (error) {
    wrapDbError('recordAuthLogDb', error);
  }
}

export async function listAllAuthLogsDb() {
  if (useSqliteFallback()) return sqliteStore().listAllAuthLogsDb();
  try {
    return await db.select().from(authLogs).orderBy(desc(authLogs.createdAt)).limit(500);
  } catch (error) {
    wrapDbError('listAllAuthLogsDb', error);
  }
}

export async function listAuthLogsForUserDb(who: string) {
  if (useSqliteFallback()) return sqliteStore().listAuthLogsForUserDb(who);
  try {
    return await db
      .select()
      .from(authLogs)
      .where(eq(authLogs.who, who))
      .orderBy(desc(authLogs.createdAt))
      .limit(250);
  } catch (error) {
    wrapDbError('listAuthLogsForUserDb', error);
  }
}

export async function verifyAuthLogsChainDb() {
  if (useSqliteFallback()) return sqliteStore().verifyAuthLogsChainDb();
  try {
    const rows = await db.select().from(authLogs).orderBy(asc(authLogs.createdAt));
    let expectedPrev = 'GENESIS';
    let checked = 0;
    let chainedCount = 0;
    for (const r of rows) {
      checked += 1;
      if (!r.entryHash || !r.prevHash) continue;
      chainedCount += 1;
      if (r.prevHash !== expectedPrev) {
        return { valid: false, checked, chainedCount, tamperedLogId: r.id, reason: 'Chain link prevHash mismatch' };
      }
      const recomputed = computeAuthHash(r.prevHash, r.id, r.who, r.role, r.action, r.ip, r.time);
      if (recomputed !== r.entryHash) {
        return { valid: false, checked, chainedCount, tamperedLogId: r.id, reason: 'SHA-256 entry digest mismatch' };
      }
      expectedPrev = r.entryHash;
    }
    return { valid: true, checked, chainedCount, tamperedLogId: null, latestHash: expectedPrev };
  } catch (error) {
    wrapDbError('verifyAuthLogsChainDb', error);
  }
}

export async function clearAuthLogsDb(): Promise<void> {
  if (useSqliteFallback()) return sqliteStore().clearAuthLogsDb();
  try {
    await db.delete(authLogs);
  } catch (error) {
    wrapDbError('clearAuthLogsDb', error);
  }
}

export async function createSessionDb(session: DbSession): Promise<void> {
  if (useSqliteFallback()) return sqliteStore().createSessionDb(session);
  try {
    await db.delete(sessions).where(lt(sessions.expiresAt, Date.now()));
    await db.insert(sessions).values(session);
  } catch (error) {
    wrapDbError('createSessionDb', error);
  }
}

export async function getSessionByTokenDb(token: string): Promise<DbSession | null> {
  if (useSqliteFallback()) return sqliteStore().getSessionByTokenDb(token);
  try {
    const [row] = await db.select().from(sessions).where(eq(sessions.token, token)).limit(1);
    if (!row) return null;
    if (Date.now() >= row.expiresAt) {
      await db.delete(sessions).where(eq(sessions.token, token));
      return null;
    }
    return {
      ...row,
      role: row.role === 'admin' ? 'admin' : 'user',
    };
  } catch (error) {
    wrapDbError('getSessionByTokenDb', error);
  }
}

export async function deleteSessionByTokenDb(token: string): Promise<void> {
  if (useSqliteFallback()) return sqliteStore().deleteSessionByTokenDb(token);
  try {
    await db.delete(sessions).where(eq(sessions.token, token));
  } catch (error) {
    wrapDbError('deleteSessionByTokenDb', error);
  }
}

export async function revokeUserSessionsDb(userId: string): Promise<void> {
  if (useSqliteFallback()) return sqliteStore().revokeUserSessionsDb(userId);
  try {
    await db.delete(sessions).where(and(eq(sessions.role, 'user'), eq(sessions.userId, userId)));
  } catch (error) {
    wrapDbError('revokeUserSessionsDb', error);
  }
}

export async function listActiveSessionsDb(): Promise<DbSession[]> {
  if (useSqliteFallback()) return sqliteStore().listActiveSessionsDb();
  try {
    await db.delete(sessions).where(lt(sessions.expiresAt, Date.now()));
    const rows = await db.select().from(sessions);
    return rows.map((r) => ({ ...r, role: r.role === 'admin' ? 'admin' : 'user' }));
  } catch (error) {
    wrapDbError('listActiveSessionsDb', error);
  }
}

export async function deleteSessionByIdDb(id: string): Promise<{ deletedToken: string | null }> {
  if (useSqliteFallback()) return sqliteStore().deleteSessionByIdDb(id);
  try {
    const deleted = await db.delete(sessions).where(eq(sessions.id, id)).returning({ token: sessions.token });
    return { deletedToken: deleted[0]?.token ?? null };
  } catch (error) {
    wrapDbError('deleteSessionByIdDb', error);
  }
}

export async function updateSessionNameDb(userId: string, name: string): Promise<void> {
  if (useSqliteFallback()) return sqliteStore().updateSessionNameDb(userId, name);
  try {
    await db.update(sessions).set({ name }).where(and(eq(sessions.role, 'user'), eq(sessions.userId, userId)));
  } catch (error) {
    wrapDbError('updateSessionNameDb', error);
  }
}

function mapUserRow(row: typeof users.$inferSelect): DbUser {
  return {
    id: row.id,
    uid: row.uid,
    name: row.name,
    mobile: row.mobile,
    email: row.email,
    salt: row.salt,
    passwordHash: row.passwordHash,
    status: (row.status as UserStatus) || 'pending',
    passwordChangeStatus: (row.passwordChangeStatus as PasswordChangeStatus) || 'none',
    passwordChangeRequestedAt: row.passwordChangeRequestedAt,
    createdAt: row.createdAt,
  };
}

export async function listUsersDb(): Promise<DbUser[]> {
  if (useSqliteFallback()) return sqliteStore().listUsersDb();
  try {
    const rows = await db.select().from(users);
    return rows.map(mapUserRow);
  } catch (error) {
    wrapDbError('listUsersDb', error);
  }
}

export async function listAuthorizedRecipientsDb(excludeEmail: string) {
  if (useSqliteFallback()) return sqliteStore().listAuthorizedRecipientsDb(excludeEmail);
  try {
    return await db
      .select({ name: users.name, email: users.email })
      .from(users)
      .where(and(eq(users.status, 'authorized'), ne(users.email, excludeEmail)));
  } catch (error) {
    wrapDbError('listAuthorizedRecipientsDb', error);
  }
}

export async function findUserByEmailDb(email: string): Promise<DbUser | null> {
  if (useSqliteFallback()) return sqliteStore().findUserByEmailDb(email);
  try {
    const [row] = await db.select().from(users).where(eq(users.email, email)).limit(1);
    return row ? mapUserRow(row) : null;
  } catch (error) {
    wrapDbError('findUserByEmailDb', error);
  }
}

export async function findUserByIdDb(id: string): Promise<DbUser | null> {
  if (useSqliteFallback()) return sqliteStore().findUserByIdDb(id);
  try {
    const [row] = await db.select().from(users).where(eq(users.id, id)).limit(1);
    return row ? mapUserRow(row) : null;
  } catch (error) {
    wrapDbError('findUserByIdDb', error);
  }
}

export async function findAuthorizedUsersByEmailsDb(emails: string[]): Promise<DbUser[]> {
  if (useSqliteFallback()) return sqliteStore().findAuthorizedUsersByEmailsDb(emails);
  try {
    if (emails.length === 0) return [];
    const rows = await db
      .select()
      .from(users)
      .where(and(inArray(users.email, emails), eq(users.status, 'authorized')));
    return rows.map(mapUserRow);
  } catch (error) {
    wrapDbError('findAuthorizedUsersByEmailsDb', error);
  }
}

export async function createUserDb(user: {
  id: string;
  uid?: string | null;
  name: string;
  mobile: string;
  email: string;
  salt: string;
  passwordHash: string;
  status: UserStatus;
  createdAt: string;
}): Promise<DbUser> {
  if (useSqliteFallback()) return sqliteStore().createUserDb(user);
  try {
    const [row] = await db
      .insert(users)
      .values({
        id: user.id,
        uid: user.uid ?? null,
        name: user.name,
        mobile: user.mobile,
        email: user.email,
        salt: user.salt,
        passwordHash: user.passwordHash,
        status: user.status,
        passwordChangeStatus: 'none',
        passwordChangeRequestedAt: null,
        createdAt: user.createdAt,
      })
      .returning();
    return mapUserRow(row);
  } catch (error) {
    wrapDbError('createUserDb', error);
  }
}

export async function updateUserStatusDb(id: string, status: UserStatus): Promise<DbUser | null> {
  if (useSqliteFallback()) return sqliteStore().updateUserStatusDb(id, status);
  try {
    const [row] = await db.update(users).set({ status }).where(eq(users.id, id)).returning();
    return row ? mapUserRow(row) : null;
  } catch (error) {
    wrapDbError('updateUserStatusDb', error);
  }
}

export async function updateUserPasswordApprovalDb(
  id: string,
  status: PasswordChangeStatus,
  requestedAt: string | null = null,
): Promise<DbUser | null> {
  if (useSqliteFallback()) return sqliteStore().updateUserPasswordApprovalDb(id, status, requestedAt);
  try {
    const [row] = await db
      .update(users)
      .set({
        passwordChangeStatus: status,
        passwordChangeRequestedAt: requestedAt,
      })
      .where(eq(users.id, id))
      .returning();
    return row ? mapUserRow(row) : null;
  } catch (error) {
    wrapDbError('updateUserPasswordApprovalDb', error);
  }
}

export async function updateUserPasswordDb(id: string, salt: string, passwordHash: string): Promise<void> {
  if (useSqliteFallback()) return sqliteStore().updateUserPasswordDb(id, salt, passwordHash);
  try {
    await db
      .update(users)
      .set({
        salt,
        passwordHash,
        passwordChangeStatus: 'none',
        passwordChangeRequestedAt: null,
      })
      .where(eq(users.id, id));
  } catch (error) {
    wrapDbError('updateUserPasswordDb', error);
  }
}

export async function updateUserProfileDb(id: string, name: string, mobile: string): Promise<void> {
  if (useSqliteFallback()) return sqliteStore().updateUserProfileDb(id, name, mobile);
  try {
    await db.update(users).set({ name, mobile }).where(eq(users.id, id));
  } catch (error) {
    wrapDbError('updateUserProfileDb', error);
  }
}

export async function linkUserFirebaseUidDb(id: string, firebaseUid: string): Promise<void> {
  if (useSqliteFallback()) return sqliteStore().linkUserFirebaseUidDb(id, firebaseUid);
  try {
    await db.update(users).set({ uid: firebaseUid }).where(eq(users.id, id));
  } catch (error) {
    wrapDbError('linkUserFirebaseUidDb', error);
  }
}

export async function deleteUserDb(id: string): Promise<DbUser | null> {
  if (useSqliteFallback()) return sqliteStore().deleteUserDb(id);
  try {
    const [removed] = await db.delete(users).where(eq(users.id, id)).returning();
    return removed ? mapUserRow(removed) : null;
  } catch (error) {
    wrapDbError('deleteUserDb', error);
  }
}

function mapKeyRow(row: typeof cryptoKeys.$inferSelect): KeySummary {
  return {
    id: row.id,
    owner: row.owner,
    key: row.key,
    algo: row.algo,
    status: (row.status as KeyStatus) || 'active',
    version: row.version ?? 1,
    parentKeyId: row.parentKeyId ?? null,
    expiresAt: row.expiresAt ?? null,
    revokedAt: row.revokedAt ?? null,
    time: row.time,
  };
}

export async function listKeysForOwnerDb(owner: string): Promise<KeySummary[]> {
  if (useSqliteFallback()) return sqliteStore().listKeysForOwnerDb(owner);
  try {
    const rows = await db
      .select()
      .from(cryptoKeys)
      .where(eq(cryptoKeys.owner, owner))
      .orderBy(desc(cryptoKeys.createdAt));
    return rows.map(mapKeyRow);
  } catch (error) {
    wrapDbError('listKeysForOwnerDb', error);
  }
}

export async function listAllKeysDb(): Promise<KeySummary[]> {
  if (useSqliteFallback()) return sqliteStore().listAllKeysDb();
  try {
    const rows = await db.select().from(cryptoKeys).orderBy(desc(cryptoKeys.createdAt));
    return rows.map(mapKeyRow);
  } catch (error) {
    wrapDbError('listAllKeysDb', error);
  }
}

export async function findKeyByIdDb(id: string): Promise<KeySummary | null> {
  if (useSqliteFallback()) return sqliteStore().findKeyByIdDb(id);
  try {
    const [row] = await db.select().from(cryptoKeys).where(eq(cryptoKeys.id, id)).limit(1);
    return row ? mapKeyRow(row) : null;
  } catch (error) {
    wrapDbError('findKeyByIdDb', error);
  }
}

export async function recordKeyAccessLogDb(
  keyId: string,
  owner: string,
  actor: string,
  action: string,
  detail: string,
  time: string,
) {
  if (useSqliteFallback()) return sqliteStore().recordKeyAccessLogDb(keyId, owner, actor, action, detail, time);
  try {
    await db.insert(keyAccessLogs).values({ id: uid(), keyId, owner, actor, action, detail, time });
  } catch (error) {
    wrapDbError('recordKeyAccessLogDb', error);
  }
}

export async function listKeyAccessLogsDb(owner?: string): Promise<KeyAccessLogSummary[]> {
  if (useSqliteFallback()) return sqliteStore().listKeyAccessLogsDb(owner);
  try {
    const rows = owner
      ? await db
          .select()
          .from(keyAccessLogs)
          .where(eq(keyAccessLogs.owner, owner))
          .orderBy(desc(keyAccessLogs.createdAt))
          .limit(200)
      : await db.select().from(keyAccessLogs).orderBy(desc(keyAccessLogs.createdAt)).limit(300);
    return rows.map((r) => ({
      id: r.id,
      keyId: r.keyId,
      owner: r.owner,
      actor: r.actor,
      action: r.action,
      detail: r.detail,
      time: r.time,
    }));
  } catch (error) {
    wrapDbError('listKeyAccessLogsDb', error);
  }
}

export async function createKeyDb(record: {
  id: string;
  owner: string;
  key: string;
  algo: string;
  time: string;
  expiresAt?: string | null;
  version?: number;
  parentKeyId?: string | null;
}): Promise<KeySummary> {
  if (useSqliteFallback()) return sqliteStore().createKeyDb(record);
  try {
    const [row] = await db
      .insert(cryptoKeys)
      .values({
        id: record.id,
        owner: record.owner,
        key: record.key,
        algo: record.algo,
        status: 'active',
        version: record.version ?? 1,
        parentKeyId: record.parentKeyId ?? null,
        expiresAt: record.expiresAt ?? null,
        revokedAt: null,
        time: record.time,
      })
      .returning();
    await recordKeyAccessLogDb(
      record.id,
      record.owner,
      record.owner,
      'generated',
      `Generated ${record.algo} v${record.version ?? 1}`,
      record.time,
    );
    return mapKeyRow(row);
  } catch (error) {
    wrapDbError('createKeyDb', error);
  }
}

export async function rotateKeyDb(
  oldKeyId: string,
  ownerEmail: string,
  newKeyHex: string,
  expiresAt: string | null,
  time: string,
): Promise<KeySummary | null> {
  if (useSqliteFallback()) return sqliteStore().rotateKeyDb(oldKeyId, ownerEmail, newKeyHex, expiresAt, time);
  try {
    const oldKey = await findKeyByIdDb(oldKeyId);
    if (!oldKey || oldKey.owner !== ownerEmail || oldKey.status !== 'active') return null;
    const nextVersion = (oldKey.version ?? 1) + 1;
    const newId = uid();
    await db.update(cryptoKeys).set({ status: 'rotated' }).where(eq(cryptoKeys.id, oldKey.id));
    const [newRow] = await db
      .insert(cryptoKeys)
      .values({
        id: newId,
        owner: ownerEmail,
        key: newKeyHex,
        algo: oldKey.algo,
        status: 'active',
        version: nextVersion,
        parentKeyId: oldKey.id,
        expiresAt,
        revokedAt: null,
        time,
      })
      .returning();
    await recordKeyAccessLogDb(oldKey.id, ownerEmail, ownerEmail, 'rotated', `Rotated to ${newId} (v${nextVersion})`, time);
    await recordKeyAccessLogDb(newId, ownerEmail, ownerEmail, 'generated', `Issued via rotation from ${oldKey.id}`, time);
    return mapKeyRow(newRow);
  } catch (error) {
    wrapDbError('rotateKeyDb', error);
  }
}

export async function revokeKeyStatusDb(
  keyId: string,
  actorEmail: string,
  ownerOnlyEmail: string | null,
  time: string,
): Promise<KeySummary | null> {
  if (useSqliteFallback()) return sqliteStore().revokeKeyStatusDb(keyId, actorEmail, ownerOnlyEmail, time);
  try {
    const existing = await findKeyByIdDb(keyId);
    if (!existing) return null;
    if (ownerOnlyEmail && existing.owner !== ownerOnlyEmail) return null;
    const [updated] = await db
      .update(cryptoKeys)
      .set({ status: 'revoked', revokedAt: time })
      .where(eq(cryptoKeys.id, keyId))
      .returning();
    await recordKeyAccessLogDb(keyId, existing.owner, actorEmail, 'revoked', `Revoked by ${actorEmail}`, time);
    return updated ? mapKeyRow(updated) : null;
  } catch (error) {
    wrapDbError('revokeKeyStatusDb', error);
  }
}

export async function deleteKeyDb(id: string): Promise<boolean> {
  if (useSqliteFallback()) return sqliteStore().deleteKeyDb(id);
  try {
    const deleted = await db.delete(cryptoKeys).where(eq(cryptoKeys.id, id)).returning({ id: cryptoKeys.id });
    return deleted.length > 0;
  } catch (error) {
    wrapDbError('deleteKeyDb', error);
  }
}

export async function clearKeysDb(): Promise<void> {
  if (useSqliteFallback()) return sqliteStore().clearKeysDb();
  try {
    await db.delete(cryptoKeys);
    await db.delete(keyAccessLogs);
  } catch (error) {
    wrapDbError('clearKeysDb', error);
  }
}

export async function createVaultFileDb(input: {
  id: string;
  owner: string;
  filename: string;
  mimeType: string;
  size: number;
  ivHex: string;
  keyHex: string;
  zeroKnowledge?: boolean;
  wrappedKeyHex?: string | null;
  keyWrapSaltHex?: string | null;
  keyWrapIvHex?: string | null;
  accessPermission?: FileAccessPermission;
  expiresAt?: string | null;
  cipherLen: number;
  cipherBase64: string;
  sha256Hex: string | null;
  time: string;
  recipients: string[];
}): Promise<VaultFileSummary> {
  if (useSqliteFallback()) return sqliteStore().createVaultFileDb(input);
  try {
    const isZk = Boolean(input.zeroKnowledge);
    const storedKeyHex = isZk ? '0'.repeat(64) : input.keyHex;
    return await db.transaction(async (tx) => {
      const [fileRow] = await tx
        .insert(vaultFiles)
        .values({
          id: input.id,
          owner: input.owner,
          filename: input.filename,
          mimeType: input.mimeType,
          size: input.size,
          ivHex: input.ivHex,
          keyHex: storedKeyHex,
          zeroKnowledge: isZk,
          wrappedKeyHex: input.wrappedKeyHex ?? null,
          keyWrapSaltHex: input.keyWrapSaltHex ?? null,
          keyWrapIvHex: input.keyWrapIvHex ?? null,
          accessPermission: input.accessPermission ?? 'download',
          expiresAt: input.expiresAt ?? null,
          cipherLen: input.cipherLen,
          cipherBase64: input.cipherBase64,
          sha256Hex: input.sha256Hex,
          downloadCount: 0,
          lastDownloadedAt: null,
          time: input.time,
        })
        .returning();

      await tx.insert(vaultFileRecipients).values(
        input.recipients.map((recipientEmail) => ({
          fileId: fileRow.id,
          recipientEmail,
        })),
      );

      return {
        id: fileRow.id,
        owner: fileRow.owner,
        sharedWith: input.recipients.join(', '),
        sharedWithList: input.recipients,
        filename: fileRow.filename,
        mimeType: fileRow.mimeType,
        size: fileRow.size,
        ivHex: fileRow.ivHex,
        keyHex: fileRow.keyHex,
        zeroKnowledge: fileRow.zeroKnowledge,
        wrappedKeyHex: fileRow.wrappedKeyHex,
        keyWrapSaltHex: fileRow.keyWrapSaltHex,
        keyWrapIvHex: fileRow.keyWrapIvHex,
        accessPermission: (fileRow.accessPermission as FileAccessPermission) || 'download',
        expiresAt: fileRow.expiresAt,
        cipherLen: fileRow.cipherLen,
        sha256Hex: fileRow.sha256Hex,
        downloadCount: fileRow.downloadCount,
        lastDownloadedAt: fileRow.lastDownloadedAt,
        time: fileRow.time,
      };
    });
  } catch (error) {
    wrapDbError('createVaultFileDb', error);
  }
}

export async function listFilesSharedWithMeDb(recipientEmail: string): Promise<VaultFileSummary[]> {
  if (useSqliteFallback()) return sqliteStore().listFilesSharedWithMeDb(recipientEmail);
  try {
    const rows = await db
      .select({
        id: vaultFiles.id,
        owner: vaultFiles.owner,
        filename: vaultFiles.filename,
        mimeType: vaultFiles.mimeType,
        size: vaultFiles.size,
        ivHex: vaultFiles.ivHex,
        keyHex: vaultFiles.keyHex,
        zeroKnowledge: vaultFiles.zeroKnowledge,
        wrappedKeyHex: vaultFiles.wrappedKeyHex,
        keyWrapSaltHex: vaultFiles.keyWrapSaltHex,
        keyWrapIvHex: vaultFiles.keyWrapIvHex,
        accessPermission: vaultFiles.accessPermission,
        expiresAt: vaultFiles.expiresAt,
        cipherLen: vaultFiles.cipherLen,
        sha256Hex: vaultFiles.sha256Hex,
        downloadCount: vaultFiles.downloadCount,
        lastDownloadedAt: vaultFiles.lastDownloadedAt,
        time: vaultFiles.time,
      })
      .from(vaultFiles)
      .innerJoin(vaultFileRecipients, eq(vaultFileRecipients.fileId, vaultFiles.id))
      .where(eq(vaultFileRecipients.recipientEmail, recipientEmail))
      .orderBy(desc(vaultFiles.createdAt));

    return rows.map((r) => ({
      ...r,
      accessPermission: (r.accessPermission as FileAccessPermission) || 'download',
      sharedWith: recipientEmail,
      sharedWithList: [recipientEmail],
    }));
  } catch (error) {
    wrapDbError('listFilesSharedWithMeDb', error);
  }
}

export async function listFilesSharedByMeDb(ownerEmail: string): Promise<VaultFileSummary[]> {
  if (useSqliteFallback()) return sqliteStore().listFilesSharedByMeDb(ownerEmail);
  try {
    const filesRows = await db
      .select({
        id: vaultFiles.id,
        owner: vaultFiles.owner,
        filename: vaultFiles.filename,
        mimeType: vaultFiles.mimeType,
        size: vaultFiles.size,
        ivHex: vaultFiles.ivHex,
        keyHex: vaultFiles.keyHex,
        zeroKnowledge: vaultFiles.zeroKnowledge,
        wrappedKeyHex: vaultFiles.wrappedKeyHex,
        keyWrapSaltHex: vaultFiles.keyWrapSaltHex,
        keyWrapIvHex: vaultFiles.keyWrapIvHex,
        accessPermission: vaultFiles.accessPermission,
        expiresAt: vaultFiles.expiresAt,
        cipherLen: vaultFiles.cipherLen,
        sha256Hex: vaultFiles.sha256Hex,
        downloadCount: vaultFiles.downloadCount,
        lastDownloadedAt: vaultFiles.lastDownloadedAt,
        time: vaultFiles.time,
      })
      .from(vaultFiles)
      .where(eq(vaultFiles.owner, ownerEmail))
      .orderBy(desc(vaultFiles.createdAt));

    if (filesRows.length === 0) return [];

    const fileIds = filesRows.map((f) => f.id);
    const recipientRows = await db
      .select()
      .from(vaultFileRecipients)
      .where(inArray(vaultFileRecipients.fileId, fileIds));

    const recipientsByFile = new Map<string, string[]>();
    for (const r of recipientRows) {
      const list = recipientsByFile.get(r.fileId) ?? [];
      list.push(r.recipientEmail);
      recipientsByFile.set(r.fileId, list);
    }

    return filesRows.map((f) => {
      const list = recipientsByFile.get(f.id) ?? [];
      return {
        ...f,
        accessPermission: (f.accessPermission as FileAccessPermission) || 'download',
        sharedWith: list.join(', '),
        sharedWithList: list,
      };
    });
  } catch (error) {
    wrapDbError('listFilesSharedByMeDb', error);
  }
}

export async function listAllAccessibleFilesDb(userEmail: string): Promise<VaultFileSummary[]> {
  if (useSqliteFallback()) return sqliteStore().listAllAccessibleFilesDb(userEmail);
  try {
    const sharedWithMe = await listFilesSharedWithMeDb(userEmail);
    const sharedByMe = await listFilesSharedByMeDb(userEmail);
    const seen = new Set<string>();
    const combined: VaultFileSummary[] = [];
    for (const item of [...sharedWithMe, ...sharedByMe]) {
      if (!seen.has(item.id)) {
        seen.add(item.id);
        combined.push(item);
      }
    }
    return combined;
  } catch (error) {
    wrapDbError('listAllAccessibleFilesDb', error);
  }
}

export async function getAuthorizedFilePayloadDb(
  fileId: string,
  callerEmail: string,
  incrementDownload = false,
  downloadTime?: string,
  callerIp = 'unknown',
): Promise<{ file?: VaultFileFull; deniedReason?: 'expired' | 'view_only' } | null> {
  if (useSqliteFallback()) {
    return sqliteStore().getAuthorizedFilePayloadDb(fileId, callerEmail, incrementDownload, downloadTime, callerIp);
  }
  try {
    const [fileRow] = await db.select().from(vaultFiles).where(eq(vaultFiles.id, fileId)).limit(1);
    if (!fileRow) return null;

    const recipientRows = await db
      .select()
      .from(vaultFileRecipients)
      .where(eq(vaultFileRecipients.fileId, fileId));

    const recipientEmails = recipientRows.map((r) => r.recipientEmail);
    const isOwner = fileRow.owner === callerEmail;
    const isRecipient = recipientEmails.includes(callerEmail);

    if (!isOwner && !isRecipient) {
      return null;
    }

    if (fileRow.expiresAt && !isOwner) {
      const expMs = new Date(fileRow.expiresAt).getTime();
      if (!Number.isNaN(expMs) && Date.now() > expMs) {
        return { deniedReason: 'expired' };
      }
    }

    const permission = (fileRow.accessPermission as FileAccessPermission) || 'download';
    if (incrementDownload && permission === 'view_only' && !isOwner) {
      return { deniedReason: 'view_only' };
    }

    if (downloadTime) {
      await db.insert(fileDownloadLogs).values({
        id: uid(),
        fileId,
        downloaderEmail: callerEmail,
        action: incrementDownload ? 'download' : 'review',
        ip: callerIp,
        time: downloadTime,
      });
    }

    let downloadCount = fileRow.downloadCount;
    let lastDownloadedAt = fileRow.lastDownloadedAt;
    if (incrementDownload && downloadTime) {
      const [updated] = await db
        .update(vaultFiles)
        .set({
          downloadCount: sql`${vaultFiles.downloadCount} + 1`,
          lastDownloadedAt: downloadTime,
        })
        .where(eq(vaultFiles.id, fileId))
        .returning({
          downloadCount: vaultFiles.downloadCount,
          lastDownloadedAt: vaultFiles.lastDownloadedAt,
        });
      if (updated) {
        downloadCount = updated.downloadCount;
        lastDownloadedAt = updated.lastDownloadedAt;
      }
    }

    const visibleRecipients = isOwner ? recipientEmails : [callerEmail];
    return {
      file: {
        id: fileRow.id,
        owner: fileRow.owner,
        sharedWith: visibleRecipients.join(', '),
        sharedWithList: visibleRecipients,
        filename: fileRow.filename,
        mimeType: fileRow.mimeType,
        size: fileRow.size,
        ivHex: fileRow.ivHex,
        keyHex: fileRow.keyHex,
        zeroKnowledge: fileRow.zeroKnowledge,
        wrappedKeyHex: fileRow.wrappedKeyHex,
        keyWrapSaltHex: fileRow.keyWrapSaltHex,
        keyWrapIvHex: fileRow.keyWrapIvHex,
        accessPermission: permission,
        expiresAt: fileRow.expiresAt,
        cipherLen: fileRow.cipherLen,
        cipherBase64: fileRow.cipherBase64,
        sha256Hex: fileRow.sha256Hex,
        downloadCount,
        lastDownloadedAt,
        time: fileRow.time,
      },
    };
  } catch (error) {
    wrapDbError('getAuthorizedFilePayloadDb', error);
  }
}

export async function listFileDownloadLogsDb(fileId: string, ownerEmail: string) {
  if (useSqliteFallback()) return sqliteStore().listFileDownloadLogsDb(fileId, ownerEmail);
  try {
    const [owned] = await db
      .select({ id: vaultFiles.id })
      .from(vaultFiles)
      .where(and(eq(vaultFiles.id, fileId), eq(vaultFiles.owner, ownerEmail)))
      .limit(1);
    if (!owned) return null;
    return await db
      .select({
        id: fileDownloadLogs.id,
        fileId: fileDownloadLogs.fileId,
        downloaderEmail: fileDownloadLogs.downloaderEmail,
        action: fileDownloadLogs.action,
        ip: fileDownloadLogs.ip,
        time: fileDownloadLogs.time,
      })
      .from(fileDownloadLogs)
      .where(eq(fileDownloadLogs.fileId, fileId))
      .orderBy(desc(fileDownloadLogs.createdAt))
      .limit(100);
  } catch (error) {
    wrapDbError('listFileDownloadLogsDb', error);
  }
}

export async function revokeFileRecipientDb(
  fileId: string,
  ownerEmail: string,
  recipientEmail: string,
): Promise<{ found: boolean; remainingRecipients: string[] }> {
  if (useSqliteFallback()) return sqliteStore().revokeFileRecipientDb(fileId, ownerEmail, recipientEmail);
  try {
    const [fileRow] = await db
      .select({ id: vaultFiles.id })
      .from(vaultFiles)
      .where(and(eq(vaultFiles.id, fileId), eq(vaultFiles.owner, ownerEmail)))
      .limit(1);
    if (!fileRow) {
      return { found: false, remainingRecipients: [] };
    }
    const deleted = await db
      .delete(vaultFileRecipients)
      .where(
        and(
          eq(vaultFileRecipients.fileId, fileId),
          eq(vaultFileRecipients.recipientEmail, recipientEmail),
        ),
      )
      .returning({ id: vaultFileRecipients.id });
    if (deleted.length === 0) {
      return { found: false, remainingRecipients: [] };
    }
    const remaining = await db
      .select({ recipientEmail: vaultFileRecipients.recipientEmail })
      .from(vaultFileRecipients)
      .where(eq(vaultFileRecipients.fileId, fileId));
    return {
      found: true,
      remainingRecipients: remaining.map((r) => r.recipientEmail),
    };
  } catch (error) {
    wrapDbError('revokeFileRecipientDb', error);
  }
}

export async function deleteOwnedFileDb(fileId: string, ownerEmail: string): Promise<boolean> {
  if (useSqliteFallback()) return sqliteStore().deleteOwnedFileDb(fileId, ownerEmail);
  try {
    const deleted = await db
      .delete(vaultFiles)
      .where(and(eq(vaultFiles.id, fileId), eq(vaultFiles.owner, ownerEmail)))
      .returning({ id: vaultFiles.id });
    return deleted.length > 0;
  } catch (error) {
    wrapDbError('deleteOwnedFileDb', error);
  }
}

export async function clearVaultFilesDb(): Promise<void> {
  if (useSqliteFallback()) return sqliteStore().clearVaultFilesDb();
  try {
    await db.delete(vaultFiles);
  } catch (error) {
    wrapDbError('clearVaultFilesDb', error);
  }
}

export async function createKgcVaultDb(input: {
  owner: string;
  label: string;
  secretHex: string;
  threshold: number;
  totalShares: number;
  time: string;
}): Promise<KgcVaultSummary> {
  if (useSqliteFallback()) return sqliteStore().createKgcVaultDb(input);
  try {
    const shares = splitSecretShamir(input.secretHex, input.threshold, input.totalShares);
    const fingerprint = crypto.createHash('sha256').update(input.secretHex.trim().toLowerCase(), 'utf8').digest('hex');
    const vaultId = uid();
    await db.transaction(async (tx) => {
      await tx.insert(kgcVaults).values({
        id: vaultId,
        owner: input.owner,
        label: input.label,
        algorithm: 'AES-256-GCM / GF(256) Shamir',
        threshold: input.threshold,
        totalShares: input.totalShares,
        secretFingerprint: fingerprint,
        status: 'active',
        lastReconstructedAt: null,
        time: input.time,
      });
      await tx.insert(kpaShares).values(
        shares.map((s) => ({
          id: uid(),
          vaultId,
          authorityName: KPA_NAMES[s.index - 1] || `KPA-${s.index}`,
          shareIndex: s.index,
          shareHex: s.shareHex,
          shareDigest: s.digestHex,
          authorityOnline: true,
        })),
      );
    });
    return (await getKgcVaultByIdDb(vaultId, input.owner))!;
  } catch (error) {
    wrapDbError('createKgcVaultDb', error);
  }
}

export async function getKgcVaultByIdDb(vaultId: string, ownerEmail: string): Promise<KgcVaultSummary | null> {
  if (useSqliteFallback()) return sqliteStore().getKgcVaultByIdDb(vaultId, ownerEmail);
  try {
    const [v] = await db
      .select()
      .from(kgcVaults)
      .where(and(eq(kgcVaults.id, vaultId), eq(kgcVaults.owner, ownerEmail)))
      .limit(1);
    if (!v) return null;
    const shareRows = await db
      .select()
      .from(kpaShares)
      .where(eq(kpaShares.vaultId, vaultId))
      .orderBy(asc(kpaShares.shareIndex));
    return {
      id: v.id,
      owner: v.owner,
      label: v.label,
      algorithm: v.algorithm,
      threshold: v.threshold,
      totalShares: v.totalShares,
      secretFingerprint: v.secretFingerprint,
      status: v.status,
      lastReconstructedAt: v.lastReconstructedAt,
      time: v.time,
      shares: shareRows.map((s) => ({
        id: s.id,
        vaultId: s.vaultId,
        authorityName: s.authorityName,
        shareIndex: s.shareIndex,
        shareHex: s.shareHex,
        shareDigest: s.shareDigest,
        authorityOnline: s.authorityOnline,
      })),
    };
  } catch (error) {
    wrapDbError('getKgcVaultByIdDb', error);
  }
}

export async function listKgcVaultsDb(ownerEmail: string): Promise<KgcVaultSummary[]> {
  if (useSqliteFallback()) return sqliteStore().listKgcVaultsDb(ownerEmail);
  try {
    const rows = await db
      .select({ id: kgcVaults.id })
      .from(kgcVaults)
      .where(eq(kgcVaults.owner, ownerEmail))
      .orderBy(desc(kgcVaults.createdAt));
    const list = await Promise.all(rows.map((r) => getKgcVaultByIdDb(r.id, ownerEmail)));
    return list.filter((x): x is KgcVaultSummary => Boolean(x));
  } catch (error) {
    wrapDbError('listKgcVaultsDb', error);
  }
}

export async function setKpaOnlineStatusDb(
  vaultId: string,
  ownerEmail: string,
  shareIndex: number,
  online: boolean,
): Promise<KgcVaultSummary | null> {
  if (useSqliteFallback()) return sqliteStore().setKpaOnlineStatusDb(vaultId, ownerEmail, shareIndex, online);
  try {
    const vault = await getKgcVaultByIdDb(vaultId, ownerEmail);
    if (!vault) return null;
    if (!vault.shares.some((s) => s.shareIndex === shareIndex)) return null;
    await db
      .update(kpaShares)
      .set({ authorityOnline: online })
      .where(and(eq(kpaShares.vaultId, vaultId), eq(kpaShares.shareIndex, shareIndex)));
    return await getKgcVaultByIdDb(vaultId, ownerEmail);
  } catch (error) {
    wrapDbError('setKpaOnlineStatusDb', error);
  }
}

export async function reconstructKgcVaultDb(
  vaultId: string,
  ownerEmail: string,
  overrideShares: Array<{ shareIndex: number; shareHex: string }> | undefined,
  time: string,
) {
  if (useSqliteFallback()) return sqliteStore().reconstructKgcVaultDb(vaultId, ownerEmail, overrideShares, time);
  try {
    const vault = await getKgcVaultByIdDb(vaultId, ownerEmail);
    if (!vault) return null;

    const onlineShares = vault.shares.filter((s) => s.authorityOnline);
    const candidatePool =
      overrideShares && overrideShares.length > 0
        ? overrideShares.map((o) => {
            const match = vault.shares.find((s) => s.shareIndex === o.shareIndex);
            return {
              authorityName: match?.authorityName || `KPA-${o.shareIndex}`,
              shareIndex: o.shareIndex,
              shareHex: o.shareHex.trim().toLowerCase(),
              expectedDigest: match?.shareDigest || '',
              online: match?.authorityOnline ?? true,
            };
          })
        : onlineShares.map((s) => ({
            authorityName: s.authorityName,
            shareIndex: s.shareIndex,
            shareHex: s.shareHex,
            expectedDigest: s.shareDigest,
            online: true,
          }));

    const seenIndices = new Set<number>();
    const verificationResults = candidatePool.map((item) => {
      const isDuplicate = seenIndices.has(item.shareIndex);
      seenIndices.add(item.shareIndex);
      const actualDigest = computeShareDigest(item.shareIndex, item.shareHex);
      const valid = !isDuplicate && item.online && Boolean(item.expectedDigest) && actualDigest === item.expectedDigest;
      return {
        authorityName: item.authorityName,
        shareIndex: item.shareIndex,
        online: item.online,
        verified: valid,
        reason: isDuplicate
          ? 'Duplicate share index submitted'
          : !item.online
            ? 'Authority offline'
            : !item.expectedDigest
              ? 'Unknown share index'
              : actualDigest !== item.expectedDigest
                ? 'Share digest mismatch (tampered share)'
                : 'Verified',
      };
    });

    const verifiedShares = candidatePool.filter((_, idx) => verificationResults[idx].verified);
    if (verifiedShares.length < vault.threshold) {
      return {
        ok: false as const,
        error: `Threshold not met: ${verifiedShares.length} valid online share(s) available, but ${vault.threshold}-of-${vault.totalShares} required.`,
        verificationResults,
        vault,
      };
    }

    const selected = verifiedShares.slice(0, vault.threshold);
    const reconstructedHex = reconstructSecretShamir(
      selected.map((s) => ({ index: s.shareIndex, shareHex: s.shareHex })),
    );
    const recomputedFingerprint = crypto.createHash('sha256').update(reconstructedHex, 'utf8').digest('hex');
    if (recomputedFingerprint !== vault.secretFingerprint) {
      return {
        ok: false as const,
        error: 'Reconstructed secret failed SHA-256 KGC fingerprint verification.',
        verificationResults,
        vault,
      };
    }

    await db.update(kgcVaults).set({ lastReconstructedAt: time }).where(eq(kgcVaults.id, vault.id));
    return {
      ok: true as const,
      reconstructedHex,
      secretFingerprint: recomputedFingerprint,
      usedAuthorities: selected.map((s) => s.authorityName),
      verificationResults,
      vault: (await getKgcVaultByIdDb(vault.id, ownerEmail))!,
    };
  } catch (error) {
    wrapDbError('reconstructKgcVaultDb', error);
  }
}

export async function deleteKgcVaultDb(vaultId: string, ownerEmail: string): Promise<boolean> {
  if (useSqliteFallback()) return sqliteStore().deleteKgcVaultDb(vaultId, ownerEmail);
  try {
    const deleted = await db
      .delete(kgcVaults)
      .where(and(eq(kgcVaults.id, vaultId), eq(kgcVaults.owner, ownerEmail)))
      .returning({ id: kgcVaults.id });
    return deleted.length > 0;
  } catch (error) {
    wrapDbError('deleteKgcVaultDb', error);
  }
}

export async function getAdminReportsDb() {
  if (useSqliteFallback()) return sqliteStore().getAdminReportsDb();
  try {
    const [allUsers, allFiles, allKeys, allLogs] = await Promise.all([
      db.select({ status: users.status }).from(users),
      db
        .select({
          id: vaultFiles.id,
          owner: vaultFiles.owner,
          filename: vaultFiles.filename,
          mimeType: vaultFiles.mimeType,
          size: vaultFiles.size,
          ivHex: vaultFiles.ivHex,
          keyHex: vaultFiles.keyHex,
          zeroKnowledge: vaultFiles.zeroKnowledge,
          wrappedKeyHex: vaultFiles.wrappedKeyHex,
          keyWrapSaltHex: vaultFiles.keyWrapSaltHex,
          keyWrapIvHex: vaultFiles.keyWrapIvHex,
          accessPermission: vaultFiles.accessPermission,
          expiresAt: vaultFiles.expiresAt,
          cipherLen: vaultFiles.cipherLen,
          sha256Hex: vaultFiles.sha256Hex,
          downloadCount: vaultFiles.downloadCount,
          lastDownloadedAt: vaultFiles.lastDownloadedAt,
          time: vaultFiles.time,
        })
        .from(vaultFiles)
        .orderBy(desc(vaultFiles.createdAt)),
      db.select({ id: cryptoKeys.id }).from(cryptoKeys),
      db.select({ action: authLogs.action }).from(authLogs),
    ]);

    const recentSlice = allFiles.slice(0, 10);
    const recentIds = recentSlice.map((f) => f.id);
    const recentRecipients =
      recentIds.length > 0
        ? await db.select().from(vaultFileRecipients).where(inArray(vaultFileRecipients.fileId, recentIds))
        : [];

    const recipientsMap = new Map<string, string[]>();
    for (const r of recentRecipients) {
      const list = recipientsMap.get(r.fileId) ?? [];
      list.push(r.recipientEmail);
      recipientsMap.set(r.fileId, list);
    }

    const recentFiles: VaultFileSummary[] = recentSlice.map((f) => {
      const list = recipientsMap.get(f.id) ?? [];
      return {
        ...f,
        accessPermission: (f.accessPermission as FileAccessPermission) || 'download',
        sharedWith: list.join(', '),
        sharedWithList: list,
      };
    });

    return {
      totalUsers: allUsers.length,
      authorizedUsers: allUsers.filter((u) => u.status === 'authorized').length,
      pendingUsers: allUsers.filter((u) => u.status === 'pending').length,
      blockedUsers: allUsers.filter((u) => u.status === 'blocked').length,
      totalFiles: allFiles.length,
      totalKeys: allKeys.length,
      totalLogins: allLogs.filter((l) => /success/i.test(l.action)).length,
      blockedAttempts: allLogs.filter((l) => /blocked|failed|unauthorized|denied/i.test(l.action)).length,
      recentFiles,
    };
  } catch (error) {
    wrapDbError('getAdminReportsDb', error);
  }
}

export async function getCleanupStatsDb() {
  if (useSqliteFallback()) return sqliteStore().getCleanupStatsDb();
  try {
    const [logsRows, keysRows, filesRows] = await Promise.all([
      db.select({ id: authLogs.id }).from(authLogs),
      db.select({ id: cryptoKeys.id }).from(cryptoKeys),
      db.select({ id: vaultFiles.id }).from(vaultFiles),
    ]);
    return {
      authLogsCount: logsRows.length,
      keysCount: keysRows.length,
      filesCount: filesRows.length,
    };
  } catch (error) {
    wrapDbError('getCleanupStatsDb', error);
  }
}

export async function getSecurityCenterDb() {
  if (useSqliteFallback()) return sqliteStore().getSecurityCenterDb();
  try {
    const [logs, blocked, rateLimitRows, files, kgcRows, chainVerification] = await Promise.all([
      listAllAuthLogsDb(),
      listBlockedIps(),
      db.select().from(rateLimits),
      db.select().from(vaultFiles).orderBy(desc(vaultFiles.createdAt)),
      db.select({ id: kgcVaults.id }).from(kgcVaults),
      verifyAuthLogsChainDb(),
    ]);

    const blockedSet = new Set(blocked.map((b) => b.ip));
    const ipStats = new Map<
      string,
      { ip: string; failedAttempts: number; blockedHits: number; successLogins: number; targets: Set<string>; lastSeen: string }
    >();
    for (const l of logs) {
      const cur = ipStats.get(l.ip) || {
        ip: l.ip,
        failedAttempts: 0,
        blockedHits: 0,
        successLogins: 0,
        targets: new Set<string>(),
        lastSeen: l.time,
      };
      if (/failed|denied|unauthorized/i.test(l.action)) {
        cur.failedAttempts += 1;
        cur.targets.add(l.who);
      }
      if (/blocked|rate limit/i.test(l.action)) {
        cur.blockedHits += 1;
      }
      if (/success/i.test(l.action)) {
        cur.successLogins += 1;
      }
      ipStats.set(l.ip, cur);
    }

    const ipReputation = Array.from(ipStats.values()).map((entry) => {
      const isBlocked = blockedSet.has(entry.ip);
      const score =
        (isBlocked ? 50 : 0) +
        entry.failedAttempts * 15 +
        entry.blockedHits * 20 +
        (entry.targets.size > 1 ? 20 : 0);
      const riskLevel =
        score >= 70 ? 'CRITICAL' : score >= 40 ? 'HIGH' : score >= 15 ? 'MEDIUM' : 'LOW';
      return {
        ip: entry.ip,
        riskScore: Math.min(100, score),
        riskLevel,
        failedAttempts: entry.failedAttempts,
        blockedHits: entry.blockedHits,
        successLogins: entry.successLogins,
        targetedAccounts: entry.targets.size,
        isBlocked,
        lastSeen: entry.lastSeen,
      };
    });
    ipReputation.sort((a, b) => b.riskScore - a.riskScore);

    const alerts: Array<{ id: string; severity: 'HIGH' | 'CRITICAL' | 'MEDIUM'; title: string; detail: string; time: string }> = [];
    for (const rep of ipReputation) {
      if (rep.riskLevel === 'CRITICAL' || rep.riskLevel === 'HIGH') {
        alerts.push({
          id: `ids-${rep.ip}`,
          severity: rep.riskLevel,
          title: rep.isBlocked ? `Blocked Threat IP Activity (${rep.ip})` : `Brute-Force / Suspicious Activity (${rep.ip})`,
          detail: `${rep.failedAttempts} failed auth(s), ${rep.blockedHits} rate/block event(s) across ${rep.targetedAccounts || 1} account(s).`,
          time: rep.lastSeen,
        });
      }
    }
    if (!chainVerification.valid) {
      alerts.unshift({
        id: 'ids-tamper',
        severity: 'CRITICAL',
        title: 'Audit Log Chain Tampering Detected',
        detail: `${chainVerification.reason} at log ${chainVerification.tamperedLogId}`,
        time: new Date().toISOString(),
      });
    }

    const fimResults = files.map((f) => {
      const decodedBytes = Buffer.from(f.cipherBase64, 'base64').byteLength;
      const ivOk = /^[a-fA-F0-9]{24}$/.test(f.ivHex);
      const isZk = Boolean(f.zeroKnowledge);
      const keyOk = isZk
        ? Boolean(f.wrappedKeyHex && f.keyWrapSaltHex && f.keyWrapIvHex)
        : /^[a-fA-F0-9]{64}$/.test(f.keyHex);
      const hasSha256 = Boolean(f.sha256Hex && /^[a-fA-F0-9]{64}$/.test(f.sha256Hex));
      const intact = decodedBytes === f.cipherLen && ivOk && keyOk;
      return {
        id: f.id,
        filename: f.filename,
        owner: f.owner,
        zeroKnowledge: isZk,
        hasSha256,
        cipherLenOk: decodedBytes === f.cipherLen,
        intact,
        time: f.time,
      };
    });

    return {
      chainVerification,
      activeRateLimits: rateLimitRows.filter((r) => r.resetAt > Date.now()).length,
      kgcVaultCount: kgcRows.length,
      ipReputation,
      alerts,
      fimSummary: {
        totalScanned: fimResults.length,
        intactCount: fimResults.filter((x) => x.intact).length,
        anomaliesCount: fimResults.filter((x) => !x.intact).length,
        zeroKnowledgeCount: fimResults.filter((x) => x.zeroKnowledge).length,
        files: fimResults.slice(0, 25),
      },
      health: {
        databaseEngine: 'PostgreSQL (Cloud SQL)',
        uptimeSec: Math.round(process.uptime()),
        memoryMb: Math.round(process.memoryUsage().rss / 1024 / 1024),
        timestamp: new Date().toISOString(),
      },
    };
  } catch (error) {
    wrapDbError('getSecurityCenterDb', error);
  }
}

export async function exportBackupSnapshotDb() {
  if (useSqliteFallback()) return sqliteStore().exportBackupSnapshotDb();
  try {
    const [config, usersList, keysList, reports, logs] = await Promise.all([
      getPortalConfig(),
      listUsersDb(),
      listAllKeysDb(),
      getAdminReportsDb(),
      listAllAuthLogsDb(),
    ]);
    return {
      exportedAt: new Date().toISOString(),
      requireAdminApproval: config.requireAdminApproval,
      stats: reports,
      users: usersList.map((u) => ({
        id: u.id,
        name: u.name,
        email: u.email,
        status: u.status,
        createdAt: u.createdAt,
      })),
      keys: keysList.map((k) => ({
        id: k.id,
        owner: k.owner,
        algo: k.algo,
        status: k.status,
        version: k.version,
        expiresAt: k.expiresAt,
        time: k.time,
      })),
      auditLogs: logs,
    };
  } catch (error) {
    wrapDbError('exportBackupSnapshotDb', error);
  }
}
