import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { DatabaseSync } from 'node:sqlite';
import { computeShareDigest, reconstructSecretShamir, splitSecretShamir } from '../lib/shamir.ts';
import type {
  DbSession,
  DbUser,
  FileAccessPermission,
  KeyAccessLogSummary,
  KeyStatus,
  KeySummary,
  KgcVaultSummary,
  PasswordChangeStatus,
  UserStatus,
  VaultFileFull,
  VaultFileSummary,
} from './store.ts';

const DATA_DIR = path.resolve(process.cwd(), '.data');
const DB_FILE = path.join(DATA_DIR, 'crypto_portal.db');

let _sqlite: DatabaseSync | null = null;

function ensureColumn(db: DatabaseSync, table: string, column: string, definition: string) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>;
  if (!cols.some((c) => c.name === column)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
  }
}

export function getSqliteDb(): DatabaseSync {
  if (_sqlite) return _sqlite;
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  const db = new DatabaseSync(DB_FILE);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');

  db.exec(`
    CREATE TABLE IF NOT EXISTS portal_settings (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      key TEXT NOT NULL UNIQUE,
      require_admin_approval INTEGER NOT NULL DEFAULT 1,
      claimed_admin_username TEXT,
      claimed_admin_salt TEXT,
      claimed_admin_password_hash TEXT,
      claimed_at TEXT
    );

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      uid TEXT UNIQUE,
      name TEXT NOT NULL,
      mobile TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      salt TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      password_change_status TEXT NOT NULL DEFAULT 'none',
      password_change_requested_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY,
      id TEXT NOT NULL,
      role TEXT NOT NULL,
      user_id TEXT,
      who TEXT NOT NULL,
      name TEXT NOT NULL,
      ip TEXT NOT NULL,
      since TEXT NOT NULL,
      expires_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS auth_logs (
      id TEXT PRIMARY KEY,
      who TEXT NOT NULL,
      role TEXT NOT NULL,
      action TEXT NOT NULL,
      ip TEXT NOT NULL,
      time TEXT NOT NULL,
      prev_hash TEXT,
      entry_hash TEXT,
      created_at INTEGER NOT NULL DEFAULT (unixepoch('now') * 1000)
    );

    CREATE TABLE IF NOT EXISTS crypto_keys (
      id TEXT PRIMARY KEY,
      owner TEXT NOT NULL,
      key TEXT NOT NULL,
      algo TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'active',
      version INTEGER NOT NULL DEFAULT 1,
      parent_key_id TEXT,
      expires_at TEXT,
      revoked_at TEXT,
      time TEXT NOT NULL,
      created_at INTEGER NOT NULL DEFAULT (unixepoch('now') * 1000)
    );

    CREATE TABLE IF NOT EXISTS key_access_logs (
      id TEXT PRIMARY KEY,
      key_id TEXT NOT NULL,
      owner TEXT NOT NULL,
      actor TEXT NOT NULL,
      action TEXT NOT NULL,
      detail TEXT NOT NULL,
      time TEXT NOT NULL,
      created_at INTEGER NOT NULL DEFAULT (unixepoch('now') * 1000)
    );

    CREATE TABLE IF NOT EXISTS vault_files (
      id TEXT PRIMARY KEY,
      owner TEXT NOT NULL,
      filename TEXT NOT NULL,
      mime_type TEXT NOT NULL,
      size INTEGER NOT NULL,
      iv_hex TEXT NOT NULL,
      key_hex TEXT NOT NULL,
      zero_knowledge INTEGER NOT NULL DEFAULT 0,
      wrapped_key_hex TEXT,
      key_wrap_salt_hex TEXT,
      key_wrap_iv_hex TEXT,
      access_permission TEXT NOT NULL DEFAULT 'download',
      expires_at TEXT,
      cipher_len INTEGER NOT NULL,
      cipher_base64 TEXT NOT NULL,
      sha256_hex TEXT,
      download_count INTEGER NOT NULL DEFAULT 0,
      last_downloaded_at TEXT,
      time TEXT NOT NULL,
      created_at INTEGER NOT NULL DEFAULT (unixepoch('now') * 1000)
    );

    CREATE TABLE IF NOT EXISTS vault_file_recipients (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      file_id TEXT NOT NULL REFERENCES vault_files(id) ON DELETE CASCADE,
      recipient_email TEXT NOT NULL,
      created_at INTEGER NOT NULL DEFAULT (unixepoch('now') * 1000)
    );

    CREATE TABLE IF NOT EXISTS file_download_logs (
      id TEXT PRIMARY KEY,
      file_id TEXT NOT NULL REFERENCES vault_files(id) ON DELETE CASCADE,
      downloader_email TEXT NOT NULL,
      action TEXT NOT NULL,
      ip TEXT NOT NULL,
      time TEXT NOT NULL,
      created_at INTEGER NOT NULL DEFAULT (unixepoch('now') * 1000)
    );

    CREATE TABLE IF NOT EXISTS kgc_vaults (
      id TEXT PRIMARY KEY,
      owner TEXT NOT NULL,
      label TEXT NOT NULL,
      algorithm TEXT NOT NULL DEFAULT 'AES-256-GCM / GF(256) Shamir',
      threshold INTEGER NOT NULL,
      total_shares INTEGER NOT NULL,
      secret_fingerprint TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'active',
      last_reconstructed_at TEXT,
      time TEXT NOT NULL,
      created_at INTEGER NOT NULL DEFAULT (unixepoch('now') * 1000)
    );

    CREATE TABLE IF NOT EXISTS kpa_shares (
      id TEXT PRIMARY KEY,
      vault_id TEXT NOT NULL REFERENCES kgc_vaults(id) ON DELETE CASCADE,
      authority_name TEXT NOT NULL,
      share_index INTEGER NOT NULL,
      share_hex TEXT NOT NULL,
      share_digest TEXT NOT NULL,
      authority_online INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL DEFAULT (unixepoch('now') * 1000)
    );

    CREATE TABLE IF NOT EXISTS blocked_ips (
      ip TEXT PRIMARY KEY,
      time TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS rate_limits (
      bucket_key TEXT PRIMARY KEY,
      count INTEGER NOT NULL,
      reset_at INTEGER NOT NULL
    );
  `);

  // Safe additive column migrations if upgrading an existing DB file
  ensureColumn(db, 'auth_logs', 'prev_hash', 'TEXT');
  ensureColumn(db, 'auth_logs', 'entry_hash', 'TEXT');
  ensureColumn(db, 'crypto_keys', 'status', "TEXT NOT NULL DEFAULT 'active'");
  ensureColumn(db, 'crypto_keys', 'version', 'INTEGER NOT NULL DEFAULT 1');
  ensureColumn(db, 'crypto_keys', 'parent_key_id', 'TEXT');
  ensureColumn(db, 'crypto_keys', 'expires_at', 'TEXT');
  ensureColumn(db, 'crypto_keys', 'revoked_at', 'TEXT');
  ensureColumn(db, 'vault_files', 'zero_knowledge', 'INTEGER NOT NULL DEFAULT 0');
  ensureColumn(db, 'vault_files', 'wrapped_key_hex', 'TEXT');
  ensureColumn(db, 'vault_files', 'key_wrap_salt_hex', 'TEXT');
  ensureColumn(db, 'vault_files', 'key_wrap_iv_hex', 'TEXT');
  ensureColumn(db, 'vault_files', 'access_permission', "TEXT NOT NULL DEFAULT 'download'");
  ensureColumn(db, 'vault_files', 'expires_at', 'TEXT');

  _sqlite = db;
  return db;
}

function computeAuthHash(prevHash: string, id: string, who: string, role: string, action: string, ip: string, time: string): string {
  return crypto
    .createHash('sha256')
    .update(`${prevHash}|${id}|${who}|${role}|${action}|${ip}|${time}`, 'utf8')
    .digest('hex');
}

function uid(): string {
  return Date.now().toString(36) + crypto.randomBytes(4).toString('hex');
}

const KPA_NAMES = ['KPA-Alpha', 'KPA-Beta', 'KPA-Gamma', 'KPA-Delta', 'KPA-Epsilon', 'KPA-Zeta'];

export function sqliteStore() {
  const db = getSqliteDb();

  const mapUser = (r: Record<string, unknown>): DbUser => ({
    id: String(r.id),
    uid: r.uid ? String(r.uid) : null,
    name: String(r.name),
    mobile: String(r.mobile),
    email: String(r.email),
    salt: String(r.salt),
    passwordHash: String(r.password_hash),
    status: (String(r.status || 'pending') as UserStatus),
    passwordChangeStatus: (String(r.password_change_status || 'none') as PasswordChangeStatus),
    passwordChangeRequestedAt: r.password_change_requested_at ? String(r.password_change_requested_at) : null,
    createdAt: String(r.created_at),
  });

  const mapKey = (r: Record<string, unknown>): KeySummary => ({
    id: String(r.id),
    owner: String(r.owner),
    key: String(r.key),
    algo: String(r.algo),
    status: (String(r.status || 'active') as KeyStatus),
    version: Number(r.version ?? 1),
    parentKeyId: r.parent_key_id ? String(r.parent_key_id) : null,
    expiresAt: r.expires_at ? String(r.expires_at) : null,
    revokedAt: r.revoked_at ? String(r.revoked_at) : null,
    time: String(r.time),
  });

  const mapFileSummary = (r: Record<string, unknown>, recipients: string[]): VaultFileSummary => ({
    id: String(r.id),
    owner: String(r.owner),
    sharedWith: recipients.join(', '),
    sharedWithList: recipients,
    filename: String(r.filename),
    mimeType: String(r.mime_type),
    size: Number(r.size),
    ivHex: String(r.iv_hex),
    keyHex: String(r.key_hex),
    zeroKnowledge: Boolean(r.zero_knowledge),
    wrappedKeyHex: r.wrapped_key_hex ? String(r.wrapped_key_hex) : null,
    keyWrapSaltHex: r.key_wrap_salt_hex ? String(r.key_wrap_salt_hex) : null,
    keyWrapIvHex: r.key_wrap_iv_hex ? String(r.key_wrap_iv_hex) : null,
    accessPermission: (String(r.access_permission || 'download') as FileAccessPermission),
    expiresAt: r.expires_at ? String(r.expires_at) : null,
    cipherLen: Number(r.cipher_len),
    sha256Hex: r.sha256_hex ? String(r.sha256_hex) : null,
    downloadCount: Number(r.download_count ?? 0),
    lastDownloadedAt: r.last_downloaded_at ? String(r.last_downloaded_at) : null,
    time: String(r.time),
  });

  return {
    getPortalConfig() {
      db.prepare(`INSERT OR IGNORE INTO portal_settings (key, require_admin_approval) VALUES ('config', 1)`).run();
      const row = db.prepare(`SELECT * FROM portal_settings WHERE key = 'config' LIMIT 1`).get() as Record<string, unknown> | undefined;
      return {
        id: Number(row?.id ?? 1),
        key: 'config',
        requireAdminApproval: Boolean(row?.require_admin_approval ?? 1),
        claimedAdminUsername: row?.claimed_admin_username ? String(row.claimed_admin_username) : null,
        claimedAdminSalt: row?.claimed_admin_salt ? String(row.claimed_admin_salt) : null,
        claimedAdminPasswordHash: row?.claimed_admin_password_hash ? String(row.claimed_admin_password_hash) : null,
        claimedAt: row?.claimed_at ? String(row.claimed_at) : null,
      };
    },
    saveClaimedAdmin(username: string, salt: string, passwordHash: string, claimedAt: string) {
      this.getPortalConfig();
      db.prepare(
        `UPDATE portal_settings SET claimed_admin_username = ?, claimed_admin_salt = ?, claimed_admin_password_hash = ?, claimed_at = ? WHERE key = 'config'`,
      ).run(username, salt, passwordHash, claimedAt);
      return this.getPortalConfig();
    },
    setAdminApprovalPolicy(requireAdminApproval: boolean) {
      this.getPortalConfig();
      db.prepare(`UPDATE portal_settings SET require_admin_approval = ? WHERE key = 'config'`).run(requireAdminApproval ? 1 : 0);
    },
    isIpBlocked(ip: string) {
      return Boolean(db.prepare(`SELECT ip FROM blocked_ips WHERE ip = ? LIMIT 1`).get(ip));
    },
    listBlockedIps() {
      return db.prepare(`SELECT ip, time FROM blocked_ips`).all() as Array<{ ip: string; time: string }>;
    },
    addBlockedIp(ip: string, time: string) {
      const existing = db.prepare(`SELECT ip FROM blocked_ips WHERE ip = ?`).get(ip);
      if (existing) return false;
      db.prepare(`INSERT INTO blocked_ips (ip, time) VALUES (?, ?)`).run(ip, time);
      db.prepare(`DELETE FROM sessions WHERE role = 'user' AND ip = ?`).run(ip);
      return true;
    },
    removeBlockedIp(ip: string) {
      const res = db.prepare(`DELETE FROM blocked_ips WHERE ip = ?`).run(ip);
      return res.changes > 0;
    },
    checkRateLimitDb(bucketKey: string, maxAttempts: number) {
      const now = Date.now();
      const entry = db.prepare(`SELECT * FROM rate_limits WHERE bucket_key = ? LIMIT 1`).get(bucketKey) as
        | { bucket_key: string; count: number; reset_at: number }
        | undefined;
      if (!entry) return { allowed: true, retryAfterSec: 0 };
      if (now >= entry.reset_at) {
        db.prepare(`DELETE FROM rate_limits WHERE bucket_key = ?`).run(bucketKey);
        return { allowed: true, retryAfterSec: 0 };
      }
      if (entry.count >= maxAttempts) {
        return { allowed: false, retryAfterSec: Math.ceil((entry.reset_at - now) / 1000) };
      }
      return { allowed: true, retryAfterSec: 0 };
    },
    recordFailedAttemptDb(bucketKey: string, windowMs: number) {
      const now = Date.now();
      const existing = db.prepare(`SELECT * FROM rate_limits WHERE bucket_key = ? LIMIT 1`).get(bucketKey) as
        | { bucket_key: string; count: number; reset_at: number }
        | undefined;
      if (!existing || now >= existing.reset_at) {
        const resetAt = now + windowMs;
        db.prepare(
          `INSERT INTO rate_limits (bucket_key, count, reset_at) VALUES (?, 1, ?)
           ON CONFLICT(bucket_key) DO UPDATE SET count = 1, reset_at = excluded.reset_at`,
        ).run(bucketKey, resetAt);
        return 1;
      }
      const nextCount = existing.count + 1;
      db.prepare(`UPDATE rate_limits SET count = ? WHERE bucket_key = ?`).run(nextCount, bucketKey);
      return nextCount;
    },
    clearFailedAttemptsDb(bucketKey: string) {
      db.prepare(`DELETE FROM rate_limits WHERE bucket_key = ?`).run(bucketKey);
    },
    recordAuthLogDb(id: string, who: string, role: 'user' | 'admin', action: string, ip: string, time: string) {
      const latest = db.prepare(`SELECT entry_hash FROM auth_logs ORDER BY rowid DESC LIMIT 1`).get() as
        | { entry_hash?: string | null }
        | undefined;
      const prevHash = latest?.entry_hash || 'GENESIS';
      const entryHash = computeAuthHash(prevHash, id, who, role, action, ip, time);
      db.prepare(
        `INSERT INTO auth_logs (id, who, role, action, ip, time, prev_hash, entry_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(id, who, role, action, ip, time, prevHash, entryHash, Date.now());
    },
    listAllAuthLogsDb() {
      const rows = db.prepare(`SELECT * FROM auth_logs ORDER BY rowid DESC LIMIT 500`).all() as Array<Record<string, unknown>>;
      return rows.map((r) => ({
        id: String(r.id),
        who: String(r.who),
        role: (String(r.role) === 'admin' ? 'admin' : 'user') as 'user' | 'admin',
        action: String(r.action),
        ip: String(r.ip),
        time: String(r.time),
        prevHash: r.prev_hash ? String(r.prev_hash) : null,
        entryHash: r.entry_hash ? String(r.entry_hash) : null,
      }));
    },
    listAuthLogsForUserDb(who: string) {
      const rows = db.prepare(`SELECT * FROM auth_logs WHERE who = ? ORDER BY rowid DESC LIMIT 250`).all(who) as Array<
        Record<string, unknown>
      >;
      return rows.map((r) => ({
        id: String(r.id),
        who: String(r.who),
        role: (String(r.role) === 'admin' ? 'admin' : 'user') as 'user' | 'admin',
        action: String(r.action),
        ip: String(r.ip),
        time: String(r.time),
        prevHash: r.prev_hash ? String(r.prev_hash) : null,
        entryHash: r.entry_hash ? String(r.entry_hash) : null,
      }));
    },
    verifyAuthLogsChainDb() {
      const rows = db.prepare(`SELECT * FROM auth_logs ORDER BY rowid ASC`).all() as Array<Record<string, unknown>>;
      let expectedPrev = 'GENESIS';
      let checked = 0;
      let chainedCount = 0;
      for (const r of rows) {
        checked += 1;
        const entryHash = r.entry_hash ? String(r.entry_hash) : null;
        const prevHash = r.prev_hash ? String(r.prev_hash) : null;
        if (!entryHash || !prevHash) {
          continue;
        }
        chainedCount += 1;
        if (prevHash !== expectedPrev) {
          return { valid: false, checked, chainedCount, tamperedLogId: String(r.id), reason: 'Chain link prevHash mismatch' };
        }
        const recomputed = computeAuthHash(
          prevHash,
          String(r.id),
          String(r.who),
          String(r.role),
          String(r.action),
          String(r.ip),
          String(r.time),
        );
        if (recomputed !== entryHash) {
          return { valid: false, checked, chainedCount, tamperedLogId: String(r.id), reason: 'SHA-256 entry digest mismatch' };
        }
        expectedPrev = entryHash;
      }
      return { valid: true, checked, chainedCount, tamperedLogId: null, latestHash: expectedPrev };
    },
    clearAuthLogsDb() {
      db.prepare(`DELETE FROM auth_logs`).run();
    },
    createSessionDb(session: DbSession) {
      db.prepare(`DELETE FROM sessions WHERE expires_at < ?`).run(Date.now());
      db.prepare(
        `INSERT INTO sessions (token, id, role, user_id, who, name, ip, since, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(session.token, session.id, session.role, session.userId, session.who, session.name, session.ip, session.since, session.expiresAt);
    },
    getSessionByTokenDb(token: string): DbSession | null {
      const row = db.prepare(`SELECT * FROM sessions WHERE token = ? LIMIT 1`).get(token) as Record<string, unknown> | undefined;
      if (!row) return null;
      if (Date.now() >= Number(row.expires_at)) {
        db.prepare(`DELETE FROM sessions WHERE token = ?`).run(token);
        return null;
      }
      return {
        token: String(row.token),
        id: String(row.id),
        role: row.role === 'admin' ? 'admin' : 'user',
        userId: row.user_id ? String(row.user_id) : null,
        who: String(row.who),
        name: String(row.name),
        ip: String(row.ip),
        since: String(row.since),
        expiresAt: Number(row.expires_at),
      };
    },
    deleteSessionByTokenDb(token: string) {
      db.prepare(`DELETE FROM sessions WHERE token = ?`).run(token);
    },
    revokeUserSessionsDb(userId: string) {
      db.prepare(`DELETE FROM sessions WHERE role = 'user' AND user_id = ?`).run(userId);
    },
    listActiveSessionsDb(): DbSession[] {
      db.prepare(`DELETE FROM sessions WHERE expires_at < ?`).run(Date.now());
      const rows = db.prepare(`SELECT * FROM sessions`).all() as Array<Record<string, unknown>>;
      return rows.map((row) => ({
        token: String(row.token),
        id: String(row.id),
        role: row.role === 'admin' ? 'admin' : 'user',
        userId: row.user_id ? String(row.user_id) : null,
        who: String(row.who),
        name: String(row.name),
        ip: String(row.ip),
        since: String(row.since),
        expiresAt: Number(row.expires_at),
      }));
    },
    deleteSessionByIdDb(id: string) {
      const row = db.prepare(`SELECT token FROM sessions WHERE id = ? LIMIT 1`).get(id) as { token?: string } | undefined;
      if (!row?.token) return { deletedToken: null };
      db.prepare(`DELETE FROM sessions WHERE id = ?`).run(id);
      return { deletedToken: row.token };
    },
    updateSessionNameDb(userId: string, name: string) {
      db.prepare(`UPDATE sessions SET name = ? WHERE role = 'user' AND user_id = ?`).run(name, userId);
    },
    listUsersDb() {
      const rows = db.prepare(`SELECT * FROM users`).all() as Array<Record<string, unknown>>;
      return rows.map(mapUser);
    },
    listAuthorizedRecipientsDb(excludeEmail: string) {
      return db
        .prepare(`SELECT name, email FROM users WHERE status = 'authorized' AND email != ?`)
        .all(excludeEmail) as Array<{ name: string; email: string }>;
    },
    findUserByEmailDb(email: string) {
      const row = db.prepare(`SELECT * FROM users WHERE email = ? LIMIT 1`).get(email) as Record<string, unknown> | undefined;
      return row ? mapUser(row) : null;
    },
    findUserByIdDb(id: string) {
      const row = db.prepare(`SELECT * FROM users WHERE id = ? LIMIT 1`).get(id) as Record<string, unknown> | undefined;
      return row ? mapUser(row) : null;
    },
    findAuthorizedUsersByEmailsDb(emails: string[]) {
      if (emails.length === 0) return [];
      const placeholders = emails.map(() => '?').join(',');
      const rows = db
        .prepare(`SELECT * FROM users WHERE status = 'authorized' AND email IN (${placeholders})`)
        .all(...emails) as Array<Record<string, unknown>>;
      return rows.map(mapUser);
    },
    createUserDb(user: {
      id: string;
      uid?: string | null;
      name: string;
      mobile: string;
      email: string;
      salt: string;
      passwordHash: string;
      status: UserStatus;
      createdAt: string;
    }) {
      db.prepare(
        `INSERT INTO users (id, uid, name, mobile, email, salt, password_hash, status, password_change_status, password_change_requested_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'none', NULL, ?)`,
      ).run(user.id, user.uid ?? null, user.name, user.mobile, user.email, user.salt, user.passwordHash, user.status, user.createdAt);
      return this.findUserByIdDb(user.id)!;
    },
    updateUserStatusDb(id: string, status: UserStatus) {
      db.prepare(`UPDATE users SET status = ? WHERE id = ?`).run(status, id);
      return this.findUserByIdDb(id);
    },
    updateUserPasswordApprovalDb(id: string, status: PasswordChangeStatus, requestedAt: string | null = null) {
      db.prepare(`UPDATE users SET password_change_status = ?, password_change_requested_at = ? WHERE id = ?`).run(
        status,
        requestedAt,
        id,
      );
      return this.findUserByIdDb(id);
    },
    updateUserPasswordDb(id: string, salt: string, passwordHash: string) {
      db.prepare(
        `UPDATE users SET salt = ?, password_hash = ?, password_change_status = 'none', password_change_requested_at = NULL WHERE id = ?`,
      ).run(salt, passwordHash, id);
    },
    updateUserProfileDb(id: string, name: string, mobile: string) {
      db.prepare(`UPDATE users SET name = ?, mobile = ? WHERE id = ?`).run(name, mobile, id);
    },
    linkUserFirebaseUidDb(id: string, firebaseUid: string) {
      db.prepare(`UPDATE users SET uid = ? WHERE id = ?`).run(firebaseUid, id);
    },
    deleteUserDb(id: string) {
      const existing = this.findUserByIdDb(id);
      if (!existing) return null;
      db.prepare(`DELETE FROM users WHERE id = ?`).run(id);
      return existing;
    },
    listKeysForOwnerDb(owner: string) {
      const rows = db.prepare(`SELECT * FROM crypto_keys WHERE owner = ? ORDER BY created_at DESC`).all(owner) as Array<
        Record<string, unknown>
      >;
      return rows.map(mapKey);
    },
    listAllKeysDb() {
      const rows = db.prepare(`SELECT * FROM crypto_keys ORDER BY created_at DESC`).all() as Array<Record<string, unknown>>;
      return rows.map(mapKey);
    },
    findKeyByIdDb(id: string) {
      const row = db.prepare(`SELECT * FROM crypto_keys WHERE id = ? LIMIT 1`).get(id) as Record<string, unknown> | undefined;
      return row ? mapKey(row) : null;
    },
    recordKeyAccessLogDb(keyId: string, owner: string, actor: string, action: string, detail: string, time: string) {
      db.prepare(
        `INSERT INTO key_access_logs (id, key_id, owner, actor, action, detail, time, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(uid(), keyId, owner, actor, action, detail, time, Date.now());
    },
    listKeyAccessLogsDb(owner?: string): KeyAccessLogSummary[] {
      const rows = owner
        ? (db.prepare(`SELECT * FROM key_access_logs WHERE owner = ? ORDER BY created_at DESC LIMIT 200`).all(owner) as Array<
            Record<string, unknown>
          >)
        : (db.prepare(`SELECT * FROM key_access_logs ORDER BY created_at DESC LIMIT 300`).all() as Array<
            Record<string, unknown>
          >);
      return rows.map((r) => ({
        id: String(r.id),
        keyId: String(r.key_id),
        owner: String(r.owner),
        actor: String(r.actor),
        action: String(r.action),
        detail: String(r.detail),
        time: String(r.time),
      }));
    },
    createKeyDb(record: {
      id: string;
      owner: string;
      key: string;
      algo: string;
      time: string;
      expiresAt?: string | null;
      version?: number;
      parentKeyId?: string | null;
    }) {
      db.prepare(
        `INSERT INTO crypto_keys (id, owner, key, algo, status, version, parent_key_id, expires_at, revoked_at, time, created_at)
         VALUES (?, ?, ?, ?, 'active', ?, ?, ?, NULL, ?, ?)`,
      ).run(
        record.id,
        record.owner,
        record.key,
        record.algo,
        record.version ?? 1,
        record.parentKeyId ?? null,
        record.expiresAt ?? null,
        record.time,
        Date.now(),
      );
      this.recordKeyAccessLogDb(
        record.id,
        record.owner,
        record.owner,
        'generated',
        `Generated ${record.algo} v${record.version ?? 1}${record.expiresAt ? ` (expires ${record.expiresAt})` : ''}`,
        record.time,
      );
      return this.findKeyByIdDb(record.id)!;
    },
    rotateKeyDb(oldKeyId: string, ownerEmail: string, newKeyHex: string, expiresAt: string | null, time: string) {
      const oldKey = this.findKeyByIdDb(oldKeyId);
      if (!oldKey || oldKey.owner !== ownerEmail) return null;
      if (oldKey.status !== 'active') return null;
      const nextVersion = (oldKey.version ?? 1) + 1;
      const newId = uid();
      db.prepare(`UPDATE crypto_keys SET status = 'rotated' WHERE id = ?`).run(oldKey.id);
      db.prepare(
        `INSERT INTO crypto_keys (id, owner, key, algo, status, version, parent_key_id, expires_at, revoked_at, time, created_at)
         VALUES (?, ?, ?, ?, 'active', ?, ?, ?, NULL, ?, ?)`,
      ).run(newId, ownerEmail, newKeyHex, oldKey.algo, nextVersion, oldKey.id, expiresAt, time, Date.now());
      this.recordKeyAccessLogDb(oldKey.id, ownerEmail, ownerEmail, 'rotated', `Rotated to key ${newId} (v${nextVersion})`, time);
      this.recordKeyAccessLogDb(newId, ownerEmail, ownerEmail, 'generated', `Issued via rotation from ${oldKey.id} (v${nextVersion})`, time);
      return this.findKeyByIdDb(newId)!;
    },
    revokeKeyStatusDb(keyId: string, actorEmail: string, ownerOnlyEmail: string | null, time: string) {
      const existing = this.findKeyByIdDb(keyId);
      if (!existing) return null;
      if (ownerOnlyEmail && existing.owner !== ownerOnlyEmail) return null;
      db.prepare(`UPDATE crypto_keys SET status = 'revoked', revoked_at = ? WHERE id = ?`).run(time, keyId);
      this.recordKeyAccessLogDb(keyId, existing.owner, actorEmail, 'revoked', `Key revoked by ${actorEmail}`, time);
      return this.findKeyByIdDb(keyId)!;
    },
    deleteKeyDb(id: string) {
      const res = db.prepare(`DELETE FROM crypto_keys WHERE id = ?`).run(id);
      return res.changes > 0;
    },
    clearKeysDb() {
      db.prepare(`DELETE FROM crypto_keys`).run();
      db.prepare(`DELETE FROM key_access_logs`).run();
    },
    createVaultFileDb(input: {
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
    }): VaultFileSummary {
      const isZk = Boolean(input.zeroKnowledge);
      const storedKeyHex = isZk ? '0'.repeat(64) : input.keyHex;
      db.prepare(
        `INSERT INTO vault_files (
          id, owner, filename, mime_type, size, iv_hex, key_hex,
          zero_knowledge, wrapped_key_hex, key_wrap_salt_hex, key_wrap_iv_hex,
          access_permission, expires_at, cipher_len, cipher_base64, sha256_hex,
          download_count, last_downloaded_at, time, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?)`,
      ).run(
        input.id,
        input.owner,
        input.filename,
        input.mimeType,
        input.size,
        input.ivHex,
        storedKeyHex,
        isZk ? 1 : 0,
        input.wrappedKeyHex ?? null,
        input.keyWrapSaltHex ?? null,
        input.keyWrapIvHex ?? null,
        input.accessPermission ?? 'download',
        input.expiresAt ?? null,
        input.cipherLen,
        input.cipherBase64,
        input.sha256Hex,
        input.time,
        Date.now(),
      );
      const insRecipient = db.prepare(`INSERT INTO vault_file_recipients (file_id, recipient_email) VALUES (?, ?)`);
      for (const email of input.recipients) {
        insRecipient.run(input.id, email);
      }
      const row = db.prepare(`SELECT * FROM vault_files WHERE id = ? LIMIT 1`).get(input.id) as Record<string, unknown>;
      return mapFileSummary(row, input.recipients);
    },
    listFilesSharedWithMeDb(recipientEmail: string): VaultFileSummary[] {
      const rows = db
        .prepare(
          `SELECT vf.* FROM vault_files vf
           INNER JOIN vault_file_recipients vfr ON vfr.file_id = vf.id
           WHERE vfr.recipient_email = ?
           ORDER BY vf.created_at DESC`,
        )
        .all(recipientEmail) as Array<Record<string, unknown>>;
      return rows.map((r) => mapFileSummary(r, [recipientEmail]));
    },
    listFilesSharedByMeDb(ownerEmail: string): VaultFileSummary[] {
      const rows = db.prepare(`SELECT * FROM vault_files WHERE owner = ? ORDER BY created_at DESC`).all(ownerEmail) as Array<
        Record<string, unknown>
      >;
      if (rows.length === 0) return [];
      const recStmt = db.prepare(`SELECT recipient_email FROM vault_file_recipients WHERE file_id = ?`);
      return rows.map((r) => {
        const recs = (recStmt.all(String(r.id)) as Array<{ recipient_email: string }>).map((x) => x.recipient_email);
        return mapFileSummary(r, recs);
      });
    },
    listAllAccessibleFilesDb(userEmail: string): VaultFileSummary[] {
      const sharedWithMe = this.listFilesSharedWithMeDb(userEmail);
      const sharedByMe = this.listFilesSharedByMeDb(userEmail);
      const seen = new Set<string>();
      const out: VaultFileSummary[] = [];
      for (const f of [...sharedWithMe, ...sharedByMe]) {
        if (!seen.has(f.id)) {
          seen.add(f.id);
          out.push(f);
        }
      }
      return out;
    },
    getAuthorizedFilePayloadDb(
      fileId: string,
      callerEmail: string,
      incrementDownload = false,
      downloadTime?: string,
      callerIp = 'unknown',
    ): { file?: VaultFileFull; deniedReason?: 'expired' | 'view_only' } | null {
      const fileRow = db.prepare(`SELECT * FROM vault_files WHERE id = ? LIMIT 1`).get(fileId) as Record<string, unknown> | undefined;
      if (!fileRow) return null;
      const recipientRows = db
        .prepare(`SELECT recipient_email FROM vault_file_recipients WHERE file_id = ?`)
        .all(fileId) as Array<{ recipient_email: string }>;
      const recipientEmails = recipientRows.map((r) => r.recipient_email);
      const isOwner = String(fileRow.owner) === callerEmail;
      const isRecipient = recipientEmails.includes(callerEmail);
      if (!isOwner && !isRecipient) return null;

      if (fileRow.expires_at && !isOwner) {
        const expMs = new Date(String(fileRow.expires_at)).getTime();
        if (!Number.isNaN(expMs) && Date.now() > expMs) {
          return { deniedReason: 'expired' };
        }
      }

      const permission = String(fileRow.access_permission || 'download') as FileAccessPermission;
      if (incrementDownload && permission === 'view_only' && !isOwner) {
        return { deniedReason: 'view_only' };
      }

      if (downloadTime) {
        db.prepare(
          `INSERT INTO file_download_logs (id, file_id, downloader_email, action, ip, time, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
        ).run(uid(), fileId, callerEmail, incrementDownload ? 'download' : 'review', callerIp, downloadTime, Date.now());
      }

      let downloadCount = Number(fileRow.download_count ?? 0);
      let lastDownloadedAt = fileRow.last_downloaded_at ? String(fileRow.last_downloaded_at) : null;
      if (incrementDownload && downloadTime) {
        db.prepare(`UPDATE vault_files SET download_count = download_count + 1, last_downloaded_at = ? WHERE id = ?`).run(
          downloadTime,
          fileId,
        );
        downloadCount += 1;
        lastDownloadedAt = downloadTime;
      }

      const visibleRecipients = isOwner ? recipientEmails : [callerEmail];
      const summary = mapFileSummary(
        { ...fileRow, download_count: downloadCount, last_downloaded_at: lastDownloadedAt },
        visibleRecipients,
      );
      return {
        file: {
          ...summary,
          cipherBase64: String(fileRow.cipher_base64),
        },
      };
    },
    listFileDownloadLogsDb(fileId: string, ownerEmail: string) {
      const owned = db.prepare(`SELECT id FROM vault_files WHERE id = ? AND owner = ? LIMIT 1`).get(fileId, ownerEmail);
      if (!owned) return null;
      const rows = db
        .prepare(`SELECT * FROM file_download_logs WHERE file_id = ? ORDER BY created_at DESC LIMIT 100`)
        .all(fileId) as Array<Record<string, unknown>>;
      return rows.map((r) => ({
        id: String(r.id),
        fileId: String(r.file_id),
        downloaderEmail: String(r.downloader_email),
        action: String(r.action),
        ip: String(r.ip),
        time: String(r.time),
      }));
    },
    revokeFileRecipientDb(fileId: string, ownerEmail: string, recipientEmail: string) {
      const fileRow = db.prepare(`SELECT id FROM vault_files WHERE id = ? AND owner = ? LIMIT 1`).get(fileId, ownerEmail);
      if (!fileRow) return { found: false, remainingRecipients: [] };
      const del = db
        .prepare(`DELETE FROM vault_file_recipients WHERE file_id = ? AND recipient_email = ?`)
        .run(fileId, recipientEmail);
      if (del.changes === 0) return { found: false, remainingRecipients: [] };
      const remaining = (
        db.prepare(`SELECT recipient_email FROM vault_file_recipients WHERE file_id = ?`).all(fileId) as Array<{
          recipient_email: string;
        }>
      ).map((r) => r.recipient_email);
      return { found: true, remainingRecipients: remaining };
    },
    deleteOwnedFileDb(fileId: string, ownerEmail: string) {
      const res = db.prepare(`DELETE FROM vault_files WHERE id = ? AND owner = ?`).run(fileId, ownerEmail);
      return res.changes > 0;
    },
    clearVaultFilesDb() {
      db.prepare(`DELETE FROM vault_files`).run();
    },
    createKgcVaultDb(input: {
      owner: string;
      label: string;
      secretHex: string;
      threshold: number;
      totalShares: number;
      time: string;
    }): KgcVaultSummary {
      const shares = splitSecretShamir(input.secretHex, input.threshold, input.totalShares);
      const fingerprint = crypto.createHash('sha256').update(input.secretHex.trim().toLowerCase(), 'utf8').digest('hex');
      const vaultId = uid();
      db.prepare(
        `INSERT INTO kgc_vaults (id, owner, label, algorithm, threshold, total_shares, secret_fingerprint, status, last_reconstructed_at, time, created_at)
         VALUES (?, ?, ?, 'AES-256-GCM / GF(256) Shamir', ?, ?, ?, 'active', NULL, ?, ?)`,
      ).run(vaultId, input.owner, input.label, input.threshold, input.totalShares, fingerprint, input.time, Date.now());

      const insShare = db.prepare(
        `INSERT INTO kpa_shares (id, vault_id, authority_name, share_index, share_hex, share_digest, authority_online, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 1, ?)`,
      );
      for (const s of shares) {
        const authName = KPA_NAMES[s.index - 1] || `KPA-${s.index}`;
        insShare.run(uid(), vaultId, authName, s.index, s.shareHex, s.digestHex, Date.now());
      }
      return this.getKgcVaultByIdDb(vaultId, input.owner)!;
    },
    getKgcVaultByIdDb(vaultId: string, ownerEmail: string): KgcVaultSummary | null {
      const v = db
        .prepare(`SELECT * FROM kgc_vaults WHERE id = ? AND owner = ? LIMIT 1`)
        .get(vaultId, ownerEmail) as Record<string, unknown> | undefined;
      if (!v) return null;
      const shareRows = db
        .prepare(`SELECT * FROM kpa_shares WHERE vault_id = ? ORDER BY share_index ASC`)
        .all(vaultId) as Array<Record<string, unknown>>;
      return {
        id: String(v.id),
        owner: String(v.owner),
        label: String(v.label),
        algorithm: String(v.algorithm),
        threshold: Number(v.threshold),
        totalShares: Number(v.total_shares),
        secretFingerprint: String(v.secret_fingerprint),
        status: String(v.status),
        lastReconstructedAt: v.last_reconstructed_at ? String(v.last_reconstructed_at) : null,
        time: String(v.time),
        shares: shareRows.map((s) => ({
          id: String(s.id),
          vaultId: String(s.vault_id),
          authorityName: String(s.authority_name),
          shareIndex: Number(s.share_index),
          shareHex: String(s.share_hex),
          shareDigest: String(s.share_digest),
          authorityOnline: Boolean(s.authority_online),
        })),
      };
    },
    listKgcVaultsDb(ownerEmail: string): KgcVaultSummary[] {
      const rows = db
        .prepare(`SELECT id FROM kgc_vaults WHERE owner = ? ORDER BY created_at DESC`)
        .all(ownerEmail) as Array<{ id: string }>;
      return rows.map((r) => this.getKgcVaultByIdDb(r.id, ownerEmail)!).filter(Boolean);
    },
    setKpaOnlineStatusDb(vaultId: string, ownerEmail: string, shareIndex: number, online: boolean): KgcVaultSummary | null {
      const vault = this.getKgcVaultByIdDb(vaultId, ownerEmail);
      if (!vault) return null;
      if (!vault.shares.some((s) => s.shareIndex === shareIndex)) return null;
      db.prepare(`UPDATE kpa_shares SET authority_online = ? WHERE vault_id = ? AND share_index = ?`).run(
        online ? 1 : 0,
        vaultId,
        shareIndex,
      );
      return this.getKgcVaultByIdDb(vaultId, ownerEmail);
    },
    reconstructKgcVaultDb(
      vaultId: string,
      ownerEmail: string,
      overrideShares: Array<{ shareIndex: number; shareHex: string }> | undefined,
      time: string,
    ) {
      const vault = this.getKgcVaultByIdDb(vaultId, ownerEmail);
      if (!vault) return null;

      const onlineShares = vault.shares.filter((s) => s.authorityOnline);
      const candidatePool = overrideShares && overrideShares.length > 0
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
      const fingerprintMatched = recomputedFingerprint === vault.secretFingerprint;
      if (!fingerprintMatched) {
        return {
          ok: false as const,
          error: 'Reconstructed secret failed SHA-256 KGC fingerprint verification.',
          verificationResults,
          vault,
        };
      }

      db.prepare(`UPDATE kgc_vaults SET last_reconstructed_at = ? WHERE id = ?`).run(time, vault.id);
      return {
        ok: true as const,
        reconstructedHex,
        secretFingerprint: recomputedFingerprint,
        usedAuthorities: selected.map((s) => s.authorityName),
        verificationResults,
        vault: this.getKgcVaultByIdDb(vault.id, ownerEmail)!,
      };
    },
    deleteKgcVaultDb(vaultId: string, ownerEmail: string) {
      const res = db.prepare(`DELETE FROM kgc_vaults WHERE id = ? AND owner = ?`).run(vaultId, ownerEmail);
      return res.changes > 0;
    },
    getAdminReportsDb() {
      const allUsers = db.prepare(`SELECT status FROM users`).all() as Array<{ status: string }>;
      const allFiles = db.prepare(`SELECT * FROM vault_files ORDER BY created_at DESC`).all() as Array<Record<string, unknown>>;
      const allKeys = db.prepare(`SELECT id FROM crypto_keys`).all();
      const allLogs = db.prepare(`SELECT action FROM auth_logs`).all() as Array<{ action: string }>;
      const recStmt = db.prepare(`SELECT recipient_email FROM vault_file_recipients WHERE file_id = ?`);
      const recentFiles = allFiles.slice(0, 10).map((f) => {
        const recs = (recStmt.all(String(f.id)) as Array<{ recipient_email: string }>).map((x) => x.recipient_email);
        return mapFileSummary(f, recs);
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
    },
    getCleanupStatsDb() {
      const logsCount = (db.prepare(`SELECT COUNT(*) as c FROM auth_logs`).get() as { c: number }).c;
      const keysCount = (db.prepare(`SELECT COUNT(*) as c FROM crypto_keys`).get() as { c: number }).c;
      const filesCount = (db.prepare(`SELECT COUNT(*) as c FROM vault_files`).get() as { c: number }).c;
      return { authLogsCount: logsCount, keysCount, filesCount };
    },
    getSecurityCenterDb() {
      const logs = this.listAllAuthLogsDb();
      const blocked = this.listBlockedIps();
      const blockedSet = new Set(blocked.map((b) => b.ip));
      const rateLimitRows = db.prepare(`SELECT * FROM rate_limits`).all() as Array<{
        bucket_key: string;
        count: number;
        reset_at: number;
      }>;
      const files = db.prepare(`SELECT * FROM vault_files ORDER BY created_at DESC`).all() as Array<Record<string, unknown>>;
      const kgcCount = (db.prepare(`SELECT COUNT(*) as c FROM kgc_vaults`).get() as { c: number }).c;
      const chainVerification = this.verifyAuthLogsChainDb();

      // IP Reputation + IDS analysis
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

      // IDS Real-Time Security Alerts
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

      // File Integrity Monitoring (FIM)
      const fimResults = files.map((f) => {
        const cipherBase64 = String(f.cipher_base64 || '');
        const expectedLen = Number(f.cipher_len || 0);
        const decodedBytes = Buffer.from(cipherBase64, 'base64').byteLength;
        const ivOk = /^[a-fA-F0-9]{24}$/.test(String(f.iv_hex || ''));
        const isZk = Boolean(f.zero_knowledge);
        const keyOk = isZk
          ? Boolean(f.wrapped_key_hex && f.key_wrap_salt_hex && f.key_wrap_iv_hex)
          : /^[a-fA-F0-9]{64}$/.test(String(f.key_hex || ''));
        const hasSha256 = /^[a-fA-F0-9]{64}$/.test(String(f.sha256_hex || ''));
        const intact = decodedBytes === expectedLen && ivOk && keyOk;
        return {
          id: String(f.id),
          filename: String(f.filename),
          owner: String(f.owner),
          zeroKnowledge: isZk,
          hasSha256,
          cipherLenOk: decodedBytes === expectedLen,
          intact,
          time: String(f.time),
        };
      });

      return {
        chainVerification,
        activeRateLimits: rateLimitRows.filter((r) => r.reset_at > Date.now()).length,
        kgcVaultCount: kgcCount,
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
          databaseEngine: 'SQLite (Local Persistent Store)',
          uptimeSec: Math.round(process.uptime()),
          memoryMb: Math.round(process.memoryUsage().rss / 1024 / 1024),
          timestamp: new Date().toISOString(),
        },
      };
    },
    exportBackupSnapshotDb() {
      const config = this.getPortalConfig();
      const usersList = this.listUsersDb().map((u) => ({
        id: u.id,
        name: u.name,
        email: u.email,
        status: u.status,
        createdAt: u.createdAt,
      }));
      const keysList = this.listAllKeysDb().map((k) => ({
        id: k.id,
        owner: k.owner,
        algo: k.algo,
        status: k.status,
        version: k.version,
        expiresAt: k.expiresAt,
        time: k.time,
      }));
      const reports = this.getAdminReportsDb();
      const logs = this.listAllAuthLogsDb();
      return {
        exportedAt: new Date().toISOString(),
        requireAdminApproval: config.requireAdminApproval,
        stats: reports,
        users: usersList,
        keys: keysList,
        auditLogs: logs,
      };
    },
  };
}
