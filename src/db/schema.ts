import { relations } from 'drizzle-orm';
import { bigint, boolean, integer, pgTable, serial, text, timestamp } from 'drizzle-orm/pg-core';

export const portalSettings = pgTable('portal_settings', {
  id: serial('id').primaryKey(),
  key: text('key').notNull().unique(),
  requireAdminApproval: boolean('require_admin_approval').notNull().default(true),
  claimedAdminUsername: text('claimed_admin_username'),
  claimedAdminSalt: text('claimed_admin_salt'),
  claimedAdminPasswordHash: text('claimed_admin_password_hash'),
  claimedAt: text('claimed_at'),
});

export const users = pgTable('users', {
  id: text('id').primaryKey(),
  uid: text('uid').unique(),
  name: text('name').notNull(),
  mobile: text('mobile').notNull(),
  email: text('email').notNull().unique(),
  salt: text('salt').notNull(),
  passwordHash: text('password_hash').notNull(),
  status: text('status').notNull().default('pending'),
  passwordChangeStatus: text('password_change_status').notNull().default('none'),
  passwordChangeRequestedAt: text('password_change_requested_at'),
  createdAt: text('created_at').notNull(),
});

export const sessions = pgTable('sessions', {
  token: text('token').primaryKey(),
  id: text('id').notNull(),
  role: text('role').notNull(),
  userId: text('user_id'),
  who: text('who').notNull(),
  name: text('name').notNull(),
  ip: text('ip').notNull(),
  since: text('since').notNull(),
  expiresAt: bigint('expires_at', { mode: 'number' }).notNull(),
});

export const authLogs = pgTable('auth_logs', {
  id: text('id').primaryKey(),
  who: text('who').notNull(),
  role: text('role').notNull(),
  action: text('action').notNull(),
  ip: text('ip').notNull(),
  time: text('time').notNull(),
  prevHash: text('prev_hash'),
  entryHash: text('entry_hash'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const cryptoKeys = pgTable('crypto_keys', {
  id: text('id').primaryKey(),
  owner: text('owner').notNull(),
  key: text('key').notNull(),
  algo: text('algo').notNull(),
  status: text('status').notNull().default('active'),
  version: integer('version').notNull().default(1),
  parentKeyId: text('parent_key_id'),
  expiresAt: text('expires_at'),
  revokedAt: text('revoked_at'),
  time: text('time').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const keyAccessLogs = pgTable('key_access_logs', {
  id: text('id').primaryKey(),
  keyId: text('key_id').notNull(),
  owner: text('owner').notNull(),
  actor: text('actor').notNull(),
  action: text('action').notNull(),
  detail: text('detail').notNull(),
  time: text('time').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const vaultFiles = pgTable('vault_files', {
  id: text('id').primaryKey(),
  owner: text('owner').notNull(),
  filename: text('filename').notNull(),
  mimeType: text('mime_type').notNull(),
  size: integer('size').notNull(),
  ivHex: text('iv_hex').notNull(),
  keyHex: text('key_hex').notNull(),
  zeroKnowledge: boolean('zero_knowledge').notNull().default(false),
  wrappedKeyHex: text('wrapped_key_hex'),
  keyWrapSaltHex: text('key_wrap_salt_hex'),
  keyWrapIvHex: text('key_wrap_iv_hex'),
  accessPermission: text('access_permission').notNull().default('download'),
  expiresAt: text('expires_at'),
  cipherLen: integer('cipher_len').notNull(),
  cipherBase64: text('cipher_base64').notNull(),
  sha256Hex: text('sha256_hex'),
  downloadCount: integer('download_count').notNull().default(0),
  lastDownloadedAt: text('last_downloaded_at'),
  time: text('time').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const vaultFileRecipients = pgTable('vault_file_recipients', {
  id: serial('id').primaryKey(),
  fileId: text('file_id')
    .notNull()
    .references(() => vaultFiles.id, { onDelete: 'cascade' }),
  recipientEmail: text('recipient_email').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const fileDownloadLogs = pgTable('file_download_logs', {
  id: text('id').primaryKey(),
  fileId: text('file_id')
    .notNull()
    .references(() => vaultFiles.id, { onDelete: 'cascade' }),
  downloaderEmail: text('downloader_email').notNull(),
  action: text('action').notNull(),
  ip: text('ip').notNull(),
  time: text('time').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const kgcVaults = pgTable('kgc_vaults', {
  id: text('id').primaryKey(),
  owner: text('owner').notNull(),
  label: text('label').notNull(),
  algorithm: text('algorithm').notNull().default('AES-256-GCM / GF(256) Shamir'),
  threshold: integer('threshold').notNull(),
  totalShares: integer('total_shares').notNull(),
  secretFingerprint: text('secret_fingerprint').notNull(),
  status: text('status').notNull().default('active'),
  lastReconstructedAt: text('last_reconstructed_at'),
  time: text('time').notNull(),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const kpaShares = pgTable('kpa_shares', {
  id: text('id').primaryKey(),
  vaultId: text('vault_id')
    .notNull()
    .references(() => kgcVaults.id, { onDelete: 'cascade' }),
  authorityName: text('authority_name').notNull(),
  shareIndex: integer('share_index').notNull(),
  shareHex: text('share_hex').notNull(),
  shareDigest: text('share_digest').notNull(),
  authorityOnline: boolean('authority_online').notNull().default(true),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const blockedIps = pgTable('blocked_ips', {
  ip: text('ip').primaryKey(),
  time: text('time').notNull(),
});

export const rateLimits = pgTable('rate_limits', {
  bucketKey: text('bucket_key').primaryKey(),
  count: integer('count').notNull(),
  resetAt: bigint('reset_at', { mode: 'number' }).notNull(),
});

export const vaultFilesRelations = relations(vaultFiles, ({ many }) => ({
  recipients: many(vaultFileRecipients),
  downloadLogs: many(fileDownloadLogs),
}));

export const vaultFileRecipientsRelations = relations(vaultFileRecipients, ({ one }) => ({
  file: one(vaultFiles, {
    fields: [vaultFileRecipients.fileId],
    references: [vaultFiles.id],
  }),
}));

export const fileDownloadLogsRelations = relations(fileDownloadLogs, ({ one }) => ({
  file: one(vaultFiles, {
    fields: [fileDownloadLogs.fileId],
    references: [vaultFiles.id],
  }),
}));

export const kgcVaultsRelations = relations(kgcVaults, ({ many }) => ({
  shares: many(kpaShares),
}));

export const kpaSharesRelations = relations(kpaShares, ({ one }) => ({
  vault: one(kgcVaults, {
    fields: [kpaShares.vaultId],
    references: [kgcVaults.id],
  }),
}));
