export type PageId =
  | 'home'
  | 'about'
  | 'register'
  | 'ulogin'
  | 'uforgot'
  | 'alogin'
  | 'userdashboard'
  | 'generateKey'
  | 'keyHistory'
  | 'kgcVault'
  | 'authLogs'
  | 'uploadFile'
  | 'sharedFiles'
  | 'sharedByMe'
  | 'profile'
  | 'admindashboard'
  | 'manageUsers'
  | 'adminAuthLogs'
  | 'keyManagement'
  | 'systemReports'
  | 'activeSessions'
  | 'blockedIps'
  | 'cleanupLogs'
  | 'securityCenter';

export const USER_PAGES: PageId[] = [
  'userdashboard',
  'generateKey',
  'keyHistory',
  'kgcVault',
  'authLogs',
  'uploadFile',
  'sharedFiles',
  'sharedByMe',
  'profile',
];

export const ADMIN_PAGES: PageId[] = [
  'admindashboard',
  'manageUsers',
  'adminAuthLogs',
  'keyManagement',
  'systemReports',
  'activeSessions',
  'blockedIps',
  'cleanupLogs',
  'securityCenter',
];

export type UserStatus = 'pending' | 'authorized' | 'blocked';
export type PasswordChangeStatus = 'none' | 'pending' | 'approved';
export type KeyStatus = 'active' | 'rotated' | 'revoked';
export type FileAccessPermission = 'download' | 'view_only';

export interface UserRecord {
  id: string;
  name: string;
  mobile: string;
  email: string;
  status: UserStatus;
  passwordChangeStatus: PasswordChangeStatus;
  passwordChangeRequestedAt?: string | null;
  createdAt: string;
}

export interface AuthorizedRecipient {
  name: string;
  email: string;
}

export interface KeyRecord {
  id: string;
  owner: string;
  key: string;
  algo: string;
  status?: KeyStatus;
  version?: number;
  parentKeyId?: string | null;
  expiresAt?: string | null;
  revokedAt?: string | null;
  time: string;
}

export interface KeyAccessLogRecord {
  id: string;
  keyId: string;
  owner: string;
  actor: string;
  action: string;
  detail: string;
  time: string;
}

export interface KpaShareRecord {
  id: string;
  vaultId: string;
  authorityName: string;
  shareIndex: number;
  shareHex: string;
  shareDigest: string;
  authorityOnline: boolean;
}

export interface KgcVaultRecord {
  id: string;
  owner: string;
  label: string;
  algorithm: string;
  threshold: number;
  totalShares: number;
  secretFingerprint: string;
  status: string;
  lastReconstructedAt?: string | null;
  time: string;
  shares: KpaShareRecord[];
}

export interface AuthLogRecord {
  id: string;
  who: string;
  role: 'user' | 'admin';
  action: string;
  ip: string;
  time: string;
  prevHash?: string | null;
  entryHash?: string | null;
}

export interface FileDownloadLogRecord {
  id: string;
  fileId: string;
  downloaderEmail: string;
  action: string;
  ip: string;
  time: string;
}

export const MAX_UPLOAD_BYTES = 20 * 1024 * 1024;

export interface VaultFileRecord {
  id: string;
  owner: string;
  sharedWith: string;
  sharedWithList?: string[];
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
  sha256Hex?: string | null;
  downloadCount?: number;
  lastDownloadedAt?: string | null;
  time: string;
}

export interface VaultFilePayload extends VaultFileRecord {
  cipherBase64: string;
}

export interface BlockedIpRecord {
  ip: string;
  time: string;
}

export interface UserSession {
  role: 'user';
  id: string;
  email: string;
  name: string;
  mobile: string;
  passwordChangeStatus?: PasswordChangeStatus;
  /** Held strictly in React memory, never written to browser storage */
  token: string;
}

export interface AdminSession {
  role: 'admin';
  username: string;
  since: string;
  /** Held strictly in React memory, never written to browser storage */
  token: string;
}

export type PortalSession = UserSession | AdminSession | null;

export function bufToHex(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  const len = Math.floor(hex.length / 2);
  const buffer = new ArrayBuffer(len);
  const out = new Uint8Array(buffer);
  for (let i = 0; i < len; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function arrayBufferToBase64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  const chunkSize = 0x8000;
  let binary = '';
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

export function base64ToUint8Array(base64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(base64);
  const buffer = new ArrayBuffer(binary.length);
  const out = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

async function deriveZeroKnowledgeWrapKey(passphrase: string, saltBytes: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations: 100000,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

/**
 * Wraps the raw 256-bit file key locally using PBKDF2-SHA256 + AES-256-GCM so the server never sees the raw file key.
 */
export async function wrapKeyWithPassphrase(
  rawKeyBytes: ArrayBuffer | Uint8Array,
  passphrase: string,
): Promise<{ wrappedKeyHex: string; keyWrapSaltHex: string; keyWrapIvHex: string }> {
  const saltBytes = new Uint8Array(new ArrayBuffer(16));
  crypto.getRandomValues(saltBytes);
  const ivBytes = new Uint8Array(new ArrayBuffer(12));
  crypto.getRandomValues(ivBytes);
  const wrapKey = await deriveZeroKnowledgeWrapKey(passphrase, saltBytes);
  const keyCopy = new Uint8Array(new ArrayBuffer(rawKeyBytes.byteLength));
  keyCopy.set(rawKeyBytes instanceof Uint8Array ? rawKeyBytes : new Uint8Array(rawKeyBytes));
  const wrapped = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: ivBytes }, wrapKey, keyCopy);
  return {
    wrappedKeyHex: bufToHex(wrapped),
    keyWrapSaltHex: bufToHex(saltBytes),
    keyWrapIvHex: bufToHex(ivBytes),
  };
}

export async function unwrapKeyWithPassphrase(
  wrappedKeyHex: string,
  keyWrapSaltHex: string,
  keyWrapIvHex: string,
  passphrase: string,
): Promise<Uint8Array<ArrayBuffer>> {
  const saltBytes = hexToBytes(keyWrapSaltHex);
  const ivBytes = hexToBytes(keyWrapIvHex);
  const wrappedBytes = hexToBytes(wrappedKeyHex);
  const wrapKey = await deriveZeroKnowledgeWrapKey(passphrase, saltBytes);
  const rawBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: ivBytes }, wrapKey, wrappedBytes);
  return new Uint8Array(rawBuf);
}

export async function decryptVaultFile(
  file: VaultFilePayload,
  zeroKnowledgePassphrase?: string,
): Promise<ArrayBuffer> {
  let keyBytes: Uint8Array<ArrayBuffer>;
  if (file.zeroKnowledge) {
    if (!zeroKnowledgePassphrase || !file.wrappedKeyHex || !file.keyWrapSaltHex || !file.keyWrapIvHex) {
      throw new Error('Zero-Knowledge passphrase is required to unlock this file.');
    }
    keyBytes = await unwrapKeyWithPassphrase(
      file.wrappedKeyHex,
      file.keyWrapSaltHex,
      file.keyWrapIvHex,
      zeroKnowledgePassphrase,
    );
  } else {
    keyBytes = hexToBytes(file.keyHex);
  }
  const ivBytes = hexToBytes(file.ivHex);
  const cipherBytes = base64ToUint8Array(file.cipherBase64);
  const cryptoKey = await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv: ivBytes }, cryptoKey, cipherBytes);
}

export async function sha256HexBuf(buf: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', buf);
  return bufToHex(digest);
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function formatPortalTime(value: string): string {
  if (!value) return '';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
    second: '2-digit',
  });
}

export async function generateAes256HexKey(): Promise<string> {
  try {
    const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    const raw = await crypto.subtle.exportKey('raw', key);
    return bufToHex(raw);
  } catch {
    return bufToHex(crypto.getRandomValues(new Uint8Array(32)));
  }
}

export function isShareExpired(expiresAt?: string | null): boolean {
  if (!expiresAt) return false;
  const t = new Date(expiresAt).getTime();
  return !Number.isNaN(t) && Date.now() > t;
}

export function isKeyExpired(expiresAt?: string | null): boolean {
  if (!expiresAt) return false;
  const t = new Date(expiresAt).getTime();
  return !Number.isNaN(t) && Date.now() > t;
}
