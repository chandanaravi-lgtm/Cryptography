import { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  ArrowLeft,
  Ban,
  CheckCircle2,
  Clock,
  CloudUpload,
  Download,
  Eye,
  EyeOff,
  FileLock2,
  History,
  Key,
  KeyRound,
  Layers,
  Loader2,
  Lock,
  Mail,
  Phone,
  RefreshCw,
  RotateCw,
  Save,
  Search,
  Send,
  ServerCrash,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Unlock,
  Upload,
  User,
  UserCog,
  UserRoundCheck,
  Users,
  UserX,
  X,
  Zap,
} from 'lucide-react';
import { ActionBadge, EmptyState, PasswordStrengthMeter } from './Overlays';
import { PdfPreview } from './PdfPreview';
import type {
  AuthLogRecord,
  FileAccessPermission,
  FileDownloadLogRecord,
  KeyAccessLogRecord,
  KeyRecord,
  KgcVaultRecord,
  PageId,
  PasswordChangeStatus,
  UserSession,
  VaultFilePayload,
  VaultFileRecord,
} from '../lib/portal';
import {
  MAX_UPLOAD_BYTES,
  arrayBufferToBase64,
  bufToHex,
  decryptVaultFile,
  formatBytes,
  formatPortalTime,
  generateAes256HexKey,
  isKeyExpired,
  isShareExpired,
  sha256HexBuf,
  wrapKeyWithPassphrase,
} from '../lib/portal';

const inputClasses =
  'w-full rounded-lg border border-white/12 bg-white/5 px-3 py-[11px] text-sm text-ink outline-none transition placeholder:text-ink-dim/50 focus:border-teal-glow focus:shadow-[0_0_0_3px_rgba(0,255,213,0.12)]';

function PanelShell({
  onBack,
  icon: Icon,
  title,
  children,
}: {
  onBack: () => void;
  icon: React.ComponentType<{ className?: string }>;
  title: string;
  children: React.ReactNode;
}) {
  return (
    <div className="mx-auto w-full max-w-[780px] flex-1 px-5 py-[30px]">
      <button
        type="button"
        onClick={onBack}
        className="mb-[18px] inline-flex cursor-pointer items-center gap-1.5 border-0 bg-transparent p-0 text-[13px] text-ink-dim transition hover:text-teal-glow"
      >
        <ArrowLeft className="h-3.5 w-3.5" /> Back to Dashboard
      </button>
      <div className="rounded-2xl border border-white/12 bg-navy-800 p-7">
        <h2 className="mb-4 mt-0 flex items-center gap-2 font-serif text-2xl font-bold text-ink">
          <Icon className="h-6 w-6 text-teal-glow" />
          {title}
        </h2>
        {children}
      </div>
    </div>
  );
}

export function UserDashboardPage({
  session,
  go,
}: {
  session: UserSession;
  go: (page: PageId) => void;
}) {
  const cards: Array<{ icon: React.ComponentType<{ className?: string }>; title: string; desc: string; cta: string; page: PageId }> = [
    { icon: Key, title: 'Generate Secure Key', desc: 'Initiate cryptographic key exchange & lifecycle TTL', cta: 'Generate', page: 'generateKey' },
    { icon: History, title: 'Key History & Lifecycle', desc: 'Validate, rotate, revoke & audit key access logs', cta: 'Manage Keys', page: 'keyHistory' },
    { icon: Layers, title: 'KGC & Shamir Vault', desc: 'Split keys across KPA nodes with t-of-n reconstruction', cta: 'Open KGC', page: 'kgcVault' },
    { icon: UserRoundCheck, title: 'Login Activity', desc: 'Track your authentication history', cta: 'View', page: 'authLogs' },
    { icon: Upload, title: 'Share With Authorized Users', desc: 'Standard or Zero-Knowledge encrypted file sharing', cta: 'Share File', page: 'uploadFile' },
    { icon: Share2, title: 'Shared With Me', desc: 'Files shared strictly with your account', cta: 'Open', page: 'sharedFiles' },
    { icon: Send, title: 'Shared By Me', desc: 'Manage permissions, downloads & recipient access', cta: 'Manage', page: 'sharedByMe' },
    { icon: UserCog, title: 'Profile Settings', desc: 'Update details or request password change', cta: 'Edit', page: 'profile' },
  ];

  return (
    <div className="flex-1 px-5 py-9 text-center">
      <h2 className="mb-2 mt-0 font-serif text-[clamp(22px,3.4vw,30px)] font-bold text-teal-glow">
        Welcome, {session.name || session.email}!
      </h2>
      <p className="mb-7 text-sm text-ink-dim">Your authorized session is active. Choose an action below.</p>
      <div className="mx-auto grid max-w-[1080px] grid-cols-1 gap-[22px] sm:grid-cols-2 lg:grid-cols-3">
        {cards.map((card) => {
          const Icon = card.icon;
          return (
            <div
              key={card.page}
              className="dash-card-user rounded-2xl border border-white/12 px-5 py-[26px] text-center transition duration-300 hover:-translate-y-2 hover:border-teal-glow/35 hover:shadow-[0_16px_34px_rgba(0,255,213,0.16)]"
            >
              <Icon className="mx-auto mb-3 h-9 w-9 text-teal-glow" />
              <h3 className="my-1.5 text-[17px] font-semibold text-ink">{card.title}</h3>
              <p className="mb-4 min-h-[36px] text-[13px] text-ink-dim">{card.desc}</p>
              <button
                type="button"
                onClick={() => go(card.page)}
                className="btn-teal-gradient cursor-pointer rounded-full border-0 px-5 py-[9px] text-[13px] font-bold text-[#001b16] transition hover:scale-105"
              >
                {card.cta}
              </button>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function GenerateKeyPage({
  session,
  onSessionExpired,
  go,
  showToast,
}: {
  session: UserSession;
  onSessionExpired: () => void;
  go: (page: PageId) => void;
  showToast: (msg: string, isErr?: boolean) => void;
}) {
  const [generatedKey, setGeneratedKey] = useState('');
  const [expiresAtText, setExpiresAtText] = useState<string | null>(null);
  const [expiresInDays, setExpiresInDays] = useState<number>(0);
  const [busy, setBusy] = useState(false);

  const handleGenerate = async () => {
    setBusy(true);
    try {
      const hex = await generateAes256HexKey();
      const res = await fetch('/api/user/keys', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${session.token}`,
        },
        body: JSON.stringify({
          key: hex,
          algo: 'AES-256-GCM',
          ...(expiresInDays > 0 ? { expiresInDays } : {}),
        }),
      });
      if (res.status === 401) {
        onSessionExpired();
        return;
      }
      if (!res.ok) {
        showToast('Failed to store generated key.', true);
        return;
      }
      const data = (await res.json().catch(() => ({}))) as { key?: KeyRecord };
      setGeneratedKey(hex);
      setExpiresAtText(data.key?.expiresAt || null);
      showToast('New AES-256 key generated.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <PanelShell onBack={() => go('userdashboard')} icon={ShieldCheck} title="Generate Secure Key">
      <p className="text-sm text-ink-dim">
        Generates a real 256-bit AES key in your browser via the Web Crypto API and logs it to your key history. Optionally configure a key expiration window.
      </p>
      <div className="mt-4 max-w-[260px]">
        <label htmlFor="keyTtlSelect" className="mb-1.5 flex items-center gap-1.5 text-xs font-semibold text-ink-dim">
          <Clock className="h-3.5 w-3.5 text-teal-glow" /> Key Expiration (Optional)
        </label>
        <select
          id="keyTtlSelect"
          value={expiresInDays}
          onChange={(e) => setExpiresInDays(Number(e.target.value))}
          className={`${inputClasses} bg-navy-800`}
        >
          <option value={0}>No Expiration (Standard)</option>
          <option value={7}>7 Days</option>
          <option value={30}>30 Days</option>
          <option value={90}>90 Days</option>
          <option value={365}>1 Year</option>
        </select>
      </div>
      <div className="mb-4 mt-4">
        <button
          type="button"
          disabled={busy}
          onClick={handleGenerate}
          className="btn-teal-gradient inline-flex w-full max-w-[260px] cursor-pointer items-center justify-center gap-2 rounded-lg border-0 p-3 text-[15px] font-bold text-[#001b16] transition hover:-translate-y-[1px] hover:shadow-[0_8px_22px_rgba(0,255,213,0.25)] disabled:opacity-60"
        >
          {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Zap className="h-4 w-4" />}
          Generate AES-256 Key
        </button>
      </div>
      {generatedKey && (
        <div className="mt-3.5 rounded-[10px] border border-white/12 bg-black/35 p-3.5">
          <div className="break-all font-mono text-[13px] text-teal-glow">{generatedKey}</div>
          {expiresAtText && (
            <div className="mt-2 text-xs text-ink-dim">
              Valid until: <span className="text-ink">{formatPortalTime(expiresAtText)}</span>
            </div>
          )}
        </div>
      )}
    </PanelShell>
  );
}

function KeyStatusBadge({ record }: { record: KeyRecord }) {
  const expired = isKeyExpired(record.expiresAt);
  if (record.status === 'revoked') {
    return (
      <span className="inline-block rounded-full bg-danger/15 px-2.5 py-[3px] text-[11px] font-bold text-danger">
        Revoked
      </span>
    );
  }
  if (record.status === 'rotated') {
    return (
      <span className="inline-block rounded-full bg-amber-400/15 px-2.5 py-[3px] text-[11px] font-bold text-amber-300">
        Rotated
      </span>
    );
  }
  if (expired) {
    return (
      <span className="inline-block rounded-full bg-danger/15 px-2.5 py-[3px] text-[11px] font-bold text-danger">
        Expired
      </span>
    );
  }
  return (
    <span className="inline-block rounded-full bg-ok/15 px-2.5 py-[3px] text-[11px] font-bold text-ok">
      Active
    </span>
  );
}

export function KeyHistoryPage({
  session,
  onSessionExpired,
  go,
  showToast,
}: {
  session: UserSession;
  onSessionExpired: () => void;
  go: (page: PageId) => void;
  showToast?: (msg: string, isErr?: boolean) => void;
}) {
  const [mine, setMine] = useState<KeyRecord[]>([]);
  const [accessLogs, setAccessLogs] = useState<KeyAccessLogRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [showLogs, setShowLogs] = useState(false);

  const loadData = useCallback(async () => {
    try {
      const [keysRes, logsRes] = await Promise.all([
        fetch('/api/user/keys', { headers: { Authorization: `Bearer ${session.token}` } }),
        fetch('/api/user/key-logs', { headers: { Authorization: `Bearer ${session.token}` } }),
      ]);
      if (keysRes.status === 401 || logsRes.status === 401) {
        onSessionExpired();
        return;
      }
      const keysData = (await keysRes.json().catch(() => ({}))) as { keys?: KeyRecord[] };
      const logsData = (await logsRes.json().catch(() => ({}))) as { logs?: KeyAccessLogRecord[] };
      if (keysData.keys) setMine(keysData.keys);
      if (logsData.logs) setAccessLogs(logsData.logs);
    } finally {
      setLoading(false);
    }
  }, [session.token, onSessionExpired]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleValidate = async (id: string) => {
    setBusyId(id);
    try {
      const res = await fetch(`/api/user/keys/${encodeURIComponent(id)}/validate`, {
        headers: { Authorization: `Bearer ${session.token}` },
      });
      if (res.status === 401) {
        onSessionExpired();
        return;
      }
      const data = (await res.json().catch(() => ({}))) as { valid?: boolean; reason?: string; error?: string };
      if (!res.ok) {
        showToast?.(data.error || 'Key validation failed.', true);
        return;
      }
      showToast?.(data.reason || (data.valid ? 'Key is valid.' : 'Key is inactive.'), !data.valid);
      await loadData();
    } finally {
      setBusyId(null);
    }
  };

  const handleRotate = async (id: string) => {
    setBusyId(id);
    try {
      const freshHex = await generateAes256HexKey();
      const res = await fetch(`/api/user/keys/${encodeURIComponent(id)}/rotate`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${session.token}`,
        },
        body: JSON.stringify({ key: freshHex }),
      });
      if (res.status === 401) {
        onSessionExpired();
        return;
      }
      const data = (await res.json().catch(() => ({}))) as { key?: KeyRecord; error?: string };
      if (!res.ok) {
        showToast?.(data.error || 'Key rotation failed.', true);
        return;
      }
      showToast?.(`Rotated to v${data.key?.version ?? 2} key successfully.`);
      await loadData();
    } finally {
      setBusyId(null);
    }
  };

  const handleRevoke = async (id: string) => {
    setBusyId(id);
    try {
      const res = await fetch(`/api/user/keys/${encodeURIComponent(id)}/revoke`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${session.token}` },
      });
      if (res.status === 401) {
        onSessionExpired();
        return;
      }
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        showToast?.(data.error || 'Key revocation failed.', true);
        return;
      }
      showToast?.('Key revoked permanently.');
      await loadData();
    } finally {
      setBusyId(null);
    }
  };

  return (
    <PanelShell onBack={() => go('userdashboard')} icon={History} title="Key History & Lifecycle">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="m-0 text-sm text-ink-dim">
          Track generated keys, validate active status, rotate compromised keys to a new version, or revoke access.
        </p>
        <button
          type="button"
          onClick={() => setShowLogs((v) => !v)}
          className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-teal-glow/40 bg-teal-glow/10 px-3 py-1.5 text-xs font-semibold text-teal-glow transition hover:bg-teal-glow/20"
        >
          <History className="h-3.5 w-3.5" />
          {showLogs ? 'Hide Key Access Logs' : `Key Access Logs (${accessLogs.length})`}
        </button>
      </div>

      {loading ? (
        <div className="flex items-center justify-center gap-2 py-8 text-sm text-ink-dim">
          <Loader2 className="h-4 w-4 animate-spin text-teal-glow" /> Loading keys…
        </div>
      ) : !mine.length ? (
        <EmptyState icon={Key} message="No keys generated yet." />
      ) : (
        <div className="overflow-x-auto">
          <table className="mt-3.5 w-full border-collapse text-[13px]">
            <thead>
              <tr>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Algorithm &amp; Ver</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Status</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Key (truncated)</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Created / Expiry</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Lifecycle</th>
              </tr>
            </thead>
            <tbody>
              {mine.map((k) => {
                const isActive = (k.status || 'active') === 'active' && !isKeyExpired(k.expiresAt);
                const busy = busyId === k.id;
                return (
                  <tr key={k.id} className="hover:bg-white/[0.03]">
                    <td className="border-b border-white/12 px-3 py-2.5">
                      <div className="flex items-center gap-1.5">
                        <span className="inline-block rounded-full bg-teal-glow/15 px-2.5 py-[3px] text-[11px] font-bold text-teal-glow">
                          {k.algo}
                        </span>
                        <span className="font-mono text-[11px] text-ink-dim">v{k.version ?? 1}</span>
                      </div>
                    </td>
                    <td className="border-b border-white/12 px-3 py-2.5">
                      <KeyStatusBadge record={k} />
                    </td>
                    <td className="border-b border-white/12 px-3 py-2.5 font-mono">{k.key.slice(0, 20)}…</td>
                    <td className="border-b border-white/12 px-3 py-2.5 text-xs text-ink-dim">
                      <div>{formatPortalTime(k.time)}</div>
                      {k.expiresAt && (
                        <div className="text-[11px] text-amber-300">Exp: {formatPortalTime(k.expiresAt)}</div>
                      )}
                    </td>
                    <td className="border-b border-white/12 px-3 py-2.5">
                      <div className="flex flex-wrap gap-1.5">
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => handleValidate(k.id)}
                          className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-teal-glow/40 bg-teal-glow/10 px-2 py-1 text-[11px] font-semibold text-teal-glow transition hover:bg-teal-glow/20 disabled:opacity-50"
                        >
                          <ShieldCheck className="h-3 w-3" /> Validate
                        </button>
                        {isActive && (
                          <>
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => handleRotate(k.id)}
                              className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-ok/40 bg-ok/10 px-2 py-1 text-[11px] font-semibold text-ok transition hover:bg-ok/20 disabled:opacity-50"
                            >
                              <RotateCw className="h-3 w-3" /> Rotate
                            </button>
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => handleRevoke(k.id)}
                              className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-danger/40 bg-danger/10 px-2 py-1 text-[11px] font-semibold text-danger transition hover:bg-danger/20 disabled:opacity-50"
                            >
                              <Ban className="h-3 w-3" /> Revoke
                            </button>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {showLogs && (
        <div className="mt-6 border-t border-white/12 pt-5">
          <h3 className="mb-3 mt-0 font-serif text-lg font-bold text-ink">Key Access Audit Logs</h3>
          {accessLogs.length === 0 ? (
            <p className="text-xs text-ink-dim">No key lifecycle events recorded yet.</p>
          ) : (
            <div className="max-h-[260px] overflow-auto rounded-xl border border-white/12 bg-black/25">
              <table className="w-full border-collapse text-xs">
                <thead>
                  <tr>
                    <th className="border-b border-white/12 px-3 py-2 text-left text-[10px] font-semibold uppercase tracking-[1px] text-teal-glow">Event</th>
                    <th className="border-b border-white/12 px-3 py-2 text-left text-[10px] font-semibold uppercase tracking-[1px] text-teal-glow">Detail</th>
                    <th className="border-b border-white/12 px-3 py-2 text-left text-[10px] font-semibold uppercase tracking-[1px] text-teal-glow">Time</th>
                  </tr>
                </thead>
                <tbody>
                  {accessLogs.map((log) => (
                    <tr key={log.id} className="hover:bg-white/[0.03]">
                      <td className="border-b border-white/10 px-3 py-2 font-semibold capitalize text-teal-glow">{log.action}</td>
                      <td className="border-b border-white/10 px-3 py-2 text-ink-dim">{log.detail}</td>
                      <td className="border-b border-white/10 px-3 py-2 text-ink-dim">{formatPortalTime(log.time)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </PanelShell>
  );
}

interface KgcReconstructResponse {
  ok: boolean;
  error?: string;
  reconstructedHex?: string;
  secretFingerprint?: string;
  usedAuthorities?: string[];
  verificationResults?: Array<{
    authorityName: string;
    shareIndex: number;
    online: boolean;
    verified: boolean;
    reason: string;
  }>;
  vault?: KgcVaultRecord;
}

export function KgcVaultPage({
  session,
  onSessionExpired,
  go,
  showToast,
}: {
  session: UserSession;
  onSessionExpired: () => void;
  go: (page: PageId) => void;
  showToast: (msg: string, isErr?: boolean) => void;
}) {
  const [vaults, setVaults] = useState<KgcVaultRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [label, setLabel] = useState('');
  const [secretHex, setSecretHex] = useState('');
  const [threshold, setThreshold] = useState(3);
  const [totalShares, setTotalShares] = useState(6);
  const [busy, setBusy] = useState(false);
  const [createdSecret, setCreatedSecret] = useState<{ label: string; hex: string } | null>(null);
  const [reconstructReport, setReconstructReport] = useState<Record<string, KgcReconstructResponse>>({});
  const [tamperEdits, setTamperEdits] = useState<Record<string, Record<number, string>>>({});

  const loadVaults = useCallback(async () => {
    try {
      const res = await fetch('/api/user/kgc/vaults', {
        headers: { Authorization: `Bearer ${session.token}` },
      });
      if (res.status === 401) {
        onSessionExpired();
        return;
      }
      const data = (await res.json().catch(() => ({}))) as { vaults?: KgcVaultRecord[] };
      if (Array.isArray(data.vaults)) setVaults(data.vaults);
    } finally {
      setLoading(false);
    }
  }, [session.token, onSessionExpired]);

  useEffect(() => {
    loadVaults();
  }, [loadVaults]);

  const handleGenerateInput = async () => {
    const hex = await generateAes256HexKey();
    setSecretHex(hex);
  };

  const handleCreateVault = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!label.trim()) return;
    setBusy(true);
    try {
      const res = await fetch('/api/user/kgc/vaults', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${session.token}`,
        },
        body: JSON.stringify({
          label: label.trim(),
          threshold,
          totalShares,
          ...(secretHex.trim() ? { secretHex: secretHex.trim() } : {}),
        }),
      });
      if (res.status === 401) {
        onSessionExpired();
        return;
      }
      const data = (await res.json().catch(() => ({}))) as {
        vault?: KgcVaultRecord;
        originalSecretHex?: string;
        error?: string;
      };
      if (!res.ok) {
        showToast(data.error || 'Could not create KGC vault.', true);
        return;
      }
      if (data.vault && data.originalSecretHex) {
        setCreatedSecret({ label: data.vault.label, hex: data.originalSecretHex });
      }
      setLabel('');
      setSecretHex('');
      showToast(`Split secret across ${totalShares} KPA nodes (${threshold}-of-${totalShares} threshold).`);
      await loadVaults();
    } finally {
      setBusy(false);
    }
  };

  const toggleKpa = async (vaultId: string, shareIndex: number, nextOnline: boolean) => {
    const res = await fetch(
      `/api/user/kgc/vaults/${encodeURIComponent(vaultId)}/kpa/${shareIndex}`,
      {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${session.token}`,
        },
        body: JSON.stringify({ online: nextOnline }),
      },
    );
    if (res.status === 401) {
      onSessionExpired();
      return;
    }
    if (res.ok) {
      await loadVaults();
    }
  };

  const handleReconstruct = async (vault: KgcVaultRecord) => {
    const overrides = tamperEdits[vault.id];
    const onlineShares = vault.shares.filter((s) => s.authorityOnline);
    const body =
      overrides && Object.keys(overrides).length > 0
        ? {
            shares: onlineShares.map((s) => ({
              shareIndex: s.shareIndex,
              shareHex: overrides[s.shareIndex] ?? s.shareHex,
            })),
          }
        : {};

    const res = await fetch(`/api/user/kgc/vaults/${encodeURIComponent(vault.id)}/reconstruct`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${session.token}`,
      },
      body: JSON.stringify(body),
    });
    if (res.status === 401) {
      onSessionExpired();
      return;
    }
    const data = (await res.json().catch(() => ({}))) as KgcReconstructResponse;
    setReconstructReport((prev) => ({ ...prev, [vault.id]: data }));
    if (!data.ok) {
      showToast(data.error || 'Threshold reconstruction failed.', true);
    } else {
      showToast(`Reconstructed secret using ${data.usedAuthorities?.join(', ')}.`);
      await loadVaults();
    }
  };

  const handleDeleteVault = async (vaultId: string) => {
    const res = await fetch(`/api/user/kgc/vaults/${encodeURIComponent(vaultId)}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${session.token}` },
    });
    if (res.status === 401) {
      onSessionExpired();
      return;
    }
    if (res.ok) {
      showToast('KGC vault deleted.');
      await loadVaults();
    }
  };

  return (
    <PanelShell
      onBack={() => go('userdashboard')}
      icon={Layers}
      title="KGC &amp; KPA Shamir's Secret Sharing"
    >
      <p className="text-sm text-ink-dim">
        Implements distributed <strong className="text-ink">Key Generation Centre (KGC)</strong> splitting across independent{' '}
        <strong className="text-ink">Key Pairing Authorities (KPAs)</strong> over GF(256). Test threshold reconstruction (e.g. 3-of-6), authority failure handling, and share digest verification.
      </p>

      <form onSubmit={handleCreateVault} className="mt-4 rounded-xl border border-white/12 bg-white/[0.03] p-4">
        <h3 className="mb-3 mt-0 text-sm font-bold text-teal-glow">Split New Master Key Across KPA Authorities</h3>
        <div className="space-y-3">
          <div>
            <label htmlFor="kgcLabel" className="mb-1 block text-xs font-semibold text-ink-dim">
              Vault / Key Label
            </label>
            <input
              id="kgcLabel"
              type="text"
              required
              placeholder="e.g. Department Master AES Key"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              className={inputClasses}
            />
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="kgcThreshold" className="mb-1 block text-xs font-semibold text-ink-dim">
                Threshold (t) — Minimum Shares Required
              </label>
              <select
                id="kgcThreshold"
                value={threshold}
                onChange={(e) => setThreshold(Number(e.target.value))}
                className="w-full cursor-pointer rounded-lg border border-teal-glow/35 bg-navy-800 px-3.5 py-[11px] font-mono text-sm font-semibold text-ink outline-none transition focus:border-teal-glow focus:shadow-[0_0_0_3px_rgba(0,255,213,0.12)]"
              >
                {Array.from({ length: totalShares - 1 }, (_, i) => i + 2).map((n) => (
                  <option key={n} value={n} className="bg-navy-800 text-ink">
                    {n} share{n === 1 ? '' : 's'}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="kgcTotal" className="mb-1 block text-xs font-semibold text-ink-dim">
                Total KPAs (n) — Authorities Holding Shares
              </label>
              <select
                id="kgcTotal"
                value={totalShares}
                onChange={(e) => {
                  const nextTotal = Number(e.target.value);
                  setTotalShares(nextTotal);
                  if (threshold > nextTotal) setThreshold(nextTotal);
                }}
                className="w-full cursor-pointer rounded-lg border border-teal-glow/35 bg-navy-800 px-3.5 py-[11px] font-mono text-sm font-semibold text-ink outline-none transition focus:border-teal-glow focus:shadow-[0_0_0_3px_rgba(0,255,213,0.12)]"
              >
                {[2, 3, 4, 5, 6].map((n) => (
                  <option key={n} value={n} className="bg-navy-800 text-ink">
                    {n} KPAs
                  </option>
                ))}
              </select>
            </div>
          </div>
          <p className="m-0 text-[11px] text-ink-dim">
            Quorum: any <strong className="font-mono text-teal-glow">{threshold}</strong> of{' '}
            <strong className="font-mono text-teal-glow">{totalShares}</strong> online KPAs can reconstruct the key
            {totalShares - threshold > 0
              ? ` (tolerates up to ${totalShares - threshold} authority failure${totalShares - threshold === 1 ? '' : 's'}).`
              : ' (all authorities must be online).'}
          </p>
        </div>

        <div className="mt-3">
          <label htmlFor="kgcSecretHex" className="mb-1 block text-xs font-semibold text-ink-dim">
            Master Secret Hex (leave blank to auto-generate 256-bit key on server)
          </label>
          <div className="flex gap-2">
            <input
              id="kgcSecretHex"
              type="text"
              placeholder="Optional 64-char hex secret"
              value={secretHex}
              onChange={(e) => setSecretHex(e.target.value)}
              className={`${inputClasses} font-mono text-xs`}
            />
            <button
              type="button"
              onClick={handleGenerateInput}
              className="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded-lg border border-teal-glow/40 bg-teal-glow/10 px-3 py-2 text-xs font-semibold text-teal-glow transition hover:bg-teal-glow/20"
            >
              <Zap className="h-3.5 w-3.5" /> Random 256-bit
            </button>
          </div>
        </div>

        <button
          type="submit"
          disabled={busy}
          className="btn-teal-gradient mt-4 inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-lg border-0 p-2.5 text-sm font-bold text-[#001b16] transition hover:opacity-90 disabled:opacity-60"
        >
          {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Layers className="h-4 w-4" />}
          Split Secret ({threshold}-of-{totalShares} Shamir Shares)
        </button>
      </form>

      {createdSecret && (
        <div className="mt-4 rounded-xl border border-ok/40 bg-ok/10 p-3.5 text-xs">
          <div className="font-bold text-ok">
            KGC Split Complete for &ldquo;{createdSecret.label}&rdquo; — Original Secret Fingerprint Recorded
          </div>
          <div className="mt-1 break-all font-mono text-ink">{createdSecret.hex}</div>
        </div>
      )}

      <div className="mt-6 space-y-5">
        {loading ? (
          <div className="flex items-center justify-center gap-2 py-8 text-sm text-ink-dim">
            <Loader2 className="h-4 w-4 animate-spin text-teal-glow" /> Loading KGC vaults…
          </div>
        ) : vaults.length === 0 ? (
          <EmptyState icon={Layers} message="No Shamir KGC vaults created yet." />
        ) : (
          vaults.map((v) => {
            const onlineCount = v.shares.filter((s) => s.authorityOnline).length;
            const report = reconstructReport[v.id];
            return (
              <div key={v.id} className="rounded-xl border border-white/12 bg-black/25 p-4">
                <div className="flex flex-wrap items-start justify-between gap-2 border-b border-white/10 pb-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h4 className="m-0 font-serif text-lg font-bold text-ink">{v.label}</h4>
                      <span className="rounded-full bg-teal-glow/15 px-2.5 py-0.5 text-[11px] font-bold text-teal-glow">
                        {v.threshold}-of-{v.totalShares} Threshold
                      </span>
                      <span
                        className={`rounded-full px-2.5 py-0.5 text-[11px] font-bold ${
                          onlineCount >= v.threshold
                            ? 'bg-ok/15 text-ok'
                            : 'bg-danger/15 text-danger'
                        }`}
                      >
                        {onlineCount}/{v.totalShares} KPAs Online
                      </span>
                    </div>
                    <div className="mt-1 font-mono text-[11px] text-ink-dim">
                      SHA-256 Fingerprint: {v.secretFingerprint.slice(0, 28)}…
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => handleReconstruct(v)}
                      className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-ok/40 bg-ok/15 px-3 py-1.5 text-xs font-bold text-ok transition hover:bg-ok/25"
                    >
                      <Unlock className="h-3.5 w-3.5" /> Reconstruct Secret
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDeleteVault(v.id)}
                      aria-label={`Delete ${v.label}`}
                      className="cursor-pointer rounded-lg border border-white/12 bg-transparent p-1.5 text-danger hover:border-danger/60"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>

                <div className="mt-3 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  {v.shares.map((s) => {
                    const editedVal = tamperEdits[v.id]?.[s.shareIndex];
                    return (
                      <div
                        key={s.id}
                        className={`rounded-lg border p-2.5 text-xs ${
                          s.authorityOnline
                            ? 'border-white/12 bg-white/[0.03]'
                            : 'border-danger/35 bg-danger/[0.06] opacity-80'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-bold text-ink">
                            #{s.shareIndex} {s.authorityName}
                          </span>
                          <button
                            type="button"
                            onClick={() => toggleKpa(v.id, s.shareIndex, !s.authorityOnline)}
                            className={`inline-flex cursor-pointer items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-bold transition ${
                              s.authorityOnline
                                ? 'border-ok/40 bg-ok/15 text-ok'
                                : 'border-danger/40 bg-danger/15 text-danger'
                            }`}
                          >
                            {s.authorityOnline ? 'Online' : 'Offline (Simulated Failure)'}
                          </button>
                        </div>
                        <div className="mt-1.5 flex items-center justify-between gap-2 font-mono text-[10px] text-ink-dim">
                          <span>Digest: {s.shareDigest.slice(0, 18)}…</span>
                          {editedVal !== undefined && editedVal !== s.shareHex && (
                            <button
                              type="button"
                              onClick={() =>
                                setTamperEdits((prev) => {
                                  const nextVault = { ...(prev[v.id] || {}) };
                                  delete nextVault[s.shareIndex];
                                  return { ...prev, [v.id]: nextVault };
                                })
                              }
                              className="cursor-pointer border-0 bg-transparent p-0 font-sans text-[10px] font-semibold text-teal-glow underline hover:opacity-80"
                            >
                              Reset
                            </button>
                          )}
                        </div>
                        <input
                          type="text"
                          aria-label={`${s.authorityName} share hex`}
                          value={editedVal ?? s.shareHex}
                          onChange={(e) =>
                            setTamperEdits((prev) => ({
                              ...prev,
                              [v.id]: {
                                ...(prev[v.id] || {}),
                                [s.shareIndex]: e.target.value,
                              },
                            }))
                          }
                          className="mt-1.5 w-full rounded border border-white/10 bg-black/40 px-2 py-1 font-mono text-[11px] text-teal-glow outline-none focus:border-teal-glow"
                        />
                      </div>
                    );
                  })}
                </div>

                {report && (
                  <div
                    className={`mt-3 rounded-lg border p-3 text-xs ${
                      report.ok
                        ? 'border-ok/40 bg-ok/10 text-ok'
                        : 'border-danger/40 bg-danger/15 text-danger'
                    }`}
                  >
                    {report.ok ? (
                      <>
                        <div className="flex items-center gap-1.5 font-bold">
                          <CheckCircle2 className="h-4 w-4 shrink-0" />
                          Threshold Reconstruction Succeeded ({report.usedAuthorities?.join(', ')})
                        </div>
                        <div className="mt-1.5 break-all font-mono text-[11px] text-ink">
                          Reconstructed Secret: {report.reconstructedHex}
                        </div>
                      </>
                    ) : (
                      <div className="flex items-center gap-1.5 font-bold">
                        <ServerCrash className="h-4 w-4 shrink-0" />
                        {report.error}
                      </div>
                    )}
                    {report.verificationResults && report.verificationResults.length > 0 && (
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        {report.verificationResults.map((vr) => (
                          <span
                            key={vr.shareIndex}
                            className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                              vr.verified
                                ? 'bg-ok/20 text-ok'
                                : 'bg-danger/20 text-danger'
                            }`}
                          >
                            {vr.authorityName}: {vr.reason}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </PanelShell>
  );
}

export function UserAuthLogsPage({
  session,
  onSessionExpired,
  go,
}: {
  session: UserSession;
  onSessionExpired: () => void;
  go: (page: PageId) => void;
}) {
  const [mine, setMine] = useState<AuthLogRecord[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    fetch('/api/user/logs', { headers: { Authorization: `Bearer ${session.token}` } })
      .then((res) => {
        if (res.status === 401) {
          onSessionExpired();
          return null;
        }
        return res.json() as Promise<{ logs?: AuthLogRecord[] }>;
      })
      .then((data) => {
        if (active && data?.logs) setMine(data.logs);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [session.token, onSessionExpired]);

  return (
    <PanelShell onBack={() => go('userdashboard')} icon={UserRoundCheck} title="Login Activity">
      {loading ? (
        <div className="flex items-center justify-center gap-2 py-8 text-sm text-ink-dim">
          <Loader2 className="h-4 w-4 animate-spin text-teal-glow" /> Loading activity…
        </div>
      ) : !mine.length ? (
        <EmptyState icon={UserRoundCheck} message="No login activity recorded yet." />
      ) : (
        <div className="overflow-x-auto">
          <table className="mt-3.5 w-full border-collapse text-[13px]">
            <thead>
              <tr>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Action</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Time</th>
              </tr>
            </thead>
            <tbody>
              {mine.map((l) => (
                <tr key={l.id} className="hover:bg-white/[0.03]">
                  <td className="border-b border-white/12 px-3 py-2.5">
                    <ActionBadge action={l.action} />
                  </td>
                  <td className="border-b border-white/12 px-3 py-2.5 text-ink-dim">{formatPortalTime(l.time)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </PanelShell>
  );
}

interface RecipientVerificationState {
  status: 'idle' | 'checking' | 'authorized' | 'unauthorized';
  message: string;
  checkedEmail: string;
}

const DEFAULT_VERIFY_STATE: RecipientVerificationState = {
  status: 'idle',
  message: '',
  checkedEmail: '',
};

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function UploadFilePage({
  session,
  onSessionExpired,
  go,
  showToast,
}: {
  session: UserSession;
  onSessionExpired: () => void;
  go: (page: PageId) => void;
  showToast: (msg: string, isErr?: boolean) => void;
}) {
  const fileRef = useRef<HTMLInputElement | null>(null);
  const debounceTimersRef = useRef<Record<number, number>>({});
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [sizeAlert, setSizeAlert] = useState('');
  const [selectedCountEmails, setSelectedCountEmails] = useState(1);
  const [selectedEmails, setSelectedEmails] = useState<string[]>(['']);
  const [verifications, setVerifications] = useState<RecipientVerificationState[]>([DEFAULT_VERIFY_STATE]);
  const [zeroKnowledge, setZeroKnowledge] = useState(false);
  const [zkPassphrase, setZkPassphrase] = useState('');
  const [zkConfirm, setZkConfirm] = useState('');
  const [accessPermission, setAccessPermission] = useState<FileAccessPermission>('download');
  const [expireHours, setExpireHours] = useState<number>(0);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState<{ text: string; type: 'ok' | 'err' | 'neutral' }>({
    text: '',
    type: 'neutral',
  });
  const recipientCount = selectedCountEmails;
  const setRecipientCount = setSelectedCountEmails;

  useEffect(() => {
    const timers = debounceTimersRef.current;
    return () => {
      Object.values(timers).forEach((t) => window.clearTimeout(t));
    };
  }, []);

  const verifySingleRecipient = useCallback(
    async (
      index: number,
      rawEmail: string,
      allEmails: string[],
      notifyOnError = false,
    ): Promise<RecipientVerificationState> => {
      const cleanEmail = rawEmail.trim().toLowerCase();

      if (!cleanEmail) {
        const next: RecipientVerificationState = { ...DEFAULT_VERIFY_STATE };
        setVerifications((prev) => {
          const copy = [...prev];
          copy[index] = next;
          return copy;
        });
        return next;
      }

      if (!EMAIL_PATTERN.test(cleanEmail)) {
        const next: RecipientVerificationState = {
          status: 'unauthorized',
          message: 'Alert: Enter a valid email address format.',
          checkedEmail: cleanEmail,
        };
        setVerifications((prev) => {
          const copy = [...prev];
          copy[index] = next;
          return copy;
        });
        if (notifyOnError) showToast(next.message, true);
        return next;
      }

      const duplicate = allEmails
        .slice(0, recipientCount)
        .some((other, i) => i !== index && other.trim().toLowerCase() === cleanEmail);
      if (duplicate) {
        const next: RecipientVerificationState = {
          status: 'unauthorized',
          message: 'Alert: Duplicate email entered. Use different emails for each recipient.',
          checkedEmail: cleanEmail,
        };
        setVerifications((prev) => {
          const copy = [...prev];
          copy[index] = next;
          return copy;
        });
        if (notifyOnError) showToast(next.message, true);
        return next;
      }

      setVerifications((prev) => {
        const copy = [...prev];
        copy[index] = {
          status: 'checking',
          message: 'Checking authorization…',
          checkedEmail: cleanEmail,
        };
        return copy;
      });

      try {
        const res = await fetch('/api/user/verify-recipient', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${session.token}`,
          },
          body: JSON.stringify({ email: cleanEmail }),
        });
        if (res.status === 401) {
          onSessionExpired();
          return { ...DEFAULT_VERIFY_STATE };
        }
        const data = (await res.json().catch(() => ({}))) as {
          authorized?: boolean;
          message?: string;
        };
        const next: RecipientVerificationState = data.authorized
          ? {
              status: 'authorized',
              message: data.message || 'Authorized recipient verified.',
              checkedEmail: cleanEmail,
            }
          : {
              status: 'unauthorized',
              message: data.message || 'Not an authorized email.',
              checkedEmail: cleanEmail,
            };
        setVerifications((prev) => {
          const copy = [...prev];
          copy[index] = next;
          return copy;
        });
        if (!data.authorized && notifyOnError) {
          showToast(next.message, true);
        }
        return next;
      } catch {
        const next: RecipientVerificationState = {
          status: 'unauthorized',
          message: 'Could not verify recipient authorization right now.',
          checkedEmail: cleanEmail,
        };
        setVerifications((prev) => {
          const copy = [...prev];
          copy[index] = next;
          return copy;
        });
        if (notifyOnError) showToast(next.message, true);
        return next;
      }
    },
    [recipientCount, session.token, onSessionExpired, showToast],
  );

  const handleFileSelect = (file: File | null) => {
    setStatus({ text: '', type: 'neutral' });
    if (!file) {
      setSelectedFile(null);
      setSizeAlert('');
      return;
    }
    if (file.size > MAX_UPLOAD_BYTES) {
      const msg = `Alert: "${file.name}" (${formatBytes(file.size)}) exceeds the 20 MB maximum file size limit. Please choose a file of 20 MB or smaller.`;
      setSelectedFile(null);
      setSizeAlert(msg);
      if (fileRef.current) fileRef.current.value = '';
      showToast('File rejected: exceeds 20 MB upload limit.', true);
      return;
    }
    setSizeAlert('');
    setSelectedFile(file);
  };

  const handleDeselectFile = (e: React.MouseEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setSelectedFile(null);
    setSizeAlert('');
    setStatus({ text: '', type: 'neutral' });
    if (fileRef.current) fileRef.current.value = '';
    showToast('File deselected.');
  };

  const handleCountChange = (count: number) => {
    setRecipientCount(count);
    setSelectedEmails((prev) => {
      const next = prev.slice(0, count);
      while (next.length < count) {
        next.push('');
      }
      return next;
    });
    setVerifications((prev) => {
      const next = prev.slice(0, count);
      while (next.length < count) {
        next.push({ ...DEFAULT_VERIFY_STATE });
      }
      return next;
    });
  };

  const handleEmailChange = (index: number, value: string) => {
    const updatedEmails = [...selectedEmails];
    updatedEmails[index] = value;
    setSelectedEmails(updatedEmails);

    if (debounceTimersRef.current[index]) {
      window.clearTimeout(debounceTimersRef.current[index]);
    }

    const trimmed = value.trim().toLowerCase();
    if (!trimmed) {
      setVerifications((prev) => {
        const copy = [...prev];
        copy[index] = { ...DEFAULT_VERIFY_STATE };
        return copy;
      });
      return;
    }

    setVerifications((prev) => {
      const copy = [...prev];
      copy[index] = { ...DEFAULT_VERIFY_STATE };
      return copy;
    });

    if (EMAIL_PATTERN.test(trimmed)) {
      debounceTimersRef.current[index] = window.setTimeout(() => {
        void verifySingleRecipient(index, value, updatedEmails, false);
      }, 450);
    }
  };

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFile) {
      const msg = sizeAlert || 'Please select a file up to 20 MB first.';
      setStatus({ text: msg, type: 'err' });
      showToast(msg, true);
      return;
    }
    if (selectedFile.size > MAX_UPLOAD_BYTES) {
      const msg = `Alert: "${selectedFile.name}" (${formatBytes(selectedFile.size)}) exceeds the 20 MB limit.`;
      setSizeAlert(msg);
      setStatus({ text: msg, type: 'err' });
      showToast(msg, true);
      return;
    }

    const chosen = selectedEmails.slice(0, recipientCount).map((email) => email.trim().toLowerCase());
    if (chosen.some((email) => !email || !EMAIL_PATTERN.test(email))) {
      const msg = `Please enter all ${recipientCount} valid recipient email address(es).`;
      setStatus({ text: msg, type: 'err' });
      showToast(msg, true);
      return;
    }
    if (new Set(chosen).size !== chosen.length) {
      const msg = 'Duplicate recipient emails are not allowed. Enter different authorized users.';
      setStatus({ text: msg, type: 'err' });
      showToast(msg, true);
      return;
    }

    setBusy(true);
    setStatus({ text: 'Verifying recipient authorization…', type: 'neutral' });
    try {
      const results = await Promise.all(
        chosen.map((email, idx) => {
          const existing = verifications[idx];
          if (
            existing &&
            existing.checkedEmail === email &&
            (existing.status === 'authorized' || existing.status === 'unauthorized')
          ) {
            return Promise.resolve(existing);
          }
          return verifySingleRecipient(idx, email, chosen, false);
        }),
      );

      const unauthorizedIdx = results.findIndex((r) => r.status !== 'authorized');
      if (unauthorizedIdx !== -1) {
        const errText =
          results[unauthorizedIdx]?.message ||
          `Recipient ${unauthorizedIdx + 1} is not an authorized user.`;
        setStatus({ text: errText, type: 'err' });
        showToast(errText, true);
        setBusy(false);
        return;
      }

      if (zeroKnowledge) {
        if (zkPassphrase.length < 6) {
          const msg = 'Zero-Knowledge passphrase must be at least 6 characters.';
          setStatus({ text: msg, type: 'err' });
          showToast(msg, true);
          setBusy(false);
          return;
        }
        if (zkPassphrase !== zkConfirm) {
          const msg = 'Zero-Knowledge passphrases do not match.';
          setStatus({ text: msg, type: 'err' });
          showToast(msg, true);
          setBusy(false);
          return;
        }
      }

      setStatus({
        text: zeroKnowledge
          ? 'Computing SHA-256, encrypting file, and wrapping key locally (Zero-Knowledge)…'
          : 'Computing SHA-256 hash & encrypting in browser…',
        type: 'neutral',
      });
      const fileBuf = await selectedFile.arrayBuffer();
      const sha256Hex = await sha256HexBuf(fileBuf);
      const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const cipherBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, fileBuf);
      const rawKey = await crypto.subtle.exportKey('raw', key);
      const cipherBase64 = arrayBufferToBase64(cipherBuf);

      const wrappedPayload = zeroKnowledge
        ? await wrapKeyWithPassphrase(rawKey, zkPassphrase)
        : null;
      const expiresAt =
        expireHours > 0 ? new Date(Date.now() + expireHours * 60 * 60 * 1000).toISOString() : null;

      const res = await fetch('/api/user/files', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${session.token}`,
        },
        body: JSON.stringify({
          recipients: chosen,
          filename: selectedFile.name,
          mimeType: selectedFile.type || 'application/octet-stream',
          size: selectedFile.size,
          ivHex: bufToHex(iv),
          ...(zeroKnowledge
            ? {
                zeroKnowledge: true,
                wrappedKeyHex: wrappedPayload!.wrappedKeyHex,
                keyWrapSaltHex: wrappedPayload!.keyWrapSaltHex,
                keyWrapIvHex: wrappedPayload!.keyWrapIvHex,
              }
            : {
                zeroKnowledge: false,
                keyHex: bufToHex(rawKey),
              }),
          accessPermission,
          expiresAt,
          cipherLen: cipherBuf.byteLength,
          cipherBase64,
          sha256Hex,
        }),
      });
      if (res.status === 401) {
        onSessionExpired();
        return;
      }
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        const errMsg =
          data.error ||
          (res.status === 413
            ? 'Encrypted file exceeds the maximum 20 MB upload limit.'
            : `Upload failed (HTTP ${res.status}).`);
        setStatus({ text: errMsg, type: 'err' });
        showToast(errMsg, true);
        return;
      }

      setStatus({
        text: zeroKnowledge
          ? `Zero-Knowledge encrypted file shared with ${chosen.length} user${chosen.length === 1 ? '' : 's'}! Share the passphrase separately.`
          : `File encrypted (AES-256-GCM + SHA-256) and shared with ${chosen.length} authorized user${chosen.length === 1 ? '' : 's'}!`,
        type: 'ok',
      });
      showToast(zeroKnowledge ? 'Zero-Knowledge file encrypted & shared.' : 'File encrypted & shared.');
      setSelectedFile(null);
      setSizeAlert('');
      setRecipientCount(1);
      setSelectedEmails(['']);
      setVerifications([{ ...DEFAULT_VERIFY_STATE }]);
      setZeroKnowledge(false);
      setZkPassphrase('');
      setZkConfirm('');
      setAccessPermission('download');
      setExpireHours(0);
      if (fileRef.current) fileRef.current.value = '';
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Unknown error';
      setStatus({ text: `Encryption failed: ${message}`, type: 'err' });
    } finally {
      setBusy(false);
    }
  };

  return (
    <PanelShell onBack={() => go('userdashboard')} icon={CloudUpload} title="Share With Authorized Users">
      <p className="text-sm text-ink-dim">
        Any file type up to <strong className="text-ink">20 MB</strong> is hashed (SHA-256) and encrypted in your browser with AES-256-GCM before upload. Select how many people (1 to 5) you want to share with, then enter and verify each email.
      </p>

      <form onSubmit={handleUpload} className="mt-4">
        <div className="mb-[18px]">
          <span className="mb-1.5 flex items-center gap-1.5 text-[13px] font-semibold text-ink-dim">
            <FileLock2 className="h-3.5 w-3.5 text-teal-glow" /> Select Any File Type (Max 20 MB)
          </span>
          <div className="relative">
            {selectedFile && (
              <button
                type="button"
                onClick={handleDeselectFile}
                aria-label="Deselect file"
                title="Deselect file"
                className="absolute right-2.5 top-2.5 z-10 inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-full border border-danger/45 bg-navy-900/90 text-danger transition hover:border-danger hover:bg-danger/20"
              >
                <X className="h-4 w-4" />
              </button>
            )}
            <label
              className={`block cursor-pointer rounded-xl border-2 border-dashed p-6 text-center text-[13px] transition ${
                selectedFile
                  ? 'border-teal-glow/50 bg-teal-glow/[0.04] pr-11 text-ink'
                  : 'border-white/12 text-ink-dim hover:border-teal-glow hover:text-teal-glow'
              }`}
            >
              <FileLock2 className={`mx-auto mb-2 h-6 w-6 ${selectedFile ? 'text-teal-glow' : ''}`} />
              <span className="break-all">
                {selectedFile
                  ? `${selectedFile.name} (${formatBytes(selectedFile.size)}${selectedFile.type ? ` • ${selectedFile.type}` : ''})`
                  : 'Click to choose any file type up to 20 MB'}
              </span>
              <input
                ref={fileRef}
                type="file"
                accept="*/*"
                className="hidden"
                onChange={(e) => handleFileSelect(e.target.files?.[0] || null)}
              />
            </label>
          </div>
          {sizeAlert && (
            <div
              role="alert"
              className="mt-2.5 flex items-start gap-2 rounded-lg border border-danger/50 bg-danger/15 p-3 text-xs font-medium text-danger"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{sizeAlert}</span>
            </div>
          )}
        </div>

        <div className="mb-[18px]">
          <span className="mb-2 flex items-center gap-1.5 text-[13px] font-semibold text-ink-dim">
            <Users className="h-3.5 w-3.5 text-teal-glow" /> Number of People to Share With (up to 5)
          </span>
          <div className="grid grid-cols-5 gap-2">
            {[1, 2, 3, 4, 5].map((num) => (
              <button
                key={num}
                type="button"
                onClick={() => handleCountChange(num)}
                className={`cursor-pointer rounded-lg border py-2 text-sm font-bold transition ${
                  recipientCount === num
                    ? 'border-teal-glow bg-teal-glow/20 text-teal-glow'
                    : 'border-white/12 bg-white/5 text-ink-dim hover:border-white/30 hover:text-ink'
                }`}
              >
                {num} {num === 1 ? 'User' : 'Users'}
              </button>
            ))}
          </div>
        </div>

        <div className="mb-[18px] space-y-3.5">
          {Array.from({ length: recipientCount }).map((_, idx) => {
            const currentVal = selectedEmails[idx] || '';
            const vState = verifications[idx] || DEFAULT_VERIFY_STATE;
            const isVerifiedMatch =
              vState.status === 'authorized' &&
              vState.checkedEmail === currentVal.trim().toLowerCase();
            const isErrorMatch =
              vState.status === 'unauthorized' &&
              vState.checkedEmail === currentVal.trim().toLowerCase();

            return (
              <div key={idx} className="rounded-xl border border-white/10 bg-white/[0.02] p-3">
                <label
                  htmlFor={`recipient-email-${idx}`}
                  className="mb-1.5 flex items-center gap-1.5 text-[13px] font-semibold text-ink-dim"
                >
                  <Mail className="h-3.5 w-3.5 text-teal-glow" /> Recipient {idx + 1} Email Address
                </label>
                <div className="flex gap-2">
                  <input
                    id={`recipient-email-${idx}`}
                    type="email"
                    required
                    placeholder="Enter authorized user email (e.g. colleague@domain.com)"
                    value={currentVal}
                    onChange={(e) => handleEmailChange(idx, e.target.value)}
                    onBlur={() => {
                      if (currentVal.trim()) {
                        void verifySingleRecipient(idx, currentVal, selectedEmails, false);
                      }
                    }}
                    className={`${inputClasses} ${
                      isVerifiedMatch
                        ? 'border-ok focus:border-ok'
                        : isErrorMatch
                          ? 'border-danger focus:border-danger'
                          : ''
                    }`}
                  />
                  <button
                    type="button"
                    disabled={!currentVal.trim() || vState.status === 'checking'}
                    onClick={() => void verifySingleRecipient(idx, currentVal, selectedEmails, true)}
                    className="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-lg border border-teal-glow/40 bg-teal-glow/10 px-3.5 py-2 text-xs font-semibold text-teal-glow transition hover:bg-teal-glow/20 disabled:cursor-not-allowed disabled:opacity-45"
                  >
                    {vState.status === 'checking' ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <ShieldCheck className="h-3.5 w-3.5" />
                    )}
                    Verify Email
                  </button>
                </div>

                {vState.status === 'checking' && (
                  <p className="m-0 mt-2 flex items-center gap-1.5 text-xs text-ink-dim">
                    <Loader2 className="h-3.5 w-3.5 animate-spin text-teal-glow" />
                    {vState.message}
                  </p>
                )}

                {isVerifiedMatch && (
                  <div className="mt-2 flex items-center gap-1.5 rounded-md border border-ok/35 bg-ok/10 px-2.5 py-1.5 text-xs font-medium text-ok">
                    <CheckCircle2 className="h-4 w-4 shrink-0" />
                    <span>{vState.message}</span>
                  </div>
                )}

                {isErrorMatch && (
                  <div
                    role="alert"
                    className="mt-2 flex items-center gap-1.5 rounded-md border border-danger/40 bg-danger/15 px-2.5 py-1.5 text-xs font-medium text-danger"
                  >
                    <AlertCircle className="h-4 w-4 shrink-0" />
                    <span>{vState.message}</span>
                  </div>
                )}
              </div>
            );
          })}
        </div>

        <div className="mb-[18px] rounded-xl border border-white/12 bg-white/[0.03] p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="flex items-center gap-1.5 text-[13px] font-semibold text-ink">
                <Lock className="h-3.5 w-3.5 text-teal-glow" />
                Zero-Knowledge Mode (Optional)
              </div>
              <p className="m-0 mt-0.5 text-xs text-ink-dim">
                When enabled, the server never receives or stores your raw encryption key—recipients must enter your passphrase locally to unwrap the key.
              </p>
            </div>
            <label className="inline-flex cursor-pointer items-center gap-2 text-xs font-bold text-teal-glow">
              <input
                type="checkbox"
                checked={zeroKnowledge}
                onChange={(e) => setZeroKnowledge(e.target.checked)}
                className="h-4 w-4 accent-[#00ffd5]"
              />
              {zeroKnowledge ? 'Zero-Knowledge ON' : 'Standard Vault Mode'}
            </label>
          </div>

          {zeroKnowledge && (
            <div className="mt-3 grid grid-cols-1 gap-3 border-t border-white/10 pt-3 sm:grid-cols-2">
              <div>
                <label htmlFor="zkPass" className="mb-1 block text-xs font-semibold text-ink-dim">
                  Zero-Knowledge Passphrase (min 6 chars)
                </label>
                <input
                  id="zkPass"
                  type="password"
                  required={zeroKnowledge}
                  minLength={6}
                  placeholder="Enter secret passphrase"
                  value={zkPassphrase}
                  onChange={(e) => setZkPassphrase(e.target.value)}
                  className={inputClasses}
                />
              </div>
              <div>
                <label htmlFor="zkConfirm" className="mb-1 block text-xs font-semibold text-ink-dim">
                  Confirm Passphrase
                </label>
                <input
                  id="zkConfirm"
                  type="password"
                  required={zeroKnowledge}
                  minLength={6}
                  placeholder="Re-enter secret passphrase"
                  value={zkConfirm}
                  onChange={(e) => setZkConfirm(e.target.value)}
                  className={inputClasses}
                />
              </div>
            </div>
          )}

          <div className="mt-3 grid grid-cols-1 gap-3 border-t border-white/10 pt-3 sm:grid-cols-2">
            <div>
              <label htmlFor="accessPerm" className="mb-1 block text-xs font-semibold text-ink-dim">
                Recipient Access Permission
              </label>
              <select
                id="accessPerm"
                value={accessPermission}
                onChange={(e) => setAccessPermission(e.target.value as FileAccessPermission)}
                className={`${inputClasses} bg-navy-800`}
              >
                <option value="download">View &amp; Download (Default)</option>
                <option value="view_only">View Only (Download Disabled)</option>
              </select>
            </div>
            <div>
              <label htmlFor="expireHours" className="mb-1 block text-xs font-semibold text-ink-dim">
                Share Expiration
              </label>
              <select
                id="expireHours"
                value={expireHours}
                onChange={(e) => setExpireHours(Number(e.target.value))}
                className={`${inputClasses} bg-navy-800`}
              >
                <option value={0}>Never Expires</option>
                <option value={1}>1 Hour</option>
                <option value={24}>24 Hours</option>
                <option value={168}>7 Days</option>
                <option value={720}>30 Days</option>
              </select>
            </div>
          </div>
        </div>

        <button
          type="submit"
          disabled={busy || !selectedFile || Boolean(sizeAlert)}
          className="btn-teal-gradient inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-lg border-0 p-3 text-[15px] font-bold text-[#001b16] transition hover:-translate-y-[1px] hover:shadow-[0_8px_22px_rgba(0,255,213,0.25)] disabled:cursor-not-allowed disabled:opacity-55"
        >
          {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <CloudUpload className="h-4 w-4" />}
          {zeroKnowledge ? 'Zero-Knowledge Encrypt & Share' : 'Encrypt & Share'} With {recipientCount} User{recipientCount === 1 ? '' : 's'}
        </button>
        <p
          className={`mt-2 min-h-[18px] text-center text-[13px] ${
            status.type === 'ok' ? 'text-ok' : status.type === 'err' ? 'text-danger' : 'text-ink-dim'
          }`}
        >
          {status.text}
        </p>
      </form>
    </PanelShell>
  );
}

interface DecryptedPreviewState {
  record: VaultFileRecord;
  buffer: ArrayBuffer;
  kind: 'pdf' | 'text' | 'image' | 'binary';
  sha256Verified: boolean;
  textContent?: string;
  imageUrl?: string;
}

const SAFE_IMAGE_MIMES = new Set(['image/png', 'image/jpeg', 'image/jpg', 'image/webp', 'image/gif']);
const TEXT_EXTENSIONS = /\.(txt|md|json|csv|log|xml|yaml|yml|ini|conf|js|ts|tsx|jsx|css|py|java|c|cpp|h|sql)$/i;

function isPdfFile(filename: string, mimeType: string): boolean {
  return mimeType === 'application/pdf' || /\.pdf$/i.test(filename);
}

function isTextPreviewable(filename: string, mimeType: string): boolean {
  if (mimeType.startsWith('text/') && mimeType !== 'text/html') return true;
  if (mimeType === 'application/json' || mimeType === 'application/xml' || mimeType === 'text/csv') return true;
  return TEXT_EXTENSIONS.test(filename);
}

function triggerDecryptedDownload(filename: string, mimeType: string, buffer: ArrayBuffer): void {
  const blob = new Blob([buffer], { type: mimeType || 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename || 'decrypted-file';
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function VaultFilesListView({
  mode,
  session,
  onSessionExpired,
  go,
  showToast,
}: {
  mode: 'shared-with-me' | 'shared-by-me';
  session: UserSession;
  onSessionExpired: () => void;
  go: (page: PageId) => void;
  showToast: (msg: string, isErr?: boolean) => void;
}) {
  const [mine, setMine] = useState<VaultFileRecord[]>([]);
  const [searchQuery, setSearchQuery] = useState('');
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [preview, setPreview] = useState<DecryptedPreviewState | null>(null);
  const [zkPrompt, setZkPrompt] = useState<{ file: VaultFileRecord; downloadMode: boolean } | null>(null);
  const [zkInput, setZkInput] = useState('');
  const [historyModal, setHistoryModal] = useState<{
    filename: string;
    logs: FileDownloadLogRecord[];
  } | null>(null);

  const isReceivedView = mode === 'shared-with-me';

  const closePreview = useCallback(() => {
    setPreview((current) => {
      if (current?.imageUrl) {
        URL.revokeObjectURL(current.imageUrl);
      }
      return null;
    });
  }, []);

  useEffect(() => {
    return () => {
      if (preview?.imageUrl) {
        URL.revokeObjectURL(preview.imageUrl);
      }
    };
  }, [preview]);

  const loadFiles = useCallback(async () => {
    try {
      const endpoint = isReceivedView ? '/api/user/files/shared-with-me' : '/api/user/files/shared-by-me';
      const res = await fetch(endpoint, { headers: { Authorization: `Bearer ${session.token}` } });
      if (res.status === 401) {
        onSessionExpired();
        return;
      }
      const data = (await res.json()) as { files?: VaultFileRecord[] };
      if (data.files) setMine(data.files);
    } finally {
      setLoading(false);
    }
  }, [isReceivedView, session.token, onSessionExpired]);

  useEffect(() => {
    loadFiles();
  }, [loadFiles]);

  const fetchAndDecrypt = async (
    id: string,
    downloadMode = false,
    passphrase?: string,
  ): Promise<{ record: VaultFilePayload; buffer: ArrayBuffer; sha256Verified: boolean } | null> => {
    setBusyId(id);
    try {
      const res = await fetch(
        `/api/user/files/${encodeURIComponent(id)}${downloadMode ? '?mode=download' : ''}`,
        { headers: { Authorization: `Bearer ${session.token}` } },
      );
      if (res.status === 401) {
        onSessionExpired();
        return null;
      }
      const data = (await res.json().catch(() => ({}))) as { file?: VaultFilePayload; error?: string };
      if (!res.ok || !data.file) {
        showToast(data.error || 'Could not retrieve encrypted file.', true);
        return null;
      }
      const buffer = await decryptVaultFile(data.file, passphrase);
      let sha256Verified = false;
      if (data.file.sha256Hex) {
        const computed = await sha256HexBuf(buffer);
        if (computed.toLowerCase() !== data.file.sha256Hex.toLowerCase()) {
          showToast('Security alert: SHA-256 integrity verification failed!', true);
          return null;
        }
        sha256Verified = true;
      }
      return { record: data.file, buffer, sha256Verified };
    } catch {
      showToast('Decryption failed: invalid Zero-Knowledge passphrase or tampered ciphertext.', true);
      return null;
    } finally {
      setBusyId(null);
    }
  };

  const openPreviewResult = (result: { record: VaultFilePayload; buffer: ArrayBuffer; sha256Verified: boolean }) => {
    const { record, buffer, sha256Verified } = result;
    const mime = (record.mimeType || '').toLowerCase();

    if (isPdfFile(record.filename, mime)) {
      closePreview();
      setPreview({ record, buffer, kind: 'pdf', sha256Verified });
      return;
    }

    if (SAFE_IMAGE_MIMES.has(mime)) {
      const blob = new Blob([buffer], { type: mime });
      const imageUrl = URL.createObjectURL(blob);
      closePreview();
      setPreview({ record, buffer, kind: 'image', sha256Verified, imageUrl });
      return;
    }

    if (isTextPreviewable(record.filename, mime)) {
      const decoder = new TextDecoder('utf-8', { fatal: false });
      const textContent = decoder.decode(buffer);
      closePreview();
      setPreview({ record, buffer, kind: 'text', sha256Verified, textContent });
      return;
    }

    closePreview();
    setPreview({ record, buffer, kind: 'binary', sha256Verified });
  };

  const handleDownload = async (file: VaultFileRecord, passphrase?: string) => {
    if (file.zeroKnowledge && !passphrase) {
      setZkInput('');
      setZkPrompt({ file, downloadMode: true });
      return;
    }
    const result = await fetchAndDecrypt(file.id, true, passphrase);
    if (!result) return;
    triggerDecryptedDownload(result.record.filename, result.record.mimeType, result.buffer);
    showToast(
      result.sha256Verified
        ? `SHA-256 verified & downloaded ${result.record.filename}.`
        : `Decrypted & downloaded ${result.record.filename}.`,
    );
    if (!isReceivedView) {
      loadFiles();
    }
  };

  const handleReview = async (file: VaultFileRecord, passphrase?: string) => {
    if (file.zeroKnowledge && !passphrase) {
      setZkInput('');
      setZkPrompt({ file, downloadMode: false });
      return;
    }
    const result = await fetchAndDecrypt(file.id, false, passphrase);
    if (!result) return;
    openPreviewResult(result);
  };

  const handleZkSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!zkPrompt || !zkInput) return;
    const target = zkPrompt;
    const pass = zkInput;
    setZkPrompt(null);
    setZkInput('');
    if (target.downloadMode) {
      await handleDownload(target.file, pass);
    } else {
      await handleReview(target.file, pass);
    }
  };

  const openDownloadHistory = async (file: VaultFileRecord) => {
    const res = await fetch(`/api/user/files/${encodeURIComponent(file.id)}/downloads`, {
      headers: { Authorization: `Bearer ${session.token}` },
    });
    if (res.status === 401) {
      onSessionExpired();
      return;
    }
    const data = (await res.json().catch(() => ({}))) as { logs?: FileDownloadLogRecord[]; error?: string };
    if (!res.ok) {
      showToast(data.error || 'Could not load download history.', true);
      return;
    }
    setHistoryModal({ filename: file.filename, logs: data.logs || [] });
  };

  const revokeRecipient = async (fileId: string, recipientEmail: string) => {
    const res = await fetch(
      `/api/user/files/${encodeURIComponent(fileId)}/recipients/${encodeURIComponent(recipientEmail)}`,
      {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${session.token}` },
      },
    );
    if (res.status === 401) {
      onSessionExpired();
      return;
    }
    const data = (await res.json().catch(() => ({}))) as { error?: string };
    if (!res.ok) {
      showToast(data.error || 'Could not revoke recipient access.', true);
      return;
    }
    showToast(`Revoked access for ${recipientEmail}.`);
    loadFiles();
  };

  const removeFile = async (id: string) => {
    const res = await fetch(`/api/user/files/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${session.token}` },
    });
    if (res.status === 401) {
      onSessionExpired();
      return;
    }
    if (res.ok) {
      showToast('File removed from vault.');
      loadFiles();
    }
  };

  const q = searchQuery.trim().toLowerCase();
  const filtered = mine.filter((f) => {
    if (!q) return true;
    const recipientText = (f.sharedWithList?.length ? f.sharedWithList.join(' ') : f.sharedWith).toLowerCase();
    return (
      f.filename.toLowerCase().includes(q) ||
      f.owner.toLowerCase().includes(q) ||
      recipientText.includes(q) ||
      (f.mimeType || '').toLowerCase().includes(q)
    );
  });

  return (
    <PanelShell
      onBack={() => go('userdashboard')}
      icon={isReceivedView ? Share2 : Send}
      title={isReceivedView ? 'Shared With Me' : 'Shared By Me'}
    >
      <p className="mt-0 text-sm text-ink-dim">
        {isReceivedView
          ? 'Only files explicitly shared with your account appear here. Click Review or Download to decrypt and verify integrity locally.'
          : 'Encrypted files you uploaded and shared with selected authorized users. Track downloads or revoke recipient access anytime.'}
      </p>

      {!loading && mine.length > 0 && (
        <div className="relative mt-3.5">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-dim" />
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder={
              isReceivedView
                ? 'Search received files by filename, sender email, or file type…'
                : 'Search shared files by filename, recipient email, or file type…'
            }
            aria-label={isReceivedView ? 'Search Shared With Me files' : 'Search Shared By Me files'}
            className={`${inputClasses} pl-9 pr-9`}
          />
          {searchQuery && (
            <button
              type="button"
              onClick={() => setSearchQuery('')}
              aria-label="Clear search"
              className="absolute right-2.5 top-1/2 -translate-y-1/2 cursor-pointer border-0 bg-transparent p-1 text-ink-dim hover:text-ink"
            >
              <X className="h-4 w-4" />
            </button>
          )}
        </div>
      )}

      {loading ? (
        <div className="flex items-center justify-center gap-2 py-8 text-sm text-ink-dim">
          <Loader2 className="h-4 w-4 animate-spin text-teal-glow" /> Loading files…
        </div>
      ) : !mine.length ? (
        <EmptyState
          icon={isReceivedView ? Share2 : Send}
          message={
            isReceivedView
              ? 'No files have been shared with your account yet.'
              : 'You have not shared any encrypted files yet.'
          }
        />
      ) : !filtered.length ? (
        <div className="px-2.5 py-8 text-center text-sm text-ink-dim">
          <Search className="mx-auto mb-2 h-7 w-7 text-ink-dim" />
          <p className="m-0">No files match &ldquo;{searchQuery}&rdquo;.</p>
          <button
            type="button"
            onClick={() => setSearchQuery('')}
            className="mt-2 cursor-pointer border-0 bg-transparent text-xs font-semibold text-teal-glow hover:underline"
          >
            Clear search filter
          </button>
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="mt-3.5 w-full border-collapse text-[13px]">
            <thead>
              <tr>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">File</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">
                  {isReceivedView ? 'Sender' : 'Shared With'}
                </th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Size</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Security</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((f) => {
                const isBusy = busyId === f.id;
                const recipients = f.sharedWithList?.length
                  ? f.sharedWithList
                  : f.sharedWith
                    ? [f.sharedWith]
                    : [];
                return (
                  <tr key={f.id} className="hover:bg-white/[0.03]">
                    <td className="border-b border-white/12 px-3 py-2.5">
                      <div className="inline-flex items-center gap-1.5 font-medium text-ink">
                        <FileLock2 className="h-4 w-4 shrink-0 text-teal-glow" />
                        <span>{f.filename}</span>
                      </div>
                      <div className="mt-0.5 text-[11px] text-ink-dim">{formatPortalTime(f.time)}</div>
                    </td>
                    <td className="border-b border-white/12 px-3 py-2.5">
                      {isReceivedView ? (
                        <div className="text-xs text-ink">{f.owner}</div>
                      ) : recipients.length === 0 ? (
                        <span className="text-xs text-ink-dim">All recipients revoked</span>
                      ) : (
                        <div className="flex flex-col gap-1">
                          {recipients.map((email) => (
                            <div key={email} className="flex items-center gap-1.5 text-xs text-ink">
                              <span>{email}</span>
                              <button
                                type="button"
                                onClick={() => revokeRecipient(f.id, email)}
                                title={`Revoke access for ${email}`}
                                aria-label={`Revoke access for ${email}`}
                                className="inline-flex cursor-pointer items-center rounded border border-danger/30 bg-danger/10 p-0.5 text-danger transition hover:bg-danger/25"
                              >
                                <UserX className="h-3 w-3" />
                              </button>
                            </div>
                          ))}
                        </div>
                      )}
                    </td>
                    <td className="border-b border-white/12 px-3 py-2.5">{formatBytes(f.size)}</td>
                    <td className="border-b border-white/12 px-3 py-2.5">
                      <div className="flex flex-col items-start gap-1">
                        <span className="inline-block rounded-full bg-ok/15 px-2.5 py-[3px] text-[11px] font-bold text-ok">
                          AES-256-GCM
                        </span>
                        {f.zeroKnowledge && (
                          <span className="inline-flex items-center gap-1 rounded-full bg-amber-400/15 px-2 py-[2px] text-[10px] font-bold text-amber-300">
                            <Lock className="h-2.5 w-2.5" /> Zero-Knowledge
                          </span>
                        )}
                        {f.accessPermission === 'view_only' && (
                          <span className="inline-block rounded-full bg-pink-glow/15 px-2 py-[2px] text-[10px] font-bold text-pink-glow">
                            View Only
                          </span>
                        )}
                        {f.expiresAt && (
                          <span
                            className={`inline-block rounded-full px-2 py-[2px] text-[10px] font-semibold ${
                              isShareExpired(f.expiresAt)
                                ? 'bg-danger/15 text-danger'
                                : 'bg-white/10 text-ink-dim'
                            }`}
                          >
                            {isShareExpired(f.expiresAt) ? 'Expired' : `Exp: ${formatPortalTime(f.expiresAt)}`}
                          </span>
                        )}
                        {f.sha256Hex && (
                          <span className="inline-block rounded-full bg-teal-glow/12 px-2 py-[2px] text-[10px] font-semibold text-teal-glow">
                            SHA-256
                          </span>
                        )}
                        {!isReceivedView && (
                          <span className="text-[11px] text-ink-dim">
                            Downloads: {f.downloadCount ?? 0}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="border-b border-white/12 px-3 py-2.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {(() => {
                          const expiredForRecipient = isReceivedView && isShareExpired(f.expiresAt);
                          const viewOnlyForRecipient = isReceivedView && f.accessPermission === 'view_only';
                          return (
                            <>
                              <button
                                type="button"
                                disabled={isBusy || expiredForRecipient}
                                onClick={() => handleReview(f)}
                                className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-teal-glow/40 bg-teal-glow/10 px-2.5 py-1.5 text-xs font-semibold text-teal-glow transition hover:bg-teal-glow/20 disabled:cursor-not-allowed disabled:opacity-40"
                              >
                                {isBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Eye className="h-3.5 w-3.5" />}
                                Review
                              </button>
                              <button
                                type="button"
                                disabled={isBusy || expiredForRecipient || viewOnlyForRecipient}
                                title={viewOnlyForRecipient ? 'Download disabled (View Only)' : undefined}
                                onClick={() => handleDownload(f)}
                                className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-ok/40 bg-ok/10 px-2.5 py-1.5 text-xs font-semibold text-ok transition hover:bg-ok/20 disabled:cursor-not-allowed disabled:opacity-40"
                              >
                                <Download className="h-3.5 w-3.5" />
                                Download
                              </button>
                            </>
                          );
                        })()}
                        {!isReceivedView && f.owner === session.email && (
                          <>
                            <button
                              type="button"
                              onClick={() => openDownloadHistory(f)}
                              title="View download & review history"
                              className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-white/12 bg-white/5 px-2.5 py-1.5 text-xs text-ink-dim transition hover:border-teal-glow/40 hover:text-teal-glow"
                            >
                              <History className="h-3.5 w-3.5" />
                              Log
                            </button>
                            <button
                              type="button"
                              onClick={() => removeFile(f.id)}
                              aria-label={`Remove ${f.filename}`}
                              className="cursor-pointer rounded-md border border-white/12 bg-transparent px-2.5 py-1.5 text-xs text-danger transition hover:border-danger/60"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {zkPrompt && (
        <div
          className="fixed inset-0 z-[1000] flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
          aria-labelledby="zk-pass-title"
        >
          <form
            onSubmit={handleZkSubmit}
            className="w-full max-w-[420px] rounded-2xl border border-amber-400/35 bg-navy-800 p-6 shadow-[0_24px_70px_rgba(0,0,0,0.65)]"
          >
            <h3 id="zk-pass-title" className="m-0 flex items-center gap-2 font-serif text-lg font-bold text-ink">
              <Lock className="h-5 w-5 text-amber-300" /> Zero-Knowledge Unlock
            </h3>
            <p className="mt-2 text-xs leading-relaxed text-ink-dim">
              &ldquo;{zkPrompt.file.filename}&rdquo; is protected with Zero-Knowledge key wrapping. Enter the passphrase provided by the sender to unwrap and decrypt locally.
            </p>
            <input
              type="password"
              autoFocus
              required
              placeholder="Enter Zero-Knowledge passphrase"
              value={zkInput}
              onChange={(e) => setZkInput(e.target.value)}
              className={`${inputClasses} mt-3`}
            />
            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setZkPrompt(null)}
                className="cursor-pointer rounded-lg border border-white/12 bg-white/5 px-4 py-2 text-xs font-semibold text-ink-dim"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="btn-teal-gradient cursor-pointer rounded-lg border-0 px-4 py-2 text-xs font-bold text-[#001b16]"
              >
                Unlock &amp; Decrypt
              </button>
            </div>
          </form>
        </div>
      )}

      {historyModal && (
        <div
          className="fixed inset-0 z-[1000] flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
        >
          <div className="flex max-h-[82vh] w-full max-w-[560px] flex-col rounded-2xl border border-white/15 bg-navy-800 p-6 shadow-[0_24px_70px_rgba(0,0,0,0.65)]">
            <div className="mb-3 flex items-center justify-between">
              <h3 className="m-0 flex items-center gap-2 font-serif text-lg font-bold text-ink">
                <History className="h-5 w-5 text-teal-glow" /> Access Log: {historyModal.filename}
              </h3>
              <button
                type="button"
                onClick={() => setHistoryModal(null)}
                className="cursor-pointer rounded-lg border border-white/12 bg-white/5 p-1.5 text-ink-dim hover:text-ink"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            {historyModal.logs.length === 0 ? (
              <p className="py-6 text-center text-xs text-ink-dim">No downloads or reviews recorded for this file yet.</p>
            ) : (
              <div className="overflow-auto rounded-xl border border-white/12 bg-black/30">
                <table className="w-full border-collapse text-xs">
                  <thead>
                    <tr>
                      <th className="border-b border-white/12 px-3 py-2 text-left text-[10px] font-semibold uppercase tracking-[1px] text-teal-glow">User</th>
                      <th className="border-b border-white/12 px-3 py-2 text-left text-[10px] font-semibold uppercase tracking-[1px] text-teal-glow">Action</th>
                      <th className="border-b border-white/12 px-3 py-2 text-left text-[10px] font-semibold uppercase tracking-[1px] text-teal-glow">IP</th>
                      <th className="border-b border-white/12 px-3 py-2 text-left text-[10px] font-semibold uppercase tracking-[1px] text-teal-glow">Time</th>
                    </tr>
                  </thead>
                  <tbody>
                    {historyModal.logs.map((entry) => (
                      <tr key={entry.id}>
                        <td className="border-b border-white/10 px-3 py-2 text-ink">{entry.downloaderEmail}</td>
                        <td className="border-b border-white/10 px-3 py-2 capitalize text-teal-glow">{entry.action}</td>
                        <td className="border-b border-white/10 px-3 py-2 font-mono text-ink-dim">{entry.ip}</td>
                        <td className="border-b border-white/10 px-3 py-2 text-ink-dim">{formatPortalTime(entry.time)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {preview && (
        <div
          className="fixed inset-0 z-[1000] flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
          aria-labelledby="preview-file-title"
        >
          <div
            className={`flex max-h-[90vh] w-full flex-col rounded-2xl border border-white/15 bg-navy-800 p-6 shadow-[0_24px_70px_rgba(0,0,0,0.65)] ${
              preview.kind === 'pdf' ? 'max-w-[920px]' : 'max-w-[680px]'
            }`}
          >
            <div className="mb-3 flex items-start justify-between gap-3">
              <div>
                <h3 id="preview-file-title" className="m-0 flex flex-wrap items-center gap-2 font-serif text-lg font-bold text-ink">
                  <ShieldCheck className="h-5 w-5 text-ok" />
                  <span>{preview.record.filename}</span>
                  {preview.sha256Verified && (
                    <span className="inline-flex items-center gap-1 rounded-full bg-ok/15 px-2.5 py-0.5 text-[11px] font-bold text-ok">
                      <CheckCircle2 className="h-3 w-3" /> SHA-256 Verified
                    </span>
                  )}
                </h3>
                <p className="m-0 mt-1 text-xs text-ink-dim">
                  AES-256-GCM authenticated &amp; decrypted in your browser &bull; {formatBytes(preview.record.size)} &bull; From {preview.record.owner}
                </p>
              </div>
              <button
                type="button"
                onClick={closePreview}
                aria-label="Close review modal"
                className="cursor-pointer rounded-lg border border-white/12 bg-white/5 p-1.5 text-ink-dim transition hover:text-ink"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mb-4 flex-1 overflow-auto rounded-xl border border-white/12 bg-black/35 p-4">
              {preview.kind === 'pdf' && (
                <PdfPreview
                  buffer={preview.buffer}
                  filename={preview.record.filename}
                  viewOnly={isReceivedView && preview.record.accessPermission === 'view_only'}
                />
              )}
              {preview.kind === 'image' && preview.imageUrl && (
                <img
                  src={preview.imageUrl}
                  alt={preview.record.filename}
                  className="mx-auto max-h-[420px] max-w-full rounded-lg object-contain"
                />
              )}
              {preview.kind === 'text' && (
                <pre className="m-0 whitespace-pre-wrap break-words font-mono text-xs leading-relaxed text-ink">
                  {preview.textContent}
                </pre>
              )}
              {preview.kind === 'binary' && (
                <div className="py-8 text-center text-sm text-ink-dim">
                  <FileLock2 className="mx-auto mb-2.5 h-8 w-8 text-teal-glow" />
                  <p className="m-0 font-semibold text-ink">
                    Unsupported Preview Format ({preview.record.mimeType || 'binary file'})
                  </p>
                  <p className="mx-auto mt-1.5 max-w-[420px] text-xs leading-relaxed text-ink-dim">
                    This file was decrypted and verified locally, but inline preview is only supported for PDF documents, standard images (PNG, JPEG, WebP, GIF), and plain-text/code files.
                    {isReceivedView && preview.record.accessPermission === 'view_only'
                      ? ' Download is disabled because this file is shared as View Only.'
                      : ' Use the button below to download the decrypted file safely.'}
                  </p>
                </div>
              )}
            </div>

            <div className="flex justify-end gap-2.5">
              <button
                type="button"
                onClick={closePreview}
                className="cursor-pointer rounded-lg border border-white/12 bg-white/5 px-4 py-2 text-[13px] font-semibold text-ink-dim transition hover:text-ink"
              >
                Close
              </button>
              {!(isReceivedView && preview.record.accessPermission === 'view_only') && (
                <button
                  type="button"
                  onClick={() =>
                    triggerDecryptedDownload(
                      preview.record.filename,
                      preview.record.mimeType,
                      preview.buffer,
                    )
                  }
                  className="btn-teal-gradient inline-flex cursor-pointer items-center gap-1.5 rounded-lg border-0 px-4 py-2 text-[13px] font-bold text-[#001b16] transition hover:opacity-90"
                >
                  <Download className="h-4 w-4" />
                  Download Decrypted File
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </PanelShell>
  );
}

export function SharedFilesPage(props: {
  session: UserSession;
  onSessionExpired: () => void;
  go: (page: PageId) => void;
  showToast: (msg: string, isErr?: boolean) => void;
}) {
  return <VaultFilesListView mode="shared-with-me" {...props} />;
}

export function SharedByMePage(props: {
  session: UserSession;
  onSessionExpired: () => void;
  go: (page: PageId) => void;
  showToast: (msg: string, isErr?: boolean) => void;
}) {
  return <VaultFilesListView mode="shared-by-me" {...props} />;
}

export function ProfilePage({
  session,
  onUpdateSession,
  onPasswordChanged,
  onSessionExpired,
  go,
  showToast,
}: {
  session: UserSession;
  onUpdateSession: (s: UserSession) => void;
  onPasswordChanged: () => void;
  onSessionExpired: () => void;
  go: (page: PageId) => void;
  showToast: (msg: string, isErr?: boolean) => void;
}) {
  const [name, setName] = useState(session.name);
  const [mobile, setMobile] = useState(session.mobile);
  const [status, setStatus] = useState<{ text: string; isErr: boolean }>({ text: '', isErr: false });

  const [pwStatus, setPwStatus] = useState<PasswordChangeStatus>(session.passwordChangeStatus || 'none');
  const [pwBusy, setPwBusy] = useState(false);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPasswords, setShowPasswords] = useState(false);
  const [pwMsg, setPwMsg] = useState<{ text: string; isErr: boolean }>({ text: '', isErr: false });

  const refreshApprovalStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/user/me', {
        headers: { Authorization: `Bearer ${session.token}` },
      });
      if (res.status === 401) {
        onSessionExpired();
        return;
      }
      const data = (await res.json().catch(() => ({}))) as { passwordChangeStatus?: PasswordChangeStatus };
      if (data.passwordChangeStatus) {
        setPwStatus(data.passwordChangeStatus);
      }
    } catch {
      // ignore
    }
  }, [session.token, onSessionExpired]);

  useEffect(() => {
    refreshApprovalStatus();
  }, [refreshApprovalStatus]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await fetch('/api/user/profile', {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${session.token}`,
      },
      body: JSON.stringify({ name: name.trim(), mobile: mobile.trim() }),
    });
    if (res.status === 401) {
      onSessionExpired();
      return;
    }
    const data = (await res.json().catch(() => ({}))) as { name?: string; mobile?: string; error?: string };
    if (!res.ok) {
      setStatus({ text: data.error || 'Could not update profile.', isErr: true });
      return;
    }
    onUpdateSession({
      ...session,
      name: data.name || name.trim(),
      mobile: data.mobile || mobile.trim(),
    });
    setStatus({ text: 'Profile updated successfully.', isErr: false });
    showToast('Profile saved.');
  };

  const handleRequestPasswordApproval = async () => {
    setPwMsg({ text: '', isErr: false });
    setPwBusy(true);
    try {
      const res = await fetch('/api/user/password-change/request', {
        method: 'POST',
        headers: { Authorization: `Bearer ${session.token}` },
      });
      if (res.status === 401) {
        onSessionExpired();
        return;
      }
      const data = (await res.json().catch(() => ({}))) as {
        passwordChangeStatus?: PasswordChangeStatus;
        message?: string;
        error?: string;
      };
      if (!res.ok) {
        setPwMsg({ text: data.error || 'Could not request password change.', isErr: true });
        return;
      }
      setPwStatus(data.passwordChangeStatus || 'pending');
      setPwMsg({ text: data.message || 'Request submitted for admin approval.', isErr: false });
      showToast('Password change request sent to Admin.');
    } finally {
      setPwBusy(false);
    }
  };

  const handleCompletePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    setPwMsg({ text: '', isErr: false });
    if (newPassword.length < 8) {
      setPwMsg({ text: 'New password must be at least 8 characters long.', isErr: true });
      return;
    }
    if (newPassword !== confirmPassword) {
      setPwMsg({ text: 'New passwords do not match.', isErr: true });
      return;
    }
    setPwBusy(true);
    try {
      const res = await fetch('/api/user/password-change/complete', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${session.token}`,
        },
        body: JSON.stringify({ currentPassword, newPassword }),
      });
      if (res.status === 401) {
        const errData = (await res.json().catch(() => ({}))) as { error?: string };
        if (errData.error && /incorrect/i.test(errData.error)) {
          setPwMsg({ text: errData.error, isErr: true });
          return;
        }
        onSessionExpired();
        return;
      }
      const data = (await res.json().catch(() => ({}))) as { ok?: boolean; error?: string };
      if (!res.ok) {
        setPwMsg({ text: data.error || 'Could not change password.', isErr: true });
        return;
      }
      onPasswordChanged();
    } finally {
      setPwBusy(false);
    }
  };

  return (
    <PanelShell onBack={() => go('userdashboard')} icon={UserCog} title="Profile Settings">
      <form onSubmit={handleSave}>
        <div className="mb-[18px]">
          <label htmlFor="profName" className="mb-1.5 flex items-center gap-1.5 text-[13px] font-semibold text-ink-dim">
            <User className="h-3.5 w-3.5 text-teal-glow" /> Full Name
          </label>
          <input id="profName" type="text" required value={name} onChange={(e) => setName(e.target.value)} className={inputClasses} />
        </div>
        <div className="mb-[18px]">
          <label htmlFor="profMobile" className="mb-1.5 flex items-center gap-1.5 text-[13px] font-semibold text-ink-dim">
            <Phone className="h-3.5 w-3.5 text-teal-glow" /> Mobile
          </label>
          <input id="profMobile" type="text" required value={mobile} onChange={(e) => setMobile(e.target.value)} className={inputClasses} />
        </div>
        <div className="mb-[18px]">
          <label htmlFor="profEmail" className="mb-1.5 flex items-center gap-1.5 text-[13px] font-semibold text-ink-dim">
            <Mail className="h-3.5 w-3.5 text-teal-glow" /> Email Address
          </label>
          <input id="profEmail" type="email" value={session.email} disabled className={`${inputClasses} opacity-60`} />
        </div>
        <button
          type="submit"
          className="btn-teal-gradient inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-lg border-0 p-3 text-[15px] font-bold text-[#001b16] transition hover:-translate-y-[1px] hover:shadow-[0_8px_22px_rgba(0,255,213,0.25)]"
        >
          <Save className="h-4 w-4" /> Save Changes
        </button>
        <p className={`mt-2 min-h-[18px] text-center text-[13px] ${status.isErr ? 'text-danger' : 'text-ok'}`}>
          {status.text}
        </p>
      </form>

      <div className="mt-6 border-t border-white/12 pt-6">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h3 className="m-0 flex items-center gap-2 font-serif text-lg font-bold text-ink">
            <KeyRound className="h-5 w-5 text-teal-glow" /> Change Password (Admin Approval Required)
          </h3>
          <button
            type="button"
            onClick={refreshApprovalStatus}
            className="inline-flex cursor-pointer items-center gap-1 border-0 bg-transparent p-0 text-xs text-teal-glow hover:underline"
          >
            <RefreshCw className="h-3 w-3" /> Check Approval Status
          </button>
        </div>

        {pwStatus === 'none' && (
          <div className="rounded-xl border border-white/12 bg-white/[0.03] p-4">
            <p className="m-0 mb-3 text-xs leading-relaxed text-ink-dim">
              For account security, you must request administrator approval before changing your password. Once approved, return here to enter a new password and log back in.
            </p>
            <button
              type="button"
              disabled={pwBusy}
              onClick={handleRequestPasswordApproval}
              className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-teal-glow/50 bg-teal-glow/15 px-4 py-2.5 text-sm font-semibold text-teal-glow transition hover:bg-teal-glow/25 disabled:opacity-50"
            >
              {pwBusy ? <Loader2 className="h-4 w-4 animate-spin" /> : <KeyRound className="h-4 w-4" />}
              Request Password Change Approval
            </button>
          </div>
        )}

        {pwStatus === 'pending' && (
          <div className="rounded-xl border border-amber-400/35 bg-amber-400/10 p-4">
            <p className="m-0 flex items-center gap-2 text-sm font-semibold text-amber-300">
              <ShieldAlert className="h-4 w-4 shrink-0" />
              Pending Administrator Approval
            </p>
            <p className="m-0 mt-1 text-xs text-ink-dim">
              Your password change request is waiting for Admin approval under Manage Users. Click &ldquo;Check Approval Status&rdquo; above once approved.
            </p>
          </div>
        )}

        {pwStatus === 'approved' && (
          <form onSubmit={handleCompletePasswordChange} className="rounded-xl border border-ok/35 bg-ok/[0.06] p-4">
            <p className="m-0 mb-3 flex items-center gap-1.5 text-xs font-semibold text-ok">
              <ShieldCheck className="h-4 w-4" />
              Administrator approved! Enter your current password and new password below.
            </p>
            <div className="mb-3">
              <label htmlFor="curPw" className="mb-1 block text-xs font-semibold text-ink-dim">
                Current Password
              </label>
              <div className="relative">
                <input
                  id="curPw"
                  type={showPasswords ? 'text' : 'password'}
                  required
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  className={`${inputClasses} pr-10`}
                />
                <button
                  type="button"
                  onClick={() => setShowPasswords((v) => !v)}
                  aria-label={showPasswords ? 'Hide passwords' : 'Show passwords'}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 cursor-pointer border-0 bg-transparent p-1 text-ink-dim hover:text-teal-glow"
                >
                  {showPasswords ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>
            <div className="mb-3">
              <label htmlFor="newPw" className="mb-1 block text-xs font-semibold text-ink-dim">
                New Password
              </label>
              <input
                id="newPw"
                type={showPasswords ? 'text' : 'password'}
                required
                minLength={8}
                placeholder="Minimum 8 characters"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className={inputClasses}
              />
              <PasswordStrengthMeter password={newPassword} />
            </div>
            <div className="mb-4">
              <label htmlFor="confirmNewPw" className="mb-1 block text-xs font-semibold text-ink-dim">
                Confirm New Password
              </label>
              <input
                id="confirmNewPw"
                type={showPasswords ? 'text' : 'password'}
                required
                minLength={8}
                placeholder="Re-enter new password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className={inputClasses}
              />
            </div>
            <button
              type="submit"
              disabled={pwBusy}
              className="btn-teal-gradient inline-flex w-full cursor-pointer items-center justify-center gap-2 rounded-lg border-0 p-2.5 text-sm font-bold text-[#001b16] transition hover:opacity-90 disabled:opacity-55"
            >
              {pwBusy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Lock className="h-4 w-4" />}
              Change Password &amp; Re-Login
            </button>
          </form>
        )}

        <p className={`mt-2 min-h-[18px] text-center text-[13px] ${pwMsg.isErr ? 'text-danger' : 'text-ok'}`}>
          {pwMsg.text}
        </p>
      </div>
    </PanelShell>
  );
}
