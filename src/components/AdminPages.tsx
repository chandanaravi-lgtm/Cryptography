import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  ArrowLeft,
  Ban,
  BrushCleaning,
  CheckCircle2,
  ClipboardList,
  DatabaseBackup,
  Download,
  FileLock2,
  FolderOpen,
  Key,
  KeyRound,
  Loader2,
  Lock,
  LogIn,
  Network,
  Power,
  Radio,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserCheck,
  UserMinus,
  Users,
} from 'lucide-react';
import { ActionBadge, EmptyState } from './Overlays';
import type { ConfirmDialogState } from './Overlays';
import {
  formatPortalTime,
  isKeyExpired,
  type AdminSession,
  type AuthLogRecord,
  type BlockedIpRecord,
  type KeyRecord,
  type PageId,
  type UserRecord,
  type UserStatus,
  type VaultFileRecord,
} from '../lib/portal';

const inputClasses =
  'w-full rounded-lg border border-white/12 bg-white/5 px-3 py-[11px] text-sm text-ink outline-none transition placeholder:text-ink-dim/50 focus:border-teal-glow focus:shadow-[0_0_0_3px_rgba(0,255,213,0.12)]';

function AdminPanelShell({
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
    <div className="mx-auto w-full max-w-[760px] flex-1 px-5 py-[30px]">
      <button
        type="button"
        onClick={onBack}
        className="mb-[18px] inline-flex cursor-pointer items-center gap-1.5 border-0 bg-transparent p-0 text-[13px] text-ink-dim transition hover:text-teal-glow"
      >
        <ArrowLeft className="h-3.5 w-3.5" /> Back to Console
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

export function AdminDashboardPage({
  session,
  go,
}: {
  session: AdminSession;
  go: (page: PageId) => void;
}) {
  const cards: Array<{ icon: React.ComponentType<{ className?: string }>; title: string; desc: string; page: PageId }> = [
    { icon: Users, title: 'Manage Users', desc: 'Authorize, suspend, or remove accounts', page: 'manageUsers' },
    { icon: ClipboardList, title: 'Auth Logs', desc: 'Hash-chained login & security audit events', page: 'adminAuthLogs' },
    { icon: Key, title: 'Key Management', desc: 'Key lifecycle, rotation versions & revocation', page: 'keyManagement' },
    { icon: ShieldAlert, title: 'Security Center (IDS & FIM)', desc: 'Threat alerts, IP reputation, FIM & JSON backup', page: 'securityCenter' },
    { icon: FolderOpen, title: 'System Reports', desc: 'File vault, users & security overview', page: 'systemReports' },
    { icon: Radio, title: 'Active Sessions', desc: 'See who is currently signed in', page: 'activeSessions' },
    { icon: Ban, title: 'Blocked IPs', desc: 'Restrict unauthorized IP addresses', page: 'blockedIps' },
    { icon: BrushCleaning, title: 'Cleanup Logs', desc: 'Clear old auth & key history', page: 'cleanupLogs' },
  ];

  return (
    <div className="flex-1 px-5 py-9 text-center">
      <h2 className="mb-2 mt-0 font-serif text-[clamp(22px,3.4vw,30px)] font-bold text-pink-glow">
        Admin Console
      </h2>
      <p className="mb-7 text-sm text-ink-dim">Signed in as {session.username}</p>
      <div className="mx-auto grid max-w-[1080px] grid-cols-1 gap-[22px] sm:grid-cols-2 lg:grid-cols-3">
        {cards.map((card) => {
          const Icon = card.icon;
          return (
            <div
              key={card.page}
              className="dash-card-user rounded-2xl border border-pink-glow/25 px-5 py-[26px] text-center transition duration-300 hover:-translate-y-2 hover:border-pink-glow/55 hover:shadow-[0_16px_34px_rgba(255,78,205,0.16)]"
            >
              <Icon className="mx-auto mb-3 h-9 w-9 text-pink-glow" />
              <h3 className="my-1.5 text-[17px] font-semibold text-ink">{card.title}</h3>
              <p className="mb-4 min-h-[36px] text-[13px] text-ink-dim">{card.desc}</p>
              <button
                type="button"
                onClick={() => go(card.page)}
                className="btn-pink-gradient cursor-pointer rounded-full border-0 px-5 py-[9px] text-[13px] font-bold text-white transition hover:scale-105"
              >
                Open
              </button>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function StatusBadge({ status }: { status: UserStatus }) {
  if (status === 'authorized') {
    return (
      <span className="inline-block rounded-full bg-ok/15 px-2.5 py-[3px] text-[11px] font-bold text-ok">
        Authorized
      </span>
    );
  }
  if (status === 'blocked') {
    return (
      <span className="inline-block rounded-full bg-danger/15 px-2.5 py-[3px] text-[11px] font-bold text-danger">
        Blocked
      </span>
    );
  }
  return (
    <span className="inline-block rounded-full bg-amber-400/15 px-2.5 py-[3px] text-[11px] font-bold text-amber-300">
      Pending
    </span>
  );
}

export function ManageUsersPage({
  session,
  onForceLogout,
  go,
  showToast,
  confirmAction,
}: {
  session: AdminSession;
  onForceLogout: () => void;
  go: (page: PageId) => void;
  showToast: (msg: string, isErr?: boolean) => void;
  confirmAction: (dialog: ConfirmDialogState) => void;
}) {
  const [users, setUsers] = useState<UserRecord[]>([]);
  const [requireApproval, setRequireApproval] = useState(true);
  const [loading, setLoading] = useState(true);

  const loadUsers = useCallback(async () => {
    try {
      const res = await fetch('/api/admin/users', {
        headers: { Authorization: `Bearer ${session.token}` },
      });
      if (res.status === 401) {
        onForceLogout();
        return;
      }
      const data = (await res.json()) as { users?: UserRecord[]; requireAdminApproval?: boolean };
      setUsers(Array.isArray(data.users) ? data.users : []);
      if (typeof data.requireAdminApproval === 'boolean') {
        setRequireApproval(data.requireAdminApproval);
      }
    } finally {
      setLoading(false);
    }
  }, [session.token, onForceLogout]);

  useEffect(() => {
    loadUsers();
  }, [loadUsers]);

  const togglePolicy = async () => {
    const nextValue = !requireApproval;
    const res = await fetch('/api/admin/policy', {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${session.token}`,
      },
      body: JSON.stringify({ requireAdminApproval: nextValue }),
    });
    if (res.status === 401) {
      onForceLogout();
      return;
    }
    if (res.ok) {
      setRequireApproval(nextValue);
      showToast(nextValue ? 'New registrations now require admin authorization.' : 'New registrations auto-authorized.');
    }
  };

  const setUserStatus = async (u: UserRecord, nextStatus: UserStatus) => {
    const res = await fetch(`/api/admin/users/${encodeURIComponent(u.id)}/status`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${session.token}`,
      },
      body: JSON.stringify({ status: nextStatus }),
    });
    if (res.status === 401) {
      onForceLogout();
      return;
    }
    if (res.ok) {
      showToast(nextStatus === 'authorized' ? `${u.name} authorized.` : `${u.name} restricted.`);
      loadUsers();
    }
  };

  const removeUser = (u: UserRecord) => {
    confirmAction({
      title: 'Remove User',
      message: `Remove ${u.name} (${u.email})? This cannot be undone.`,
      confirmLabel: 'Remove',
      onConfirm: async () => {
        const res = await fetch(`/api/admin/users/${encodeURIComponent(u.id)}`, {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${session.token}` },
        });
        if (res.status === 401) {
          onForceLogout();
          return;
        }
        if (res.ok) {
          showToast('User removed.');
          loadUsers();
        }
      },
    });
  };

  const setPasswordApproval = async (u: UserRecord, nextStatus: 'approved' | 'none') => {
    const res = await fetch(`/api/admin/users/${encodeURIComponent(u.id)}/password-approval`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${session.token}`,
      },
      body: JSON.stringify({ status: nextStatus }),
    });
    if (res.status === 401) {
      onForceLogout();
      return;
    }
    if (res.ok) {
      showToast(
        nextStatus === 'approved'
          ? `Approved password change for ${u.name}.`
          : `Cleared password change approval for ${u.name}.`,
      );
      loadUsers();
    }
  };

  const pendingPasswordCount = users.filter((u) => u.passwordChangeStatus === 'pending').length;

  return (
    <AdminPanelShell onBack={() => go('admindashboard')} icon={Users} title="Registered Users">
      {pendingPasswordCount > 0 && (
        <div className="mb-4 flex items-center gap-2 rounded-xl border border-amber-400/35 bg-amber-400/10 px-4 py-3 text-xs text-amber-200">
          <KeyRound className="h-4 w-4 shrink-0 text-amber-300" />
          <span>
            <strong>{pendingPasswordCount}</strong> user{pendingPasswordCount === 1 ? '' : 's'} requested approval to change password.
          </span>
        </div>
      )}
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-white/12 bg-white/[0.03] px-4 py-3">
        <div className="text-left">
          <div className="flex items-center gap-1.5 text-[13px] font-semibold text-ink">
            <ShieldCheck className="h-4 w-4 text-teal-glow" />
            Restrict Login to Admin-Authorized Users
          </div>
          <p className="m-0 mt-0.5 text-xs text-ink-dim">
            {requireApproval
              ? 'Enabled: newly registered users stay Pending until you authorize them.'
              : 'Disabled: newly registered users can log in immediately unless blocked.'}
          </p>
        </div>
        <button
          type="button"
          onClick={togglePolicy}
          className={`cursor-pointer rounded-full border px-3.5 py-1.5 text-xs font-bold transition ${
            requireApproval
              ? 'border-teal-glow/50 bg-teal-glow/15 text-teal-glow'
              : 'border-white/20 bg-white/5 text-ink-dim'
          }`}
        >
          {requireApproval ? 'Strict Mode: ON' : 'Strict Mode: OFF'}
        </button>
      </div>

      {loading ? (
        <div className="flex items-center justify-center gap-2 py-8 text-sm text-ink-dim">
          <Loader2 className="h-4 w-4 animate-spin text-teal-glow" /> Loading users…
        </div>
      ) : !users.length ? (
        <EmptyState icon={Users} message="No users have registered yet." />
      ) : (
        <div className="overflow-x-auto">
          <table className="mt-3.5 w-full border-collapse text-[13px]">
            <thead>
              <tr>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Name</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Email</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Status</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Access Control</th>
              </tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.id} className="hover:bg-white/[0.03]">
                  <td className="border-b border-white/12 px-3 py-2.5">{u.name}</td>
                  <td className="border-b border-white/12 px-3 py-2.5">
                    <div>{u.email}</div>
                    <div className="text-[11px] text-ink-dim">{u.mobile}</div>
                  </td>
                  <td className="border-b border-white/12 px-3 py-2.5">
                    <div className="flex flex-col gap-1">
                      <StatusBadge status={u.status} />
                      {u.passwordChangeStatus === 'pending' && (
                        <span className="inline-block w-fit rounded-full bg-amber-400/15 px-2.5 py-[3px] text-[10px] font-bold text-amber-300">
                          Password Change Requested
                        </span>
                      )}
                      {u.passwordChangeStatus === 'approved' && (
                        <span className="inline-block w-fit rounded-full bg-teal-glow/15 px-2.5 py-[3px] text-[10px] font-bold text-teal-glow">
                          Password Change Approved
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="border-b border-white/12 px-3 py-2.5">
                    <div className="flex flex-wrap gap-1.5">
                      {u.status !== 'authorized' && (
                        <button
                          type="button"
                          onClick={() => setUserStatus(u, 'authorized')}
                          className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-ok/40 bg-ok/10 px-2.5 py-[5px] text-xs font-semibold text-ok transition hover:bg-ok/20"
                        >
                          <UserCheck className="h-3.5 w-3.5" /> Authorize
                        </button>
                      )}
                      {u.passwordChangeStatus === 'pending' && (
                        <>
                          <button
                            type="button"
                            onClick={() => setPasswordApproval(u, 'approved')}
                            className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-teal-glow/40 bg-teal-glow/10 px-2.5 py-[5px] text-xs font-semibold text-teal-glow transition hover:bg-teal-glow/20"
                          >
                            <KeyRound className="h-3.5 w-3.5" /> Approve Password
                          </button>
                          <button
                            type="button"
                            onClick={() => setPasswordApproval(u, 'none')}
                            className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-white/12 bg-transparent px-2.5 py-[5px] text-xs text-ink-dim transition hover:border-danger/60 hover:text-danger"
                          >
                            Deny
                          </button>
                        </>
                      )}
                      {u.status !== 'blocked' && (
                        <button
                          type="button"
                          onClick={() => setUserStatus(u, 'blocked')}
                          className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-amber-400/35 bg-amber-400/10 px-2.5 py-[5px] text-xs font-semibold text-amber-300 transition hover:bg-amber-400/20"
                        >
                          <ShieldAlert className="h-3.5 w-3.5" /> Restrict
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => removeUser(u)}
                        className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-white/12 bg-transparent px-2.5 py-[5px] text-xs text-danger transition hover:border-danger/60"
                      >
                        <UserMinus className="h-3.5 w-3.5" /> Remove
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </AdminPanelShell>
  );
}

export function AdminAuthLogsPage({
  session,
  onForceLogout,
  go,
}: {
  session: AdminSession;
  onForceLogout: () => void;
  go: (page: PageId) => void;
}) {
  const [logs, setLogs] = useState<AuthLogRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [chainStatus, setChainStatus] = useState<{
    valid: boolean;
    checked: number;
    chainedCount: number;
    tamperedLogId?: string | null;
    reason?: string;
    latestHash?: string;
  } | null>(null);
  const [verifying, setVerifying] = useState(false);

  useEffect(() => {
    let active = true;
    fetch('/api/admin/logs', { headers: { Authorization: `Bearer ${session.token}` } })
      .then((res) => {
        if (res.status === 401) {
          onForceLogout();
          return null;
        }
        return res.json() as Promise<{ logs?: AuthLogRecord[] }>;
      })
      .then((data) => {
        if (active && data?.logs) setLogs(data.logs);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [session.token, onForceLogout]);

  const handleVerifyChain = async () => {
    setVerifying(true);
    try {
      const res = await fetch('/api/admin/logs/verify', {
        headers: { Authorization: `Bearer ${session.token}` },
      });
      if (res.status === 401) {
        onForceLogout();
        return;
      }
      if (res.ok) {
        const data = (await res.json()) as {
          valid: boolean;
          checked: number;
          chainedCount: number;
          tamperedLogId?: string | null;
          reason?: string;
          latestHash?: string;
        };
        setChainStatus(data);
      }
    } finally {
      setVerifying(false);
    }
  };

  return (
    <AdminPanelShell onBack={() => go('admindashboard')} icon={ClipboardList} title="System Auth Logs">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <p className="m-0 text-xs text-ink-dim">
          Each audit entry is linked via a SHA-256 hash chain (`prevHash` &rarr; `entryHash`) for tamper detection.
        </p>
        <button
          type="button"
          disabled={verifying}
          onClick={handleVerifyChain}
          className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-teal-glow/40 bg-teal-glow/10 px-3 py-1.5 text-xs font-semibold text-teal-glow transition hover:bg-teal-glow/20 disabled:opacity-50"
        >
          {verifying ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ShieldCheck className="h-3.5 w-3.5" />}
          Verify Hash Chain
        </button>
      </div>

      {chainStatus && (
        <div
          className={`mb-4 rounded-xl border px-4 py-3 text-xs ${
            chainStatus.valid
              ? 'border-ok/40 bg-ok/10 text-ok'
              : 'border-danger/40 bg-danger/15 text-danger'
          }`}
        >
          {chainStatus.valid ? (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-bold">
                Chain Integrity Verified: {chainStatus.chainedCount} hash-chained record(s) intact ({chainStatus.checked} total).
              </span>
              {chainStatus.latestHash && (
                <span className="font-mono text-[11px] text-ink-dim">Head: {chainStatus.latestHash.slice(0, 16)}…</span>
              )}
            </div>
          ) : (
            <div className="font-bold">
              Tamper Alert: {chainStatus.reason} (Log ID: {chainStatus.tamperedLogId})
            </div>
          )}
        </div>
      )}

      {loading ? (
        <div className="flex items-center justify-center gap-2 py-8 text-sm text-ink-dim">
          <Loader2 className="h-4 w-4 animate-spin text-teal-glow" /> Loading logs…
        </div>
      ) : !logs.length ? (
        <EmptyState icon={ClipboardList} message="No authentication activity yet." />
      ) : (
        <div className="overflow-x-auto">
          <table className="mt-3.5 w-full border-collapse text-[13px]">
            <thead>
              <tr>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">User</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Role</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Action</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">IP</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Chain Hash</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Time</th>
              </tr>
            </thead>
            <tbody>
              {logs.map((l) => (
                <tr key={l.id} className="hover:bg-white/[0.03]">
                  <td className="border-b border-white/12 px-3 py-2.5">{l.who}</td>
                  <td className="border-b border-white/12 px-3 py-2.5">
                    <span className="inline-block rounded-full bg-teal-glow/15 px-2.5 py-[3px] text-[11px] font-bold text-teal-glow">
                      {l.role}
                    </span>
                  </td>
                  <td className="border-b border-white/12 px-3 py-2.5">
                    <ActionBadge action={l.action} />
                  </td>
                  <td className="border-b border-white/12 px-3 py-2.5 font-mono text-xs text-ink-dim">{l.ip}</td>
                  <td className="border-b border-white/12 px-3 py-2.5 font-mono text-[11px] text-ink-dim">
                    {l.entryHash ? `${l.entryHash.slice(0, 10)}…` : 'legacy'}
                  </td>
                  <td className="border-b border-white/12 px-3 py-2.5 text-ink-dim">{formatPortalTime(l.time)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </AdminPanelShell>
  );
}

export function KeyManagementPage({
  session,
  onForceLogout,
  go,
  showToast,
}: {
  session: AdminSession;
  onForceLogout: () => void;
  go: (page: PageId) => void;
  showToast: (msg: string, isErr?: boolean) => void;
}) {
  const [keys, setKeys] = useState<KeyRecord[]>([]);
  const [loading, setLoading] = useState(true);

  const loadKeys = useCallback(async () => {
    try {
      const res = await fetch('/api/admin/keys', { headers: { Authorization: `Bearer ${session.token}` } });
      if (res.status === 401) {
        onForceLogout();
        return;
      }
      const data = (await res.json()) as { keys?: KeyRecord[] };
      if (data.keys) setKeys(data.keys);
    } finally {
      setLoading(false);
    }
  }, [session.token, onForceLogout]);

  useEffect(() => {
    loadKeys();
  }, [loadKeys]);

  const revokeKey = async (id: string) => {
    const res = await fetch(`/api/admin/keys/${encodeURIComponent(id)}/revoke`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${session.token}` },
    });
    if (res.status === 401) {
      onForceLogout();
      return;
    }
    if (res.ok) {
      showToast('Key status set to Revoked.');
      loadKeys();
    }
  };

  const deleteKey = async (id: string) => {
    const res = await fetch(`/api/admin/keys/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${session.token}` },
    });
    if (res.status === 401) {
      onForceLogout();
      return;
    }
    if (res.ok) {
      showToast('Key record deleted.');
      loadKeys();
    }
  };

  return (
    <AdminPanelShell onBack={() => go('admindashboard')} icon={Key} title="Key Management">
      {loading ? (
        <div className="flex items-center justify-center gap-2 py-8 text-sm text-ink-dim">
          <Loader2 className="h-4 w-4 animate-spin text-teal-glow" /> Loading keys…
        </div>
      ) : !keys.length ? (
        <EmptyState icon={Key} message="No keys have been generated yet." />
      ) : (
        <div className="overflow-x-auto">
          <table className="mt-3.5 w-full border-collapse text-[13px]">
            <thead>
              <tr>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Owner</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Algo / Ver</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Status</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Key (truncated)</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Generated</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Actions</th>
              </tr>
            </thead>
            <tbody>
              {keys.map((k) => {
                const expired = isKeyExpired(k.expiresAt);
                const status = k.status || 'active';
                return (
                  <tr key={k.id} className="hover:bg-white/[0.03]">
                    <td className="border-b border-white/12 px-3 py-2.5">{k.owner}</td>
                    <td className="border-b border-white/12 px-3 py-2.5">
                      <div className="flex items-center gap-1.5">
                        <span className="inline-block rounded-full bg-teal-glow/15 px-2.5 py-[3px] text-[11px] font-bold text-teal-glow">
                          {k.algo}
                        </span>
                        <span className="font-mono text-[11px] text-ink-dim">v{k.version ?? 1}</span>
                      </div>
                    </td>
                    <td className="border-b border-white/12 px-3 py-2.5">
                      {status === 'revoked' ? (
                        <span className="inline-block rounded-full bg-danger/15 px-2 py-0.5 text-[10px] font-bold text-danger">Revoked</span>
                      ) : status === 'rotated' ? (
                        <span className="inline-block rounded-full bg-amber-400/15 px-2 py-0.5 text-[10px] font-bold text-amber-300">Rotated</span>
                      ) : expired ? (
                        <span className="inline-block rounded-full bg-danger/15 px-2 py-0.5 text-[10px] font-bold text-danger">Expired</span>
                      ) : (
                        <span className="inline-block rounded-full bg-ok/15 px-2 py-0.5 text-[10px] font-bold text-ok">Active</span>
                      )}
                    </td>
                    <td className="border-b border-white/12 px-3 py-2.5 font-mono">{k.key.slice(0, 18)}…</td>
                    <td className="border-b border-white/12 px-3 py-2.5 text-ink-dim">{formatPortalTime(k.time)}</td>
                    <td className="border-b border-white/12 px-3 py-2.5">
                      <div className="flex flex-wrap gap-1.5">
                        {status === 'active' && (
                          <button
                            type="button"
                            onClick={() => revokeKey(k.id)}
                            className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-amber-400/35 bg-amber-400/10 px-2.5 py-[5px] text-xs text-amber-300 transition hover:bg-amber-400/20"
                          >
                            <Ban className="h-3.5 w-3.5" /> Revoke
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => deleteKey(k.id)}
                          className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-white/12 bg-transparent px-2.5 py-[5px] text-xs text-danger transition hover:border-danger/60"
                        >
                          <Trash2 className="h-3.5 w-3.5" /> Delete
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </AdminPanelShell>
  );
}

interface ReportsData {
  totalUsers: number;
  authorizedUsers: number;
  pendingUsers: number;
  blockedUsers: number;
  totalFiles: number;
  totalKeys: number;
  totalLogins: number;
  blockedAttempts: number;
  recentFiles: VaultFileRecord[];
}

export function SystemReportsPage({
  session,
  onForceLogout,
  go,
}: {
  session: AdminSession;
  onForceLogout: () => void;
  go: (page: PageId) => void;
}) {
  const [report, setReport] = useState<ReportsData | null>(null);

  useEffect(() => {
    let active = true;
    fetch('/api/admin/reports', { headers: { Authorization: `Bearer ${session.token}` } })
      .then((res) => {
        if (res.status === 401) {
          onForceLogout();
          return null;
        }
        return res.json() as Promise<ReportsData>;
      })
      .then((data) => {
        if (active && data) setReport(data);
      });
    return () => {
      active = false;
    };
  }, [session.token, onForceLogout]);

  const exportReportCsv = () => {
    if (!report) return;
    const esc = (v: unknown) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const lines = [
      ['Metric', 'Value'].map(esc).join(','),
      ['Total Users', report.totalUsers].map(esc).join(','),
      ['Authorized Users', report.authorizedUsers].map(esc).join(','),
      ['Pending Users', report.pendingUsers].map(esc).join(','),
      ['Blocked Users', report.blockedUsers].map(esc).join(','),
      ['Encrypted Files', report.totalFiles].map(esc).join(','),
      ['Generated Keys', report.totalKeys].map(esc).join(','),
      ['Successful Logins', report.totalLogins].map(esc).join(','),
      ['Blocked or Failed Attempts', report.blockedAttempts].map(esc).join(','),
      '',
      ['Filename', 'Owner', 'Shared With', 'Size (Bytes)', 'Downloads', 'Time'].map(esc).join(','),
      ...report.recentFiles.map((f) =>
        [f.filename, f.owner, f.sharedWith, f.size, f.downloadCount ?? 0, formatPortalTime(f.time)].map(esc).join(','),
      ),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `crypto-portal-security-report-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <AdminPanelShell onBack={() => go('admindashboard')} icon={FolderOpen} title="System Reports">
      {!report ? (
        <div className="flex items-center justify-center gap-2 py-8 text-sm text-ink-dim">
          <Loader2 className="h-4 w-4 animate-spin text-teal-glow" /> Loading report…
        </div>
      ) : (
        <>
          <div className="flex justify-end">
            <button
              type="button"
              onClick={exportReportCsv}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-teal-glow/40 bg-teal-glow/10 px-3.5 py-2 text-xs font-semibold text-teal-glow transition hover:bg-teal-glow/20"
            >
              <Download className="h-3.5 w-3.5" /> Export Security Report (CSV)
            </button>
          </div>
          <div className="mt-[18px] grid grid-cols-1 gap-[18px] sm:grid-cols-2 lg:grid-cols-3">
            <div className="rounded-xl border border-white/12 bg-teal-glow/[0.05] p-4">
              <Users className="mb-2 h-5 w-5 text-teal-glow" />
              <h4 className="mb-1 mt-0 text-sm font-semibold text-ink">Registered Users</h4>
              <p className="m-0 text-lg font-bold text-ink">
                {report.totalUsers}{' '}
                <span className="text-xs font-normal text-ink-dim">
                  ({report.authorizedUsers} auth / {report.pendingUsers} pending)
                </span>
              </p>
            </div>
            <div className="rounded-xl border border-white/12 bg-teal-glow/[0.05] p-4">
              <FileLock2 className="mb-2 h-5 w-5 text-teal-glow" />
              <h4 className="mb-1 mt-0 text-sm font-semibold text-ink">Encrypted Files</h4>
              <p className="m-0 text-lg font-bold text-ink">{report.totalFiles}</p>
            </div>
            <div className="rounded-xl border border-white/12 bg-teal-glow/[0.05] p-4">
              <Key className="mb-2 h-5 w-5 text-teal-glow" />
              <h4 className="mb-1 mt-0 text-sm font-semibold text-ink">Keys Generated</h4>
              <p className="m-0 text-lg font-bold text-ink">{report.totalKeys}</p>
            </div>
            <div className="rounded-xl border border-white/12 bg-teal-glow/[0.05] p-4">
              <LogIn className="mb-2 h-5 w-5 text-teal-glow" />
              <h4 className="mb-1 mt-0 text-sm font-semibold text-ink">Successful Logins</h4>
              <p className="m-0 text-lg font-bold text-ink">{report.totalLogins}</p>
            </div>
            <div className="rounded-xl border border-white/12 bg-danger/[0.07] p-4">
              <ShieldAlert className="mb-2 h-5 w-5 text-danger" />
              <h4 className="mb-1 mt-0 text-sm font-semibold text-ink">Blocked / Failed Attempts</h4>
              <p className="m-0 text-lg font-bold text-danger">{report.blockedAttempts}</p>
            </div>
            <div className="rounded-xl border border-white/12 bg-teal-glow/[0.05] p-4">
              <Ban className="mb-2 h-5 w-5 text-teal-glow" />
              <h4 className="mb-1 mt-0 text-sm font-semibold text-ink">Suspended Accounts</h4>
              <p className="m-0 text-lg font-bold text-ink">{report.blockedUsers}</p>
            </div>
          </div>

          <h3 className="mt-[26px] text-[15px] font-semibold text-ink">Recent Files</h3>
          {report.recentFiles.length ? (
            <div className="overflow-x-auto">
              <table className="mt-3.5 w-full border-collapse text-[13px]">
                <thead>
                  <tr>
                    <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">File</th>
                    <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Owner</th>
                    <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Shared With</th>
                    <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Date</th>
                  </tr>
                </thead>
                <tbody>
                  {report.recentFiles.map((f) => (
                    <tr key={f.id} className="hover:bg-white/[0.03]">
                      <td className="border-b border-white/12 px-3 py-2.5">{f.filename}</td>
                      <td className="border-b border-white/12 px-3 py-2.5">{f.owner}</td>
                      <td className="border-b border-white/12 px-3 py-2.5">{f.sharedWith}</td>
                      <td className="border-b border-white/12 px-3 py-2.5 text-ink-dim">{formatPortalTime(f.time)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState icon={FolderOpen} message="No files uploaded yet." />
          )}
        </>
      )}
    </AdminPanelShell>
  );
}

interface ServerSessionEntry {
  id: string;
  username: string;
  who: string;
  role: 'admin' | 'user';
  since: string;
  current: boolean;
}

export function ActiveSessionsPage({
  session,
  onForceLogout,
  go,
  showToast,
}: {
  session: AdminSession;
  onForceLogout: () => void;
  go: (page: PageId) => void;
  showToast: (msg: string, isErr?: boolean) => void;
}) {
  const [serverSessions, setServerSessions] = useState<ServerSessionEntry[]>([]);
  const [loading, setLoading] = useState(true);

  const loadServerSessions = useCallback(async () => {
    try {
      const res = await fetch('/api/admin/sessions', {
        headers: { Authorization: `Bearer ${session.token}` },
      });
      if (res.status === 401) {
        onForceLogout();
        return;
      }
      const data = (await res.json()) as { sessions?: ServerSessionEntry[] };
      setServerSessions(Array.isArray(data.sessions) ? data.sessions : []);
    } finally {
      setLoading(false);
    }
  }, [session.token, onForceLogout]);

  useEffect(() => {
    loadServerSessions();
  }, [loadServerSessions]);

  const endServerSession = async (entry: ServerSessionEntry) => {
    const res = await fetch(`/api/admin/sessions/${encodeURIComponent(entry.id)}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${session.token}` },
    });
    if (res.status === 401) {
      onForceLogout();
      return;
    }
    if (res.ok) {
      const data = (await res.json()) as { removedCurrent?: boolean };
      showToast('Session ended.');
      if (data.removedCurrent) {
        onForceLogout();
        return;
      }
      loadServerSessions();
    }
  };

  return (
    <AdminPanelShell onBack={() => go('admindashboard')} icon={Radio} title="Active Sessions">
      <p className="text-sm text-ink-dim">
        Anyone currently signed in on the server. Force-end a session to log them out immediately.
      </p>
      {loading ? (
        <div className="flex items-center justify-center gap-2 py-8 text-sm text-ink-dim">
          <Loader2 className="h-4 w-4 animate-spin text-teal-glow" /> Loading sessions…
        </div>
      ) : serverSessions.length === 0 ? (
        <EmptyState icon={Radio} message="No one is currently signed in." />
      ) : (
        <div className="overflow-x-auto">
          <table className="mt-3.5 w-full border-collapse text-[13px]">
            <thead>
              <tr>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">User</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Role</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Since</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow" />
              </tr>
            </thead>
            <tbody>
              {serverSessions.map((entry) => (
                <tr key={entry.id} className="hover:bg-white/[0.03]">
                  <td className="border-b border-white/12 px-3 py-2.5">
                    {entry.username} {entry.current ? <span className="text-xs text-ink-dim">(you)</span> : null}
                  </td>
                  <td className="border-b border-white/12 px-3 py-2.5">
                    <span className="inline-block rounded-full bg-teal-glow/15 px-2.5 py-[3px] text-[11px] font-bold text-teal-glow">
                      {entry.role}
                    </span>
                  </td>
                  <td className="border-b border-white/12 px-3 py-2.5 text-ink-dim">{formatPortalTime(entry.since)}</td>
                  <td className="border-b border-white/12 px-3 py-2.5">
                    <button
                      type="button"
                      onClick={() => endServerSession(entry)}
                      className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-white/12 bg-transparent px-2.5 py-[5px] text-xs text-danger transition hover:border-danger/60"
                    >
                      <Power className="h-3.5 w-3.5" /> End Session
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </AdminPanelShell>
  );
}

export function BlockedIpsPage({
  session,
  onForceLogout,
  go,
  showToast,
}: {
  session: AdminSession;
  onForceLogout: () => void;
  go: (page: PageId) => void;
  showToast: (msg: string, isErr?: boolean) => void;
}) {
  const [ip, setIp] = useState('');
  const [blockedIps, setBlockedIps] = useState<BlockedIpRecord[]>([]);
  const [clientIp, setClientIp] = useState('');
  const [loading, setLoading] = useState(true);

  const loadBlockedIps = useCallback(async () => {
    try {
      const res = await fetch('/api/admin/blocked-ips', {
        headers: { Authorization: `Bearer ${session.token}` },
      });
      if (res.status === 401) {
        onForceLogout();
        return;
      }
      const data = (await res.json()) as { blockedIps?: BlockedIpRecord[]; clientIp?: string };
      if (Array.isArray(data.blockedIps)) setBlockedIps(data.blockedIps);
      if (data.clientIp) setClientIp(data.clientIp);
    } finally {
      setLoading(false);
    }
  }, [session.token, onForceLogout]);

  useEffect(() => {
    loadBlockedIps();
  }, [loadBlockedIps]);

  const handleBlock = async (e: React.FormEvent) => {
    e.preventDefault();
    const clean = ip.trim();
    if (!clean) return;
    const res = await fetch('/api/admin/blocked-ips', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${session.token}`,
      },
      body: JSON.stringify({ ip: clean }),
    });
    if (res.status === 401) {
      onForceLogout();
      return;
    }
    const data = (await res.json().catch(() => ({}))) as { error?: string };
    if (!res.ok) {
      showToast(data.error || 'Could not block IP.', true);
      return;
    }
    showToast('IP address blocked on server.');
    setIp('');
    loadBlockedIps();
  };

  const unblockIp = async (target: string) => {
    const res = await fetch(`/api/admin/blocked-ips/${encodeURIComponent(target)}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${session.token}` },
    });
    if (res.status === 401) {
      onForceLogout();
      return;
    }
    if (res.ok) {
      showToast('IP address unblocked.');
      loadBlockedIps();
    }
  };

  return (
    <AdminPanelShell onBack={() => go('admindashboard')} icon={Ban} title="Blocked IP Addresses">
      <p className="mt-0 text-xs text-ink-dim">
        Requests from blocked IP addresses are rejected on the server during login, registration, and password reset.
        {clientIp ? (
          <>
            {' '}
            Your current detected IP: <span className="font-mono text-teal-glow">{clientIp}</span>
          </>
        ) : null}
      </p>
      <form onSubmit={handleBlock} className="mb-[18px] flex flex-wrap items-end gap-2.5">
        <div className="min-w-[160px] flex-1">
          <label htmlFor="blockIpInput" className="mb-1.5 flex items-center gap-1.5 text-[13px] font-semibold text-ink-dim">
            <Network className="h-3.5 w-3.5 text-teal-glow" /> IP Address
          </label>
          <input
            id="blockIpInput"
            type="text"
            required
            placeholder="e.g. 192.168.1.42"
            value={ip}
            onChange={(e) => setIp(e.target.value)}
            className={inputClasses}
          />
        </div>
        <button
          type="submit"
          className="btn-teal-gradient inline-flex cursor-pointer items-center gap-2 whitespace-nowrap rounded-lg border-0 px-[18px] py-[11px] text-[15px] font-bold text-[#001b16] transition hover:-translate-y-[1px]"
        >
          <Ban className="h-4 w-4" /> Block IP
        </button>
      </form>

      {loading ? (
        <div className="flex items-center justify-center gap-2 py-8 text-sm text-ink-dim">
          <Loader2 className="h-4 w-4 animate-spin text-teal-glow" /> Loading blocklist…
        </div>
      ) : !blockedIps.length ? (
        <EmptyState icon={Ban} message="No IP addresses are currently blocked." />
      ) : (
        <div className="overflow-x-auto">
          <table className="mt-3.5 w-full border-collapse text-[13px]">
            <thead>
              <tr>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">IP Address</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow">Blocked On</th>
                <th className="border-b border-white/12 px-3 py-2.5 text-left text-[11px] font-semibold uppercase tracking-[1px] text-teal-glow" />
              </tr>
            </thead>
            <tbody>
              {blockedIps.map((b) => (
                <tr key={b.ip} className="hover:bg-white/[0.03]">
                  <td className="border-b border-white/12 px-3 py-2.5 font-mono">{b.ip}</td>
                  <td className="border-b border-white/12 px-3 py-2.5 text-ink-dim">{formatPortalTime(b.time)}</td>
                  <td className="border-b border-white/12 px-3 py-2.5">
                    <button
                      type="button"
                      onClick={() => unblockIp(b.ip)}
                      className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-white/12 bg-transparent px-2.5 py-[5px] text-xs text-teal-glow transition hover:border-teal-glow/60"
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" /> Unblock
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </AdminPanelShell>
  );
}

export function CleanupLogsPage({
  session,
  onForceLogout,
  go,
  showToast,
  confirmAction,
}: {
  session: AdminSession;
  onForceLogout: () => void;
  go: (page: PageId) => void;
  showToast: (msg: string, isErr?: boolean) => void;
  confirmAction: (dialog: ConfirmDialogState) => void;
}) {
  const [stats, setStats] = useState({ authLogsCount: 0, keysCount: 0, filesCount: 0 });
  const [status, setStatus] = useState('');

  const loadStats = useCallback(async () => {
    const res = await fetch('/api/admin/cleanup/stats', {
      headers: { Authorization: `Bearer ${session.token}` },
    });
    if (res.status === 401) {
      onForceLogout();
      return;
    }
    if (res.ok) {
      const data = (await res.json()) as { authLogsCount: number; keysCount: number; filesCount: number };
      setStats(data);
    }
  }, [session.token, onForceLogout]);

  useEffect(() => {
    loadStats();
  }, [loadStats]);

  const runCleanup = (target: 'authLogs' | 'keys' | 'files', title: string, message: string, confirmLabel: string, successText: string) => {
    confirmAction({
      title,
      message,
      confirmLabel,
      onConfirm: async () => {
        const res = await fetch('/api/admin/cleanup', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${session.token}`,
          },
          body: JSON.stringify({ target }),
        });
        if (res.status === 401) {
          onForceLogout();
          return;
        }
        if (res.ok) {
          const data = (await res.json()) as { authLogsCount: number; keysCount: number; filesCount: number };
          setStats({
            authLogsCount: data.authLogsCount,
            keysCount: data.keysCount,
            filesCount: data.filesCount,
          });
          setStatus(successText);
          showToast(successText);
        }
      },
    });
  };

  return (
    <AdminPanelShell onBack={() => go('admindashboard')} icon={BrushCleaning} title="Cleanup Logs">
      <p className="text-sm text-ink-dim">
        Permanently clear stored server activity logs, key history, or file vault records.
      </p>
      <div className="mt-[18px] grid grid-cols-1 gap-[18px] sm:grid-cols-3">
        <div className="rounded-xl border border-white/12 bg-teal-glow/[0.05] p-4">
          <ClipboardList className="mb-2 h-5 w-5 text-teal-glow" />
          <h4 className="mb-1 mt-0 text-sm font-semibold text-ink">Auth Log Entries</h4>
          <p className="m-0 text-lg font-bold text-ink">{stats.authLogsCount}</p>
        </div>
        <div className="rounded-xl border border-white/12 bg-teal-glow/[0.05] p-4">
          <Key className="mb-2 h-5 w-5 text-teal-glow" />
          <h4 className="mb-1 mt-0 text-sm font-semibold text-ink">Stored Keys</h4>
          <p className="m-0 text-lg font-bold text-ink">{stats.keysCount}</p>
        </div>
        <div className="rounded-xl border border-white/12 bg-teal-glow/[0.05] p-4">
          <FileLock2 className="mb-2 h-5 w-5 text-teal-glow" />
          <h4 className="mb-1 mt-0 text-sm font-semibold text-ink">Vault Files</h4>
          <p className="m-0 text-lg font-bold text-ink">{stats.filesCount}</p>
        </div>
      </div>

      <div className="mt-[22px] flex flex-wrap gap-3">
        <button
          type="button"
          onClick={() =>
            runCleanup(
              'authLogs',
              'Clear Auth Logs',
              'Clear all authentication logs? This cannot be undone.',
              'Clear Logs',
              'Auth logs cleared.',
            )
          }
          className="btn-danger-gradient inline-flex w-full max-w-[220px] cursor-pointer items-center justify-center gap-2 rounded-lg border-0 p-3 text-[14px] font-bold text-white transition hover:-translate-y-[1px]"
        >
          <Trash2 className="h-4 w-4" /> Clear Auth Logs
        </button>
        <button
          type="button"
          onClick={() =>
            runCleanup(
              'keys',
              'Clear Key History',
              'Clear all key history? This cannot be undone.',
              'Clear Keys',
              'Key history cleared.',
            )
          }
          className="btn-danger-gradient inline-flex w-full max-w-[220px] cursor-pointer items-center justify-center gap-2 rounded-lg border-0 p-3 text-[14px] font-bold text-white transition hover:-translate-y-[1px]"
        >
          <Trash2 className="h-4 w-4" /> Clear Key History
        </button>
        <button
          type="button"
          onClick={() =>
            runCleanup(
              'files',
              'Clear File Vault',
              'Clear the entire file vault? This removes all encrypted file records.',
              'Clear Vault',
              'File vault cleared.',
            )
          }
          className="btn-danger-gradient inline-flex w-full max-w-[220px] cursor-pointer items-center justify-center gap-2 rounded-lg border-0 p-3 text-[14px] font-bold text-white transition hover:-translate-y-[1px]"
        >
          <Trash2 className="h-4 w-4" /> Clear File Vault
        </button>
      </div>
      <p className="mt-3 min-h-[18px] text-center text-[13px] text-ok">{status}</p>
    </AdminPanelShell>
  );
}

interface SecurityCenterData {
  chainVerification: {
    valid: boolean;
    checked: number;
    chainedCount: number;
    tamperedLogId?: string | null;
    reason?: string;
    latestHash?: string;
  };
  activeRateLimits: number;
  kgcVaultCount: number;
  ipReputation: Array<{
    ip: string;
    riskScore: number;
    riskLevel: string;
    failedAttempts: number;
    blockedHits: number;
    successLogins: number;
    targetedAccounts: number;
    isBlocked: boolean;
    lastSeen: string;
  }>;
  alerts: Array<{
    id: string;
    severity: string;
    title: string;
    detail: string;
    time: string;
  }>;
  fimSummary: {
    totalScanned: number;
    intactCount: number;
    anomaliesCount: number;
    zeroKnowledgeCount: number;
    files: Array<{
      id: string;
      filename: string;
      owner: string;
      zeroKnowledge: boolean;
      hasSha256: boolean;
      cipherLenOk: boolean;
      intact: boolean;
      time: string;
    }>;
  };
  health: {
    databaseEngine: string;
    uptimeSec: number;
    memoryMb: number;
    timestamp: string;
  };
}

export function SecurityCenterPage({
  session,
  onForceLogout,
  go,
  showToast,
}: {
  session: AdminSession;
  onForceLogout: () => void;
  go: (page: PageId) => void;
  showToast: (msg: string, isErr?: boolean) => void;
}) {
  const [data, setData] = useState<SecurityCenterData | null>(null);
  const [loading, setLoading] = useState(true);
  const [backingUp, setBackingUp] = useState(false);

  const loadCenter = useCallback(async () => {
    try {
      const res = await fetch('/api/admin/security-center', {
        headers: { Authorization: `Bearer ${session.token}` },
      });
      if (res.status === 401) {
        onForceLogout();
        return;
      }
      if (res.ok) {
        setData((await res.json()) as SecurityCenterData);
      }
    } finally {
      setLoading(false);
    }
  }, [session.token, onForceLogout]);

  useEffect(() => {
    loadCenter();
  }, [loadCenter]);

  const handleBlockThreatIp = async (ip: string) => {
    const res = await fetch('/api/admin/blocked-ips', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${session.token}`,
      },
      body: JSON.stringify({ ip }),
    });
    if (res.status === 401) {
      onForceLogout();
      return;
    }
    if (res.ok) {
      showToast(`Blocked threat IP ${ip}.`);
      loadCenter();
    } else {
      const err = (await res.json().catch(() => ({}))) as { error?: string };
      showToast(err.error || 'Could not block IP.', true);
    }
  };

  const handleBackupExport = async () => {
    setBackingUp(true);
    try {
      const res = await fetch('/api/admin/backup', {
        headers: { Authorization: `Bearer ${session.token}` },
      });
      if (res.status === 401) {
        onForceLogout();
        return;
      }
      if (!res.ok) {
        showToast('Backup export failed.', true);
        return;
      }
      const snapshot = await res.json();
      const blob = new Blob([JSON.stringify(snapshot, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `crypto-portal-backup-${new Date().toISOString().slice(0, 10)}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast('Security snapshot backup downloaded.');
    } finally {
      setBackingUp(false);
    }
  };

  return (
    <AdminPanelShell onBack={() => go('admindashboard')} icon={ShieldAlert} title="Security Center (IDS &amp; FIM)">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <p className="m-0 text-xs text-ink-dim">
          Live Intrusion Detection, IP Reputation scoring, File Integrity Monitoring, and encrypted portal backups.
        </p>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={loadCenter}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-white/12 bg-white/5 px-3 py-1.5 text-xs font-semibold text-ink-dim hover:text-teal-glow"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
          <button
            type="button"
            disabled={backingUp}
            onClick={handleBackupExport}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-teal-glow/40 bg-teal-glow/10 px-3 py-1.5 text-xs font-semibold text-teal-glow transition hover:bg-teal-glow/20 disabled:opacity-50"
          >
            {backingUp ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <DatabaseBackup className="h-3.5 w-3.5" />}
            Export Backup (JSON)
          </button>
        </div>
      </div>

      {loading || !data ? (
        <div className="flex items-center justify-center gap-2 py-8 text-sm text-ink-dim">
          <Loader2 className="h-4 w-4 animate-spin text-teal-glow" /> Running IDS &amp; FIM scan…
        </div>
      ) : (
        <div className="space-y-6">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-white/12 bg-teal-glow/[0.05] p-3.5">
              <div className="text-[11px] font-semibold uppercase text-ink-dim">Audit Chain</div>
              <div className={`mt-1 text-base font-bold ${data.chainVerification.valid ? 'text-ok' : 'text-danger'}`}>
                {data.chainVerification.valid ? 'Intact (SHA-256)' : 'Tampered'}
              </div>
              <div className="text-[11px] text-ink-dim">{data.chainVerification.chainedCount} chained logs</div>
            </div>
            <div className="rounded-xl border border-white/12 bg-teal-glow/[0.05] p-3.5">
              <div className="text-[11px] font-semibold uppercase text-ink-dim">FIM Vault Scan</div>
              <div className={`mt-1 text-base font-bold ${data.fimSummary.anomaliesCount === 0 ? 'text-ok' : 'text-danger'}`}>
                {data.fimSummary.intactCount} / {data.fimSummary.totalScanned} Intact
              </div>
              <div className="text-[11px] text-ink-dim">{data.fimSummary.zeroKnowledgeCount} Zero-Knowledge</div>
            </div>
            <div className="rounded-xl border border-white/12 bg-teal-glow/[0.05] p-3.5">
              <div className="text-[11px] font-semibold uppercase text-ink-dim">IDS Alerts</div>
              <div className={`mt-1 text-base font-bold ${data.alerts.length ? 'text-danger' : 'text-ok'}`}>
                {data.alerts.length} Active
              </div>
              <div className="text-[11px] text-ink-dim">{data.activeRateLimits} rate-limited buckets</div>
            </div>
            <div className="rounded-xl border border-white/12 bg-teal-glow/[0.05] p-3.5">
              <div className="flex items-center gap-1 text-[11px] font-semibold uppercase text-ink-dim">
                <Activity className="h-3 w-3 text-teal-glow" /> System Health
              </div>
              <div className="mt-1 text-sm font-bold text-ink">{data.health.databaseEngine}</div>
              <div className="text-[11px] text-ink-dim">
                Up {data.health.uptimeSec}s &bull; {data.health.memoryMb} MB RAM &bull; {data.kgcVaultCount} KGC vaults
              </div>
            </div>
          </div>

          <div>
            <h3 className="mb-2 mt-0 text-sm font-bold text-ink">Real-Time Intrusion Detection (IDS) Alerts</h3>
            {data.alerts.length === 0 ? (
              <div className="rounded-xl border border-ok/30 bg-ok/[0.06] px-4 py-3 text-xs text-ok">
                No high-risk intrusion alerts detected across monitored sessions and logs.
              </div>
            ) : (
              <div className="space-y-2">
                {data.alerts.map((a) => (
                  <div key={a.id} className="rounded-xl border border-danger/35 bg-danger/10 p-3 text-xs">
                    <div className="flex items-center justify-between gap-2 font-bold text-danger">
                      <span>[{a.severity}] {a.title}</span>
                      <span className="font-normal text-ink-dim">{formatPortalTime(a.time)}</span>
                    </div>
                    <div className="mt-1 text-ink-dim">{a.detail}</div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div>
            <h3 className="mb-2 mt-0 text-sm font-bold text-ink">IP Reputation &amp; Threat Scoring</h3>
            {data.ipReputation.length === 0 ? (
              <p className="text-xs text-ink-dim">No IP activity recorded yet.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-xs">
                  <thead>
                    <tr>
                      <th className="border-b border-white/12 px-3 py-2 text-left text-[10px] font-semibold uppercase tracking-[1px] text-teal-glow">IP Address</th>
                      <th className="border-b border-white/12 px-3 py-2 text-left text-[10px] font-semibold uppercase tracking-[1px] text-teal-glow">Risk Score</th>
                      <th className="border-b border-white/12 px-3 py-2 text-left text-[10px] font-semibold uppercase tracking-[1px] text-teal-glow">Failures / Logins</th>
                      <th className="border-b border-white/12 px-3 py-2 text-left text-[10px] font-semibold uppercase tracking-[1px] text-teal-glow">Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.ipReputation.map((rep) => (
                      <tr key={rep.ip} className="hover:bg-white/[0.03]">
                        <td className="border-b border-white/10 px-3 py-2 font-mono">{rep.ip}</td>
                        <td className="border-b border-white/10 px-3 py-2">
                          <span
                            className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${
                              rep.riskLevel === 'CRITICAL' || rep.riskLevel === 'HIGH'
                                ? 'bg-danger/15 text-danger'
                                : rep.riskLevel === 'MEDIUM'
                                  ? 'bg-amber-400/15 text-amber-300'
                                  : 'bg-ok/15 text-ok'
                            }`}
                          >
                            {rep.riskLevel} ({rep.riskScore})
                          </span>
                        </td>
                        <td className="border-b border-white/10 px-3 py-2 text-ink-dim">
                          {rep.failedAttempts} failed / {rep.successLogins} ok
                        </td>
                        <td className="border-b border-white/10 px-3 py-2">
                          {rep.isBlocked ? (
                            <span className="text-[11px] font-semibold text-danger">Blocked</span>
                          ) : (
                            <button
                              type="button"
                              onClick={() => handleBlockThreatIp(rep.ip)}
                              className="inline-flex cursor-pointer items-center gap-1 rounded border border-danger/35 bg-danger/10 px-2 py-1 text-[11px] font-semibold text-danger hover:bg-danger/20"
                            >
                              <Ban className="h-3 w-3" /> Block IP
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div>
            <h3 className="mb-2 mt-0 text-sm font-bold text-ink">File Integrity Monitoring (FIM) Verification</h3>
            {data.fimSummary.files.length === 0 ? (
              <p className="text-xs text-ink-dim">No encrypted vault files to verify yet.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-xs">
                  <thead>
                    <tr>
                      <th className="border-b border-white/12 px-3 py-2 text-left text-[10px] font-semibold uppercase tracking-[1px] text-teal-glow">File</th>
                      <th className="border-b border-white/12 px-3 py-2 text-left text-[10px] font-semibold uppercase tracking-[1px] text-teal-glow">Mode</th>
                      <th className="border-b border-white/12 px-3 py-2 text-left text-[10px] font-semibold uppercase tracking-[1px] text-teal-glow">Integrity</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.fimSummary.files.map((f) => (
                      <tr key={f.id} className="hover:bg-white/[0.03]">
                        <td className="border-b border-white/10 px-3 py-2">
                          <div className="font-semibold text-ink">{f.filename}</div>
                          <div className="text-[11px] text-ink-dim">{f.owner}</div>
                        </td>
                        <td className="border-b border-white/10 px-3 py-2">
                          {f.zeroKnowledge ? (
                            <span className="inline-flex items-center gap-1 rounded-full bg-amber-400/15 px-2 py-0.5 text-[10px] font-bold text-amber-300">
                              <Lock className="h-2.5 w-2.5" /> Zero-Knowledge
                            </span>
                          ) : (
                            <span className="inline-block rounded-full bg-teal-glow/15 px-2 py-0.5 text-[10px] font-bold text-teal-glow">
                              Standard Vault
                            </span>
                          )}
                        </td>
                        <td className="border-b border-white/10 px-3 py-2">
                          <span className={`font-bold ${f.intact ? 'text-ok' : 'text-danger'}`}>
                            {f.intact ? 'Verified Intact' : 'Anomaly Detected'}
                          </span>
                          {f.hasSha256 && <div className="text-[10px] text-ink-dim">SHA-256 Digest Present</div>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </AdminPanelShell>
  );
}

